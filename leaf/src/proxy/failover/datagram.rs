use std::sync::atomic::{AtomicBool, Ordering};
use std::{io, sync::Arc, time::Duration};

use async_trait::async_trait;
use futures::future::BoxFuture;
use futures::future::{abortable, AbortHandle};
use futures::FutureExt;
use tokio::sync::{Mutex, Notify};
use tokio::time::{timeout, Instant};
use tracing::{debug, trace};

use crate::{app::SyncDnsClient, proxy::*, session::*};

use super::stable::StableFailover;

pub struct Handler {
    actors: Vec<AnyOutboundHandler>,
    fail_timeout: u32,
    schedule: Arc<Mutex<Vec<usize>>>,
    health_check_task: Mutex<Option<BoxFuture<'static, ()>>>,
    last_resort: Option<AnyOutboundHandler>,
    dns_client: SyncDnsClient,
    last_active: Arc<Mutex<Instant>>,
    health_check: bool,
    is_first_health_check_done: Arc<AtomicBool>,
    wait_for_health_check: Option<Arc<Notify>>,
    stable: Option<Arc<StableFailover>>,
}

impl Handler {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        actors: Vec<AnyOutboundHandler>,
        fail_timeout: u32,
        health_check: bool,
        check_interval: u32,
        failover: bool,
        last_resort: Option<AnyOutboundHandler>,
        health_check_timeout: u32,
        health_check_delay: u32,
        health_check_active: u32,
        health_check_prefers: Vec<String>,
        health_check_on_start: bool,
        health_check_wait: bool,
        health_check_attempts: u32,
        health_check_success_percentage: u32,
        stable: Option<Arc<StableFailover>>,
        dns_client: SyncDnsClient,
    ) -> (Self, Vec<AbortHandle>) {
        if stable.is_some() && health_check {
            tracing::warn!(
                "stable failover disables Leaf's RTT-sorting active health check for this group"
            );
        }
        let health_check = health_check && stable.is_none();
        let mut abort_handles = Vec::new();
        let schedule = Arc::new(Mutex::new((0..actors.len()).collect()));
        let last_active = Arc::new(Mutex::new(Instant::now()));
        let is_first_health_check_done = Arc::new(AtomicBool::new(false));

        let (health_check_task, wait_for_health_check) = if health_check {
            let notify = health_check_wait.then(|| Arc::new(Notify::new()));
            let (task, abort_handle) = abortable(super::health_check_task(
                Network::Udp,
                schedule.clone(),
                actors.clone(),
                dns_client.clone(),
                check_interval,
                failover,
                last_resort.clone(),
                health_check_timeout,
                health_check_delay,
                health_check_active,
                health_check_prefers,
                last_active.clone(),
                is_first_health_check_done.clone(),
                notify.as_ref().cloned(),
                health_check_attempts,
                health_check_success_percentage,
            ));
            abort_handles.push(abort_handle);
            let task: BoxFuture<'static, ()> = Box::pin(task.map(|_| ()));
            if health_check_on_start {
                tokio::spawn(task);
                (Mutex::new(None), notify)
            } else {
                (Mutex::new(Some(task)), notify)
            }
        } else {
            (Mutex::new(None), None)
        };

        (
            Self {
                actors,
                fail_timeout,
                schedule,
                health_check_task,
                last_resort,
                dns_client,
                last_active,
                health_check,
                is_first_health_check_done,
                wait_for_health_check,
                stable,
            },
            abort_handles,
        )
    }

    async fn attempt_actor(
        &self,
        actor_index: usize,
        sess: &Session,
    ) -> io::Result<AnyOutboundDatagram> {
        let actor = self
            .actors
            .get(actor_index)
            .ok_or_else(|| io::Error::other("invalid actor index"))?;
        timeout(Duration::from_secs(u64::from(self.fail_timeout)), async {
            actor
                .datagram()?
                .handle(
                    sess,
                    connect_datagram_outbound(sess, self.dns_client.clone(), actor).await?,
                )
                .await
        })
        .await
        .map_err(|error| io::Error::new(io::ErrorKind::TimedOut, error))?
    }
}

#[async_trait]
impl OutboundDatagramHandler for Handler {
    fn connect_addr(&self) -> OutboundConnect {
        OutboundConnect::Unknown
    }

    fn transport_type(&self) -> DatagramTransportType {
        DatagramTransportType::Unknown
    }

    async fn handle<'a>(
        &'a self,
        sess: &'a Session,
        _transport: Option<AnyOutboundTransport>,
    ) -> io::Result<AnyOutboundDatagram> {
        trace!("handling outbound datagram");
        *self.last_active.lock().await = Instant::now();

        if let Some(stable) = self.stable.as_ref() {
            stable.touch().await;
            return self.attempt_actor(stable.selected(), sess).await;
        }

        if let Some(task) = self.health_check_task.lock().await.take() {
            tokio::spawn(task);
        }
        if self.health_check && !self.is_first_health_check_done.load(Ordering::Relaxed) {
            if let Some(wait) = self.wait_for_health_check.as_ref() {
                debug!("holding {}", sess.destination);
                wait.notified().await;
                debug!("{} resumed", sess.destination);
            }
        }

        let schedule = self.schedule.lock().await.clone();
        if schedule.is_empty() {
            if let Some(actor) = self.last_resort.as_ref() {
                return actor
                    .datagram()?
                    .handle(
                        sess,
                        connect_datagram_outbound(sess, self.dns_client.clone(), actor).await?,
                    )
                    .await;
            }
        }

        for actor_index in schedule {
            match self.attempt_actor(actor_index, sess).await {
                Ok(datagram) => return Ok(datagram),
                Err(error) => trace!(
                    actor = self.actors[actor_index].tag(),
                    destination = %sess.destination,
                    %error,
                    "failover datagram actor failed"
                ),
            }
        }

        if let Some(actor) = self.last_resort.as_ref() {
            return actor
                .datagram()?
                .handle(
                    sess,
                    connect_datagram_outbound(sess, self.dns_client.clone(), actor).await?,
                )
                .await;
        }
        Err(io::Error::other("all outbound attempts failed"))
    }
}
