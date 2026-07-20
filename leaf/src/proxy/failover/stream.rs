use std::sync::atomic::{AtomicBool, Ordering};
use std::{io, sync::Arc, time::Duration};

use async_trait::async_trait;
use futures::future::BoxFuture;
use futures::future::{abortable, AbortHandle};
use futures::FutureExt;
use lru_time_cache::LruCache;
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
    cache: Option<Arc<Mutex<LruCache<String, usize>>>>,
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
        fallback_cache: bool,
        cache_size: usize,
        cache_timeout: u64,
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
        let stable_enabled = stable.is_some();
        let health_check = health_check && !stable_enabled;
        let mut abort_handles = Vec::new();
        let schedule = Arc::new(Mutex::new((0..actors.len()).collect()));
        let last_active = Arc::new(Mutex::new(Instant::now()));
        let is_first_health_check_done = Arc::new(AtomicBool::new(false));

        let (health_check_task, wait_for_health_check) = if health_check {
            let notify = health_check_wait.then(|| Arc::new(Notify::new()));
            let (task, abort_handle) = abortable(super::health_check_task(
                Network::Tcp,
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

        let cache = if fallback_cache && !stable_enabled {
            Some(Arc::new(Mutex::new(
                LruCache::with_expiry_duration_and_capacity(
                    Duration::from_secs(cache_timeout * 60),
                    cache_size,
                ),
            )))
        } else {
            None
        };

        (
            Self {
                actors,
                fail_timeout,
                schedule,
                health_check_task,
                cache,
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

    async fn attempt_actor(&self, actor_idx: usize, sess: &Session) -> io::Result<AnyStream> {
        let actor = self
            .actors
            .get(actor_idx)
            .ok_or_else(|| io::Error::other("invalid actor index"))?;
        timeout(Duration::from_secs(u64::from(self.fail_timeout)), async {
            actor
                .stream()?
                .handle(
                    sess,
                    None,
                    connect_stream_outbound(sess, self.dns_client.clone(), actor).await?,
                )
                .await
        })
        .await
        .map_err(|error| io::Error::new(io::ErrorKind::TimedOut, error))?
    }
}

#[async_trait]
impl OutboundStreamHandler for Handler {
    fn connect_addr(&self) -> OutboundConnect {
        OutboundConnect::Unknown
    }

    async fn handle<'a>(
        &'a self,
        sess: &'a Session,
        _lhs: Option<&mut AnyStream>,
        _stream: Option<AnyStream>,
    ) -> io::Result<AnyStream> {
        trace!("handling outbound stream");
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

        if let Some(cache) = &self.cache {
            let cache_key = sess.destination.to_string();
            if let Some(index) = cache.lock().await.get(&cache_key).copied() {
                let actor = self
                    .actors
                    .get(index)
                    .ok_or_else(|| io::Error::other("invalid cached actor index"))?;
                let transport =
                    connect_stream_outbound(sess, self.dns_client.clone(), actor).await?;
                if let Ok(Ok(stream)) = timeout(
                    Duration::from_secs(u64::from(self.fail_timeout)),
                    actor.stream()?.handle(sess, None, transport),
                )
                .await
                {
                    return Ok(stream);
                }
            }
        }

        let schedule = self.schedule.lock().await.clone();
        if schedule.is_empty() {
            if let Some(actor) = self.last_resort.as_ref() {
                return actor
                    .stream()?
                    .handle(
                        sess,
                        None,
                        connect_stream_outbound(sess, self.dns_client.clone(), actor).await?,
                    )
                    .await;
            }
        }

        for (schedule_index, actor_index) in schedule.into_iter().enumerate() {
            match self.attempt_actor(actor_index, sess).await {
                Ok(stream) => {
                    if schedule_index > 0 {
                        if let Some(cache) = &self.cache {
                            cache
                                .lock()
                                .await
                                .insert(sess.destination.to_string(), actor_index);
                        }
                    }
                    return Ok(stream);
                }
                Err(error) => trace!(
                    actor = self.actors[actor_index].tag(),
                    destination = %sess.destination,
                    %error,
                    "failover actor failed"
                ),
            }
        }

        if let Some(actor) = self.last_resort.as_ref() {
            return actor
                .stream()?
                .handle(
                    sess,
                    None,
                    connect_stream_outbound(sess, self.dns_client.clone(), actor).await?,
                )
                .await;
        }
        Err(io::Error::other("all outbound attempts failed"))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use protobuf::MessageField;
    use tokio::sync::RwLock;

    use crate::{
        app::dns::DnsClient,
        config,
        proxy::outbound::HandlerBuilder,
        session::{Network, SocksAddr},
    };

    use super::*;

    struct FailingStream {
        user_calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl OutboundStreamHandler for FailingStream {
        fn connect_addr(&self) -> OutboundConnect {
            OutboundConnect::Unknown
        }

        async fn handle<'a>(
            &'a self,
            sess: &'a Session,
            _lhs: Option<&mut AnyStream>,
            _stream: Option<AnyStream>,
        ) -> io::Result<AnyStream> {
            if sess.destination.host() == "user.example" {
                self.user_calls.fetch_add(1, Ordering::Relaxed);
            }
            Err(io::Error::other("controlled stream failure"))
        }
    }

    fn dns_client() -> SyncDnsClient {
        let mut dns = config::Dns::new();
        dns.servers.push("1.1.1.1".to_owned());
        Arc::new(RwLock::new(
            DnsClient::new(&MessageField::some(dns)).unwrap(),
        ))
    }

    #[tokio::test]
    async fn stable_user_failure_never_attempts_the_next_stream_actor() {
        let first_calls = Arc::new(AtomicUsize::new(0));
        let second_calls = Arc::new(AtomicUsize::new(0));
        let actors = [first_calls.clone(), second_calls.clone()]
            .into_iter()
            .enumerate()
            .map(|(index, calls)| {
                HandlerBuilder::default()
                    .tag(format!("actor-{index}"))
                    .stream_handler(Arc::new(FailingStream { user_calls: calls }))
                    .build()
            })
            .collect::<Vec<_>>();
        let dns = dns_client();
        let stable = Arc::new(
            StableFailover::new(actors.clone(), "http://127.0.0.1:9/health", 1, dns.clone())
                .unwrap(),
        );
        let (handler, _) = Handler::new(
            actors,
            1,
            false,
            300,
            true,
            false,
            1,
            1,
            None,
            5,
            0,
            900,
            vec![],
            false,
            false,
            1,
            50,
            Some(stable),
            dns,
        );
        let session = Session {
            network: Network::Tcp,
            destination: SocksAddr::Domain("user.example".to_owned(), 443),
            ..Default::default()
        };

        assert!(handler.handle(&session, None, None).await.is_err());
        assert_eq!(first_calls.load(Ordering::Relaxed), 1);
        assert_eq!(second_calls.load(Ordering::Relaxed), 0);
    }
}
