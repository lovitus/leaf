use std::sync::atomic::{AtomicBool, Ordering};
use std::{io, sync::Arc, time::Duration};

use async_trait::async_trait;
use futures::future::BoxFuture;
use futures::future::{abortable, AbortHandle};
use futures::FutureExt;
use lru_time_cache::LruCache;
use tokio::sync::{Mutex, Notify};
use tokio::time::{timeout_at, Instant};
use tracing::{debug, trace};

use crate::{app::SyncDnsClient, proxy::*, session::*};

use super::stable::{RequestDecision, StableFailover};

struct AttemptError {
    error: io::Error,
    actor_unavailable: bool,
}

impl AttemptError {
    fn actor(error: io::Error) -> Self {
        Self {
            error,
            actor_unavailable: true,
        }
    }

    fn business(error: io::Error) -> Self {
        Self {
            error,
            actor_unavailable: false,
        }
    }
}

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
    stable: Option<StableFailover>,
}

impl Handler {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        actors: Vec<AnyOutboundHandler>,
        fail_timeout: u32, // in secs
        health_check: bool,
        check_interval: u32, // in secs
        failover: bool,
        fallback_cache: bool,
        cache_size: usize,
        cache_timeout: u64, // in minutes
        last_resort: Option<AnyOutboundHandler>,
        health_check_timeout: u32,
        health_check_delay: u32,
        health_check_active: u32,
        health_check_prefers: Vec<String>,
        health_check_on_start: bool,
        health_check_wait: bool,
        health_check_attempts: u32,
        health_check_success_percentage: u32,
        stable_failover: bool,
        stable_attempt_gate: Arc<Mutex<()>>,
        dns_client: SyncDnsClient,
    ) -> (Self, Vec<AbortHandle>) {
        if stable_failover && health_check {
            tracing::warn!(
                "stable failover disables Leaf's RTT-sorting active health check for this group"
            );
        }
        let health_check = health_check && !stable_failover;
        let mut abort_handles = Vec::new();
        let schedule = Arc::new(Mutex::new((0..actors.len()).collect()));
        let last_active = Arc::new(Mutex::new(Instant::now()));
        let is_first_health_check_done = Arc::new(AtomicBool::new(false));

        let (health_check_task, wait_for_health_check) = if health_check {
            let notify = if health_check_wait {
                Some(Arc::new(Notify::new()))
            } else {
                None
            };
            let (abortable, abort_handle) = abortable(super::health_check_task(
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
            let task: BoxFuture<'static, ()> = Box::pin(abortable.map(|_| ()));
            if health_check_on_start {
                tokio::spawn(task);
                (Mutex::new(None), notify)
            } else {
                (Mutex::new(Some(task)), notify)
            }
        } else {
            (Mutex::new(None), None)
        };

        let cache = if fallback_cache && !stable_failover {
            Some(Arc::new(Mutex::new(
                LruCache::with_expiry_duration_and_capacity(
                    Duration::from_secs(cache_timeout * 60),
                    cache_size,
                ),
            )))
        } else {
            None
        };

        let stable =
            stable_failover.then(|| StableFailover::new(actors.len(), stable_attempt_gate));
        (
            Handler {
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

    async fn attempt_actor(
        &self,
        actor_idx: usize,
        sess: &Session,
    ) -> Result<AnyStream, AttemptError> {
        self.attempt_actor_until(
            actor_idx,
            sess,
            Instant::now() + Duration::from_secs(self.fail_timeout as u64),
        )
        .await
    }

    async fn attempt_actor_until(
        &self,
        actor_idx: usize,
        sess: &Session,
        deadline: Instant,
    ) -> Result<AnyStream, AttemptError> {
        let actor = self
            .actors
            .get(actor_idx)
            .ok_or_else(|| AttemptError::actor(io::Error::other("invalid actor index")))?;
        let handler = actor.stream().map_err(AttemptError::actor)?;
        let transport_failure_is_actor = matches!(
            handler.connect_addr(),
            OutboundConnect::Proxy(Network::Tcp, _, _)
        );
        let transport = timeout_at(
            deadline,
            connect_stream_outbound(sess, self.dns_client.clone(), actor),
        )
        .await
        .map_err(|error| {
            let error = io::Error::new(io::ErrorKind::TimedOut, error);
            if transport_failure_is_actor {
                AttemptError::actor(error)
            } else {
                AttemptError::business(error)
            }
        })?
        .map_err(|error| {
            if transport_failure_is_actor {
                AttemptError::actor(error)
            } else {
                AttemptError::business(error)
            }
        })?;
        timeout_at(deadline, handler.handle(sess, None, transport))
            .await
            .map_err(|error| {
                AttemptError::business(io::Error::new(io::ErrorKind::TimedOut, error))
            })?
            .map_err(AttemptError::business)
    }

    async fn compare_after_failure(
        &self,
        stable: &StableFailover,
        sess: &Session,
        failed: usize,
        failed_error: AttemptError,
    ) -> io::Result<AnyStream> {
        let mut all_actor_unavailable = failed_error.actor_unavailable;
        let mut last_error = Some(failed_error.error);
        let deadline = Instant::now() + Duration::from_secs(self.fail_timeout as u64);
        for actor in stable.comparison_order(failed) {
            if Instant::now() >= deadline {
                break;
            }
            match self.attempt_actor_until(actor, sess, deadline).await {
                Ok(stream) => {
                    stable
                        .record_differential_success(failed, actor, Instant::now())
                        .await;
                    return Ok(stream);
                }
                Err(error) => {
                    all_actor_unavailable &= error.actor_unavailable;
                    last_error = Some(error.error);
                }
            }
        }

        if let Some(actor) = self.last_resort.as_ref() {
            let attempt = async {
                actor
                    .stream()?
                    .handle(
                        sess,
                        None,
                        connect_stream_outbound(sess, self.dns_client.clone(), actor).await?,
                    )
                    .await
            };
            if let Ok(Ok(stream)) =
                timeout(Duration::from_secs(self.fail_timeout as u64), attempt).await
            {
                return Ok(stream);
            }
        }

        if all_actor_unavailable {
            stable.enter_outage(Instant::now()).await;
        } else {
            stable.record_comparison_failure(Instant::now()).await;
        }
        Err(last_error.unwrap_or_else(|| io::Error::other("all stable outbounds failed")))
    }

    async fn handle_stable(
        &self,
        stable: &StableFailover,
        sess: &Session,
    ) -> io::Result<AnyStream> {
        let now = Instant::now();
        match stable.decide(now).await {
            RequestDecision::Reject => {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "stable failover is waiting for its bounded recovery window",
                ));
            }
            RequestDecision::ProbeOnly => {
                let Some(_permit) = stable.try_attempt_gate() else {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "stable failover recovery probe is already running",
                    ));
                };
                if !matches!(
                    stable.decide(Instant::now()).await,
                    RequestDecision::ProbeOnly
                ) {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "stable failover recovery state changed",
                    ));
                }
                let selected = stable.selected().await;
                let mut last_error = None;
                let deadline = Instant::now() + Duration::from_secs(self.fail_timeout as u64);
                for actor in stable.outage_probe_order(selected) {
                    if Instant::now() >= deadline {
                        break;
                    }
                    match self.attempt_actor_until(actor, sess, deadline).await {
                        Ok(stream) => {
                            stable
                                .record_outage_probe_success(actor, Instant::now())
                                .await;
                            return Ok(stream);
                        }
                        Err(error) => last_error = Some(error.error),
                    }
                }
                stable.record_outage_probe_failure(Instant::now()).await;
                return Err(
                    last_error.unwrap_or_else(|| io::Error::other("all stable outbounds failed"))
                );
            }
            RequestDecision::Comparative {
                selected,
                provisional,
            } => {
                let Some(_permit) = stable.try_attempt_gate() else {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "stable failover comparison is already running",
                    ));
                };
                if !matches!(
                    stable.decide(Instant::now()).await,
                    RequestDecision::Comparative {
                        selected: current,
                        provisional: current_provisional,
                    } if current == selected && current_provisional == provisional
                ) {
                    return self
                        .attempt_actor(stable.selected().await, sess)
                        .await
                        .map_err(|error| error.error);
                }
                stable.start_comparison(Instant::now()).await;
                match self.attempt_actor(selected, sess).await {
                    Ok(stream) => {
                        stable.record_selected_success(selected).await;
                        return Ok(stream);
                    }
                    Err(error) => {
                        return self
                            .compare_after_failure(stable, sess, selected, error)
                            .await;
                    }
                }
            }
            RequestDecision::Active {
                actor,
                canonical,
                recovery_probe,
            } => {
                if let Some(probe) = recovery_probe {
                    if let Some(_permit) = stable.try_attempt_gate() {
                        if matches!(
                            stable.decide(Instant::now()).await,
                            RequestDecision::Active {
                                actor: current,
                                canonical: current_canonical,
                                recovery_probe: Some(current_probe),
                            } if current == actor
                                && current_canonical == canonical
                                && current_probe == probe
                        ) {
                            match self.attempt_actor(probe, sess).await {
                                Ok(stream) => {
                                    stable
                                        .record_differential_success(
                                            canonical,
                                            probe,
                                            Instant::now(),
                                        )
                                        .await;
                                    return Ok(stream);
                                }
                                Err(_) => stable.record_recovery_failure(Instant::now()).await,
                            }
                        }
                    }
                }

                match self.attempt_actor(actor, sess).await {
                    Ok(stream) => {
                        stable.record_selected_success(actor).await;
                        return Ok(stream);
                    }
                    Err(selected_error) => {
                        if actor != canonical {
                            return Err(selected_error.error);
                        }
                        let Some(_permit) = stable.try_attempt_gate() else {
                            return Err(selected_error.error);
                        };
                        stable.start_comparison(Instant::now()).await;
                        let current = stable.selected().await;
                        let (failed, selected_error) = if current != canonical {
                            match self.attempt_actor(current, sess).await {
                                Ok(stream) => {
                                    stable.record_selected_success(current).await;
                                    return Ok(stream);
                                }
                                Err(error) => (current, error),
                            }
                        } else {
                            (canonical, selected_error)
                        };
                        return self
                            .compare_after_failure(stable, sess, failed, selected_error)
                            .await;
                    }
                }
            }
        }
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
        tracing::trace!("handling outbound stream");
        *self.last_active.lock().await = Instant::now();

        if let Some(task) = self.health_check_task.lock().await.take() {
            tokio::spawn(task);
        }

        if self.health_check && !self.is_first_health_check_done.load(Ordering::Relaxed) {
            if let Some(w) = self.wait_for_health_check.as_ref() {
                debug!("holding {}", &sess.destination);
                w.notified().await;
                debug!("{} resumed", &sess.destination);
            }
        }

        if let Some(stable) = self.stable.as_ref() {
            return self.handle_stable(stable, sess).await;
        }

        if let Some(cache) = &self.cache {
            // Try the cached actor first if exists.
            let cache_key = sess.destination.to_string();
            if let Some(idx) = cache.lock().await.get(&cache_key) {
                let a = &self.actors[*idx];
                debug!(
                    "failover handles tcp [{}] to cached [{}]",
                    sess.destination,
                    a.tag()
                );
                // TODO Remove the entry immediately if timeout or fail?
                if let Ok(Ok(v)) = timeout(
                    Duration::from_secs(self.fail_timeout as u64),
                    a.stream()?.handle(
                        sess,
                        None,
                        connect_stream_outbound(sess, self.dns_client.clone(), a).await?,
                    ),
                )
                .await
                {
                    return Ok(v);
                }
            };
        }

        let schedule = self.schedule.lock().await.clone();

        // Use the last resort outbound if all outbounds have failed in
        // the last health check.
        if schedule.is_empty() && self.last_resort.is_some() {
            let a = &self.last_resort.as_ref().unwrap();
            debug!(
                "failover handles tcp [{}] to last resort [{}]",
                sess.destination,
                a.tag()
            );
            return a
                .stream()?
                .handle(
                    sess,
                    None,
                    connect_stream_outbound(sess, self.dns_client.clone(), a).await?,
                )
                .await;
        }

        for (sche_idx, actor_idx) in schedule.into_iter().enumerate() {
            if actor_idx >= self.actors.len() {
                return Err(io::Error::other("invalid actor index"));
            }

            let a = &self.actors[actor_idx];

            debug!(
                "[{}] handles [{}:{}] to [{}]",
                a.tag(),
                sess.network,
                sess.destination,
                a.tag()
            );

            let try_outbound = async move {
                a.stream()?
                    .handle(
                        sess,
                        None,
                        connect_stream_outbound(sess, self.dns_client.clone(), a).await?,
                    )
                    .await
            };

            match timeout(Duration::from_secs(self.fail_timeout as u64), try_outbound).await {
                Ok(t) => match t {
                    Ok(v) => {
                        // Only cache for fallback actors.
                        if let Some(cache) = &self.cache {
                            if sche_idx > 0 {
                                let cache_key = sess.destination.to_string();
                                trace!("failover inserts {} -> {} to cache", cache_key, a.tag());
                                cache.lock().await.insert(cache_key, actor_idx);
                            }
                        }
                        return Ok(v);
                    }
                    Err(e) => {
                        trace!(
                            "[{}] failed to handle [{}:{}]: {}",
                            a.tag(),
                            sess.network,
                            sess.destination,
                            e,
                        );
                        continue;
                    }
                },
                Err(e) => {
                    trace!(
                        "[{}] failed to handle [{}:{}]: {}",
                        a.tag(),
                        sess.network,
                        sess.destination,
                        e,
                    );
                    continue;
                }
            }
        }

        if let Some(a) = self.last_resort.as_ref() {
            debug!(
                "failover handles tcp [{}] to last resort [{}]",
                sess.destination,
                a.tag()
            );
            return a
                .stream()?
                .handle(
                    sess,
                    None,
                    connect_stream_outbound(sess, self.dns_client.clone(), a).await?,
                )
                .await;
        }

        Err(io::Error::other("all outbound attempts failed"))
    }
}
