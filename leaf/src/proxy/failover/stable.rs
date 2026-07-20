use std::{
    io,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use futures::{
    future::{abortable, AbortHandle},
    stream::FuturesUnordered,
    FutureExt, StreamExt,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Mutex,
    time::{timeout, Instant},
};
use url::{Host, Url};

use crate::{app::SyncDnsClient, proxy::*, session::*};

const DEFAULT_HEALTH_CHECK_URL: &str = "https://www.gstatic.com/generate_204";
const FRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);
const CONFIRMATION_DELAYS: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(10)];
const INCONCLUSIVE_BACKOFF: [Duration; 3] = [
    Duration::from_secs(15),
    Duration::from_secs(60),
    Duration::from_secs(5 * 60),
];
const MAX_CONCURRENT_CHECKS: usize = 10;
const MAX_RESPONSE_HEADER: usize = 16 * 1024;

tokio::task_local! {
    static HEALTH_PROBE: ();
}

fn is_health_probe() -> bool {
    HEALTH_PROBE.try_with(|_| ()).is_ok()
}

#[derive(Clone, Debug)]
struct HealthTarget {
    host: String,
    authority: String,
    port: u16,
    path_and_query: String,
    tls: bool,
}

impl HealthTarget {
    fn parse(value: &str) -> io::Result<Self> {
        let value = if value.trim().is_empty() {
            DEFAULT_HEALTH_CHECK_URL
        } else {
            value.trim()
        };
        let url = Url::parse(value)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let tls = match url.scheme() {
            "http" => false,
            "https" => true,
            scheme => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsupported fallback health-check URL scheme: {scheme}"),
                ));
            }
        };
        if !url.username().is_empty() || url.password().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fallback health-check URL must not contain credentials",
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "fallback health-check URL must contain a host",
                )
            })?
            .to_owned();
        let port = url.port_or_known_default().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "fallback health-check URL has no usable port",
            )
        })?;
        let host_for_header = match url.host() {
            Some(Host::Ipv6(address)) => format!("[{address}]"),
            _ => host.clone(),
        };
        let authority = if url.port().is_some() {
            format!("{host_for_header}:{port}")
        } else {
            host_for_header
        };
        let mut path_and_query = if url.path().is_empty() {
            "/".to_owned()
        } else {
            url.path().to_owned()
        };
        if let Some(query) = url.query() {
            path_and_query.push('?');
            path_and_query.push_str(query);
        }
        Ok(Self {
            host,
            authority,
            port,
            path_and_query,
            tls,
        })
    }
}

#[derive(Debug)]
struct Control {
    next_check_at: Instant,
    checking: bool,
    inconclusive_level: usize,
}

impl Control {
    fn new(now: Instant) -> Self {
        Self {
            next_check_at: now,
            checking: false,
            inconclusive_level: 0,
        }
    }

    fn try_start(&mut self, now: Instant) -> bool {
        if self.checking || now < self.next_check_at {
            return false;
        }
        self.checking = true;
        true
    }

    fn finish_conclusive(&mut self, now: Instant) {
        self.checking = false;
        self.inconclusive_level = 0;
        self.next_check_at = now + FRESH_INTERVAL;
    }

    fn finish_inconclusive(&mut self, now: Instant) {
        self.checking = false;
        let level = self.inconclusive_level.min(INCONCLUSIVE_BACKOFF.len() - 1);
        self.next_check_at = now + INCONCLUSIVE_BACKOFF[level];
        self.inconclusive_level = (level + 1).min(INCONCLUSIVE_BACKOFF.len() - 1);
    }
}

/// Demand-driven, preference-first selector shared by TCP and UDP handlers.
///
/// User sessions only read `selected`. Health is produced exclusively by
/// independent HTTP(S) probes and therefore can never be contaminated by a
/// user destination's reachability.
pub(crate) struct StableFailover {
    probe: ProbeSet,
    selected: Arc<AtomicUsize>,
    control: Arc<Mutex<Control>>,
    task_abort: std::sync::Mutex<Option<AbortHandle>>,
}

#[derive(Clone)]
struct ProbeSet {
    actors: Vec<AnyOutboundHandler>,
    target: HealthTarget,
    timeout: Duration,
    dns_client: SyncDnsClient,
}

impl StableFailover {
    pub(crate) fn new(
        actors: Vec<AnyOutboundHandler>,
        health_check_url: &str,
        health_check_timeout: u32,
        dns_client: SyncDnsClient,
    ) -> io::Result<Self> {
        if actors.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "stable fallback requires at least one actor",
            ));
        }
        Ok(Self {
            probe: ProbeSet {
                actors,
                target: HealthTarget::parse(health_check_url)?,
                timeout: Duration::from_secs(u64::from(health_check_timeout.max(1))),
                dns_client,
            },
            selected: Arc::new(AtomicUsize::new(0)),
            control: Arc::new(Mutex::new(Control::new(Instant::now()))),
            task_abort: std::sync::Mutex::new(None),
        })
    }

    pub(crate) fn selected(&self) -> usize {
        self.selected.load(Ordering::Acquire)
    }

    pub(crate) async fn touch(&self) {
        if is_health_probe() {
            return;
        }
        let Ok(mut control) = self.control.try_lock() else {
            return;
        };
        if !control.try_start(Instant::now()) {
            return;
        }
        drop(control);

        let (task, abort_handle) = abortable(run_session(
            self.probe.clone(),
            self.selected.clone(),
            self.control.clone(),
        ));
        *self.task_abort.lock().expect("fallback task lock poisoned") = Some(abort_handle);
        tokio::spawn(task.map(|_| ()));
    }
}

impl Drop for StableFailover {
    fn drop(&mut self) {
        if let Some(abort_handle) = self
            .task_abort
            .lock()
            .expect("fallback task lock poisoned")
            .take()
        {
            abort_handle.abort();
        }
    }
}

async fn run_session(probe: ProbeSet, selected: Arc<AtomicUsize>, control: Arc<Mutex<Control>>) {
    let current = selected.load(Ordering::Acquire);
    let Some(candidate) = probe.first_healthy().await else {
        finish(&control, false).await;
        return;
    };
    if candidate == current {
        finish(&control, true).await;
        return;
    }

    let mut rounds = vec![Some(candidate)];
    for delay in CONFIRMATION_DELAYS {
        tokio::time::sleep(delay).await;
        let desired = probe.first_healthy().await;
        rounds.push(desired);
        if desired != Some(candidate) {
            finish(&control, desired == Some(current)).await;
            return;
        }
    }

    if let Some(candidate) = confirmed_switch(current, &rounds) {
        selected.store(candidate, Ordering::Release);
    }
    finish(&control, true).await;
}

async fn finish(control: &Mutex<Control>, conclusive: bool) {
    let mut control = control.lock().await;
    if conclusive {
        control.finish_conclusive(Instant::now());
    } else {
        control.finish_inconclusive(Instant::now());
    }
}

impl ProbeSet {
    async fn first_healthy(&self) -> Option<usize> {
        let mut results = vec![None; self.actors.len()];
        let mut next = 0usize;
        let mut pending = FuturesUnordered::new();
        while next < self.actors.len() && pending.len() < MAX_CONCURRENT_CHECKS {
            pending.push(self.check_actor(next));
            next += 1;
        }

        while let Some((index, healthy)) = pending.next().await {
            results[index] = Some(healthy);
            for result in &results {
                match result {
                    Some(false) => continue,
                    Some(true) => return results.iter().position(|item| *item == Some(true)),
                    None => break,
                }
            }
            if next < self.actors.len() {
                pending.push(self.check_actor(next));
                next += 1;
            }
        }
        None
    }

    async fn check_actor(&self, index: usize) -> (usize, bool) {
        let actor = self.actors[index].clone();
        let target = self.target.clone();
        let dns_client = self.dns_client.clone();
        let result = timeout(
            self.timeout,
            HEALTH_PROBE.scope(
                (),
                async move { probe_actor(actor, target, dns_client).await },
            ),
        )
        .await;
        (index, matches!(result, Ok(Ok(()))))
    }
}

fn confirmed_switch(selected: usize, rounds: &[Option<usize>]) -> Option<usize> {
    let candidate = rounds.first().copied().flatten()?;
    (candidate != selected
        && rounds.len() == 3
        && rounds.iter().all(|desired| *desired == Some(candidate)))
    .then_some(candidate)
}

async fn probe_actor(
    actor: AnyOutboundHandler,
    target: HealthTarget,
    dns_client: SyncDnsClient,
) -> io::Result<()> {
    let session = Session {
        destination: SocksAddr::Domain(target.host.clone(), target.port),
        new_conn_once: true,
        ..Default::default()
    };
    let transport = connect_stream_outbound(&session, dns_client.clone(), &actor).await?;
    let mut stream = actor.stream()?.handle(&session, None, transport).await?;

    if target.tls {
        let tls = crate::proxy::tls::outbound::StreamHandler::new(
            target.host.clone(),
            vec![],
            None,
            None,
            false,
            false,
            false,
            None,
            dns_client,
        )
        .map_err(|error| io::Error::other(error.to_string()))?;
        stream = tls.handle(&session, None, Some(stream)).await?;
    }

    let request = format!(
        "HEAD {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: leaf-health-check/1\r\nConnection: close\r\n\r\n",
        target.path_and_query, target.authority
    );
    stream.write_all(request.as_bytes()).await?;

    let mut response = Vec::with_capacity(1024);
    loop {
        if response.len() >= MAX_RESPONSE_HEADER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fallback health-check response headers are too large",
            ));
        }
        let mut chunk = [0u8; 1024];
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "fallback health-check response ended before its headers",
            ));
        }
        response.extend_from_slice(&chunk[..count]);
        if response.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }

    let status = parse_status(&response)?;
    if (100..400).contains(&status) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "fallback health-check returned HTTP {status}"
        )))
    }
}

fn parse_status(response: &[u8]) -> io::Result<u16> {
    let line_end = response
        .windows(2)
        .position(|window| window == b"\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status line"))?;
    let line = std::str::from_utf8(&response[..line_end])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let mut fields = line.split_ascii_whitespace();
    let version = fields.next().unwrap_or_default();
    let status = fields.next().unwrap_or_default();
    if !version.starts_with("HTTP/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTP status line",
        ));
    }
    status
        .parse::<u16>()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_override_health_urls_are_strict() {
        let default = HealthTarget::parse("").unwrap();
        assert_eq!(default.host, "www.gstatic.com");
        assert_eq!(default.port, 443);
        assert_eq!(default.path_and_query, "/generate_204");
        assert!(default.tls);

        let custom = HealthTarget::parse("http://[::1]:8080/ready?full=1").unwrap();
        assert_eq!(custom.authority, "[::1]:8080");
        assert_eq!(custom.path_and_query, "/ready?full=1");
        assert!(!custom.tls);
        assert!(HealthTarget::parse("ftp://example.com/check").is_err());
        assert!(HealthTarget::parse("https://user:pass@example.com/check").is_err());
    }

    #[test]
    fn only_non_error_http_status_classes_are_healthy() {
        for status in [100, 204, 302, 399] {
            assert_eq!(
                parse_status(format!("HTTP/1.1 {status} test\r\n\r\n").as_bytes()).unwrap(),
                status
            );
            assert!((100..400).contains(&status));
        }
        for status in [400, 404, 500, 599] {
            assert!(!(100..400).contains(&status));
        }
        assert!(parse_status(b"not-http\r\n\r\n").is_err());
    }

    #[test]
    fn traffic_gate_is_singleflight_and_freshness_bounded() {
        let start = Instant::now();
        let mut control = Control::new(start);
        assert!(control.try_start(start));
        assert!(!control.try_start(start));
        control.finish_conclusive(start);
        assert!(!control.try_start(start + Duration::from_secs(299)));
        assert!(control.try_start(start + Duration::from_secs(300)));
    }

    #[test]
    fn inconclusive_sessions_back_off_without_a_timer() {
        let start = Instant::now();
        let mut control = Control::new(start);
        for (elapsed, delay) in [(0, 15), (15, 60), (75, 300), (375, 300)] {
            let now = start + Duration::from_secs(elapsed);
            assert!(control.try_start(now));
            control.finish_inconclusive(now);
            assert!(!control.try_start(now + Duration::from_secs(delay - 1)));
        }
    }

    #[test]
    fn switching_and_failback_require_three_identical_url_rounds() {
        assert_eq!(confirmed_switch(0, &[Some(1), Some(1)]), None);
        assert_eq!(confirmed_switch(0, &[Some(1), Some(1), Some(1)]), Some(1));
        assert_eq!(confirmed_switch(1, &[Some(0), Some(0), Some(0)]), Some(0));
        assert_eq!(confirmed_switch(0, &[Some(1), Some(2), Some(1)]), None);
        assert_eq!(confirmed_switch(1, &[None, None, None]), None);
        assert_eq!(confirmed_switch(1, &[Some(1), Some(1), Some(1)]), None);
    }
}
