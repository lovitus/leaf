use std::time::Duration;

use tokio::{
    sync::{Mutex, MutexGuard},
    time::Instant,
};

const OBSERVATION_INTERVAL: Duration = Duration::from_secs(15);
const SWITCH_MIN_SPAN: Duration = Duration::from_secs(30);
const OBSERVATION_THRESHOLD: u8 = 3;
const OUTAGE_MAX_ATTEMPTS: u8 = 12;
const OUTAGE_MAX_DURATION: Duration = Duration::from_secs(10 * 60);
const DORMANT_HALF_OPEN_INTERVAL: Duration = Duration::from_secs(5 * 60);
const OUTAGE_BACKOFF: [Duration; 6] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(60),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RequestDecision {
    Active {
        actor: usize,
        canonical: usize,
        recovery_probe: Option<usize>,
    },
    Comparative {
        selected: usize,
        provisional: usize,
    },
    ProbeOnly,
    Reject,
}

#[derive(Debug, Clone, Copy, Default)]
struct ObservationStreak {
    count: u8,
    first_at: Option<Instant>,
    last_at: Option<Instant>,
}

impl ObservationStreak {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn observe(&mut self, now: Instant) -> bool {
        if self
            .last_at
            .is_some_and(|last| now.saturating_duration_since(last) < OBSERVATION_INTERVAL)
        {
            return false;
        }
        self.first_at.get_or_insert(now);
        self.last_at = Some(now);
        self.count = self.count.saturating_add(1);
        self.count >= OBSERVATION_THRESHOLD
            && self
                .first_at
                .is_some_and(|first| now.saturating_duration_since(first) >= SWITCH_MIN_SPAN)
    }
}

#[derive(Debug, Clone, Copy)]
enum Availability {
    Active,
    Outage {
        started_at: Instant,
        attempts: u8,
        next_probe_at: Instant,
    },
    Dormant {
        next_probe_at: Instant,
    },
}

#[derive(Debug)]
struct State {
    selected: usize,
    provisional: Option<usize>,
    retry_after: Option<Instant>,
    failure: ObservationStreak,
    recovery: ObservationStreak,
    availability: Availability,
}

impl State {
    fn new() -> Self {
        Self {
            selected: 0,
            provisional: None,
            retry_after: None,
            failure: ObservationStreak::default(),
            recovery: ObservationStreak::default(),
            availability: Availability::Active,
        }
    }
}

/// Preference-first failover state shared by all sessions of one network type.
///
/// Normal sessions do not acquire `attempt_gate`. Only the single owner that
/// compares alternatives or performs an outage half-open probe holds it.
pub(super) struct StableFailover {
    actor_count: usize,
    state: Mutex<State>,
    attempt_gate: std::sync::Arc<Mutex<()>>,
}

impl StableFailover {
    pub(super) fn new(actor_count: usize, attempt_gate: std::sync::Arc<Mutex<()>>) -> Self {
        Self {
            actor_count,
            state: Mutex::new(State::new()),
            attempt_gate,
        }
    }

    pub(super) async fn decide(&self, now: Instant) -> RequestDecision {
        let state = self.state.lock().await;
        match state.availability {
            Availability::Active => {
                if state.retry_after.is_some_and(|deadline| now < deadline) {
                    return RequestDecision::Reject;
                }
                if let Some(provisional) = state.provisional {
                    if state.failure.last_at.is_some_and(|last| {
                        now.saturating_duration_since(last) >= OBSERVATION_INTERVAL
                    }) {
                        return RequestDecision::Comparative {
                            selected: state.selected,
                            provisional,
                        };
                    }
                    // Mihomo's fallback keeps new sessions on a known-working backup while
                    // the preferred actor is unhealthy. Keep `selected` pinned until the
                    // spaced comparison threshold is met, but do not reject traffic after
                    // a provisional actor has already completed a real request.
                    return RequestDecision::Active {
                        actor: provisional,
                        canonical: state.selected,
                        recovery_probe: None,
                    };
                }
                let recovery_probe = (state.selected > 0
                    && state.recovery.last_at.is_none_or(|last| {
                        now.saturating_duration_since(last) >= OBSERVATION_INTERVAL
                    }))
                .then_some(0);
                RequestDecision::Active {
                    actor: state.selected,
                    canonical: state.selected,
                    recovery_probe,
                }
            }
            Availability::Outage { next_probe_at, .. }
            | Availability::Dormant { next_probe_at }
                if now >= next_probe_at =>
            {
                RequestDecision::ProbeOnly
            }
            Availability::Outage { .. } | Availability::Dormant { .. } => RequestDecision::Reject,
        }
    }

    pub(super) fn try_attempt_gate(&self) -> Option<MutexGuard<'_, ()>> {
        self.attempt_gate.try_lock().ok()
    }

    pub(super) async fn selected(&self) -> usize {
        self.state.lock().await.selected
    }

    pub(super) fn comparison_order(&self, selected: usize) -> Vec<usize> {
        (0..self.actor_count)
            .filter(|actor| *actor != selected)
            .collect()
    }

    pub(super) fn outage_probe_order(&self, selected: usize) -> Vec<usize> {
        let mut order = Vec::with_capacity(self.actor_count);
        if self.actor_count > 0 {
            order.push(0);
        }
        if selected < self.actor_count && selected != 0 {
            order.push(selected);
        }
        for actor in 0..self.actor_count {
            if !order.contains(&actor) {
                order.push(actor);
            }
        }
        order
    }

    pub(super) async fn record_selected_success(&self, actor: usize) {
        let mut state = self.state.lock().await;
        if actor == state.selected {
            state.failure.reset();
            state.provisional = None;
            state.retry_after = None;
        }
        if matches!(state.availability, Availability::Outage { .. }) {
            state.availability = Availability::Active;
        }
    }

    pub(super) async fn record_differential_success(
        &self,
        failed_actor: usize,
        successful_actor: usize,
        now: Instant,
    ) {
        let mut state = self.state.lock().await;
        if !matches!(state.availability, Availability::Active) || failed_actor != state.selected {
            return;
        }

        if successful_actor < state.selected {
            state.retry_after = None;
            if state.recovery.observe(now) {
                state.selected = successful_actor;
                state.failure.reset();
                state.recovery.reset();
                state.provisional = None;
            }
            return;
        }

        if successful_actor > state.selected {
            state.retry_after = None;
            state.provisional = Some(successful_actor);
            if state.failure.observe(now) {
                state.selected = successful_actor;
                state.failure.reset();
                state.recovery.reset();
                state.provisional = None;
            }
        }
    }

    pub(super) async fn start_comparison(&self, now: Instant) {
        self.state.lock().await.retry_after = Some(now + OBSERVATION_INTERVAL);
    }

    pub(super) async fn record_comparison_failure(&self, now: Instant) {
        let mut state = self.state.lock().await;
        state.retry_after = Some(now + OBSERVATION_INTERVAL);
        if state.provisional.is_some() {
            state.failure.last_at = Some(now);
        }
    }

    pub(super) async fn record_recovery_failure(&self, now: Instant) {
        let mut state = self.state.lock().await;
        state.recovery.reset();
        state.recovery.last_at = Some(now);
    }

    pub(super) async fn enter_outage(&self, now: Instant) {
        let mut state = self.state.lock().await;
        if !matches!(state.availability, Availability::Outage { .. }) {
            state.provisional = None;
            state.retry_after = None;
            state.availability = Availability::Outage {
                started_at: now,
                attempts: 0,
                next_probe_at: now + OUTAGE_BACKOFF[0],
            };
        }
    }

    pub(super) async fn record_outage_probe_success(&self, actor: usize, now: Instant) {
        let mut state = self.state.lock().await;
        state.availability = Availability::Active;
        state.retry_after = None;
        if actor == state.selected {
            state.failure.reset();
            state.provisional = None;
        } else if actor < state.selected {
            if state.recovery.observe(now) {
                state.selected = actor;
                state.failure.reset();
                state.recovery.reset();
                state.provisional = None;
            }
        } else {
            state.provisional = Some(actor);
            if state.failure.observe(now) {
                state.selected = actor;
                state.failure.reset();
                state.recovery.reset();
                state.provisional = None;
            }
        }
    }

    pub(super) async fn record_outage_probe_failure(&self, now: Instant) {
        let mut state = self.state.lock().await;
        match state.availability {
            Availability::Outage {
                started_at,
                attempts,
                ..
            } => {
                let attempts = attempts.saturating_add(1);
                if attempts >= OUTAGE_MAX_ATTEMPTS
                    || now.saturating_duration_since(started_at) >= OUTAGE_MAX_DURATION
                {
                    state.availability = Availability::Dormant {
                        next_probe_at: now + DORMANT_HALF_OPEN_INTERVAL,
                    };
                } else {
                    let index = usize::from(attempts).min(OUTAGE_BACKOFF.len() - 1);
                    state.availability = Availability::Outage {
                        started_at,
                        attempts,
                        next_probe_at: now + OUTAGE_BACKOFF[index],
                    };
                }
            }
            Availability::Dormant { .. } => {
                state.availability = Availability::Dormant {
                    next_probe_at: now + DORMANT_HALF_OPEN_INTERVAL,
                };
            }
            Availability::Active => {}
        }
    }

    #[cfg(test)]
    async fn failure_count(&self) -> u8 {
        self.state.lock().await.failure.count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stable(actor_count: usize) -> StableFailover {
        StableFailover::new(actor_count, std::sync::Arc::new(Mutex::new(())))
    }

    #[tokio::test]
    async fn switches_only_after_three_spaced_differential_failures() {
        let state = stable(2);
        let start = Instant::now();
        state.record_differential_success(0, 1, start).await;
        state
            .record_differential_success(0, 1, start + Duration::from_secs(15))
            .await;
        assert_eq!(state.selected().await, 0);
        state
            .record_differential_success(0, 1, start + Duration::from_secs(30))
            .await;
        assert_eq!(state.selected().await, 1);
    }

    #[tokio::test]
    async fn burst_failures_count_as_one_round() {
        let state = stable(2);
        let start = Instant::now();
        for offset in 0..10 {
            state
                .record_differential_success(0, 1, start + Duration::from_millis(offset))
                .await;
        }
        assert_eq!(state.failure_count().await, 1);
        assert_eq!(state.selected().await, 0);
    }

    #[tokio::test]
    async fn provisional_actor_serves_requests_without_replacing_the_pinned_actor_early() {
        let state = stable(2);
        let start = Instant::now();
        state.record_differential_success(0, 1, start).await;
        assert_eq!(
            state.decide(start + Duration::from_secs(1)).await,
            RequestDecision::Active {
                actor: 1,
                canonical: 0,
                recovery_probe: None,
            }
        );
        assert_eq!(
            state.decide(start + Duration::from_secs(15)).await,
            RequestDecision::Comparative {
                selected: 0,
                provisional: 1,
            }
        );
        state.record_selected_success(0).await;
        assert_eq!(
            state.decide(start + Duration::from_secs(16)).await,
            RequestDecision::Active {
                actor: 0,
                canonical: 0,
                recovery_probe: None,
            }
        );
    }

    #[tokio::test]
    async fn failed_comparison_is_cooled_down_without_advancing_the_streak() {
        let state = stable(2);
        let start = Instant::now();
        state.record_differential_success(0, 1, start).await;
        state
            .start_comparison(start + Duration::from_secs(15))
            .await;
        state
            .record_comparison_failure(start + Duration::from_secs(16))
            .await;
        assert_eq!(state.failure_count().await, 1);
        assert_eq!(
            state.decide(start + Duration::from_secs(30)).await,
            RequestDecision::Reject
        );
        assert_eq!(
            state.decide(start + Duration::from_secs(31)).await,
            RequestDecision::Comparative {
                selected: 0,
                provisional: 1,
            }
        );
    }

    #[tokio::test]
    async fn recovery_failure_is_not_retried_for_every_request() {
        let state = stable(2);
        let start = Instant::now();
        for offset in [0, 15, 30] {
            state
                .record_differential_success(0, 1, start + Duration::from_secs(offset))
                .await;
        }
        assert_eq!(state.selected().await, 1);
        state
            .record_recovery_failure(start + Duration::from_secs(45))
            .await;
        assert_eq!(
            state.decide(start + Duration::from_secs(46)).await,
            RequestDecision::Active {
                actor: 1,
                canonical: 1,
                recovery_probe: None,
            }
        );
        assert_eq!(
            state.decide(start + Duration::from_secs(60)).await,
            RequestDecision::Active {
                actor: 1,
                canonical: 1,
                recovery_probe: Some(0),
            }
        );
    }

    #[tokio::test]
    async fn all_failed_enters_outage_without_changing_selection() {
        let state = stable(2);
        let start = Instant::now();
        state.record_differential_success(0, 1, start).await;
        state.enter_outage(start + Duration::from_secs(1)).await;
        assert_eq!(state.selected().await, 0);
        assert_eq!(state.failure_count().await, 1);
        assert_eq!(
            state.decide(start + Duration::from_millis(1500)).await,
            RequestDecision::Reject
        );
        assert_eq!(
            state.decide(start + Duration::from_secs(2)).await,
            RequestDecision::ProbeOnly
        );
    }

    #[tokio::test]
    async fn repeated_total_outage_never_changes_the_pinned_actor() {
        let state = stable(2);
        let start = Instant::now();
        state.enter_outage(start).await;
        for attempt in 0..OUTAGE_MAX_ATTEMPTS {
            state
                .record_outage_probe_failure(start + Duration::from_secs(u64::from(attempt + 1)))
                .await;
        }
        assert_eq!(state.selected().await, 0);
        assert_eq!(state.failure_count().await, 0);
    }

    #[tokio::test]
    async fn backup_only_recovery_still_requires_three_differential_rounds() {
        let state = stable(2);
        let start = Instant::now();
        for offset in [0, 15] {
            state
                .enter_outage(start + Duration::from_secs(offset))
                .await;
            state
                .record_outage_probe_success(1, start + Duration::from_secs(offset))
                .await;
            assert_eq!(state.selected().await, 0);
        }
        state.enter_outage(start + Duration::from_secs(30)).await;
        state
            .record_outage_probe_success(1, start + Duration::from_secs(30))
            .await;
        assert_eq!(state.selected().await, 1);
    }

    #[tokio::test]
    async fn pinned_actor_success_clears_degradation_evidence() {
        let state = stable(2);
        let start = Instant::now();
        state.record_differential_success(0, 1, start).await;
        state
            .record_differential_success(0, 1, start + Duration::from_secs(15))
            .await;
        assert_eq!(state.failure_count().await, 2);

        state.record_selected_success(0).await;
        assert_eq!(state.failure_count().await, 0);
        assert_eq!(state.selected().await, 0);
    }

    #[tokio::test]
    async fn recovery_requires_three_spaced_successes() {
        let state = stable(2);
        let start = Instant::now();
        for offset in [0, 15, 30] {
            state
                .record_differential_success(0, 1, start + Duration::from_secs(offset))
                .await;
        }
        assert_eq!(state.selected().await, 1);
        for offset in [45, 60] {
            state
                .record_differential_success(1, 0, start + Duration::from_secs(offset))
                .await;
        }
        assert_eq!(state.selected().await, 1);
        state
            .record_differential_success(1, 0, start + Duration::from_secs(75))
            .await;
        assert_eq!(state.selected().await, 0);
    }

    #[tokio::test]
    async fn only_one_comparative_attempt_is_in_flight() {
        let state = stable(2);
        let permit = state.try_attempt_gate().expect("first permit");
        assert!(state.try_attempt_gate().is_none());
        drop(permit);
        assert!(state.try_attempt_gate().is_some());
    }

    #[tokio::test]
    async fn runtime_gate_is_shared_by_independent_groups() {
        let gate = std::sync::Arc::new(Mutex::new(()));
        let first = StableFailover::new(2, gate.clone());
        let second = StableFailover::new(3, gate);
        let permit = first.try_attempt_gate().expect("first group permit");
        assert!(second.try_attempt_gate().is_none());
        drop(permit);
        assert!(second.try_attempt_gate().is_some());
    }

    #[tokio::test]
    async fn outage_budget_enters_dormant_and_half_opens_only_after_five_minutes() {
        let state = stable(2);
        let start = Instant::now();
        state.enter_outage(start).await;
        for attempt in 0..OUTAGE_MAX_ATTEMPTS {
            state
                .record_outage_probe_failure(start + Duration::from_secs(u64::from(attempt + 1)))
                .await;
        }
        let dormant_at = start + Duration::from_secs(u64::from(OUTAGE_MAX_ATTEMPTS));
        assert_eq!(
            state.decide(dormant_at + Duration::from_secs(299)).await,
            RequestDecision::Reject
        );
        assert_eq!(
            state.decide(dormant_at + Duration::from_secs(300)).await,
            RequestDecision::ProbeOnly
        );
    }
}
