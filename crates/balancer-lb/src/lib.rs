use balancer_config::{Algorithm, PoolConfig};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

#[derive(Debug)]
pub struct Endpoint {
    pub origin: String,
    pub weight: u32,
    healthy: AtomicBool,
    observed: AtomicBool,
    verified: AtomicBool,
    passive: Mutex<Passive>,
    active: AtomicUsize,
}

#[derive(Debug)]
struct Passive {
    consecutive_failures: u32,
    ejected_until: Option<Instant>,
    half_open_in_flight: bool,
    half_open_generation: u64,
}

impl Endpoint {
    pub fn is_healthy(&self) -> bool {
        if !self.healthy.load(Ordering::Acquire) {
            return false;
        }
        let passive = self.passive.lock().unwrap_or_else(|e| e.into_inner());
        !passive
            .ejected_until
            .is_some_and(|until| Instant::now() < until)
    }

    /// Whether this endpoint can be selected, including one half-open trial
    /// after a passive-ejection cooldown has elapsed.
    fn can_select(&self) -> bool {
        let passive = self.passive.lock().unwrap_or_else(|e| e.into_inner());
        match passive.ejected_until {
            Some(until) if Instant::now() < until => false,
            Some(_) => !passive.half_open_in_flight,
            None => self.healthy.load(Ordering::Acquire),
        }
    }

    /// Reserve a normal or half-open selection. A half-open endpoint admits
    /// exactly one trial request until that request reports success/failure or
    /// its lease is dropped.
    fn reserve_selection(&self) -> Option<Option<u64>> {
        let mut passive = self.passive.lock().unwrap_or_else(|e| e.into_inner());
        match passive.ejected_until {
            Some(until) if Instant::now() < until => None,
            Some(_) => {
                if passive.half_open_in_flight {
                    None
                } else {
                    passive.half_open_in_flight = true;
                    passive.half_open_generation = passive.half_open_generation.wrapping_add(1);
                    Some(Some(passive.half_open_generation))
                }
            }
            None if self.healthy.load(Ordering::Acquire) => Some(None),
            None => None,
        }
    }
    /// Unlike routing eligibility, readiness requires verified reachability.
    pub fn is_ready(&self) -> bool {
        self.verified.load(Ordering::Acquire) && self.is_healthy()
    }
    pub fn has_observation(&self) -> bool {
        self.observed.load(Ordering::Acquire)
    }
    pub fn has_verification(&self) -> bool {
        self.verified.load(Ordering::Acquire)
    }
    pub fn set_healthy(&self, value: bool) {
        self.observed.store(true, Ordering::Release);
        if !value {
            self.verified.store(false, Ordering::Release);
            self.healthy.store(false, Ordering::Release);
            return;
        }

        let mut state = self.passive.lock().unwrap_or_else(|e| e.into_inner());
        // A successful active probe cannot bypass an outstanding passive
        // cooldown. The first successful probe after cooldown restores health.
        if state
            .ejected_until
            .is_some_and(|until| Instant::now() < until)
        {
            return;
        }
        state.consecutive_failures = 0;
        state.ejected_until = None;
        state.half_open_in_flight = false;
        self.verified.store(true, Ordering::Release);
        self.healthy.store(true, Ordering::Release);
    }
    pub fn observe_success(&self) {
        self.observed.store(true, Ordering::Release);
        let mut state = self.passive.lock().unwrap_or_else(|e| e.into_inner());
        // Ignore late successes from requests already in flight when an
        // endpoint was ejected. Only a post-cooldown half-open trial (or an
        // observation after the cooldown) can re-verify the endpoint.
        if state
            .ejected_until
            .is_some_and(|until| Instant::now() < until)
            && !state.half_open_in_flight
        {
            return;
        }
        state.consecutive_failures = 0;
        state.ejected_until = None;
        state.half_open_in_flight = false;
        self.verified.store(true, Ordering::Release);
        self.healthy.store(true, Ordering::Release);
    }
    /// Eject after three failures without replaying potentially unsafe requests.
    /// After the 15-second cooldown, only one half-open trial is selectable.
    pub fn observe_failure(&self) {
        self.observed.store(true, Ordering::Release);
        let mut state = self.passive.lock().unwrap_or_else(|e| e.into_inner());
        let was_ejected = state.ejected_until.is_some();
        if state.half_open_in_flight || was_ejected {
            state.half_open_in_flight = false;
            state.ejected_until = Some(Instant::now() + Duration::from_secs(15));
            state.consecutive_failures = 0;
            self.verified.store(false, Ordering::Release);
            self.healthy.store(false, Ordering::Release);
            return;
        }

        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        if state.consecutive_failures >= 3 {
            state.ejected_until = Some(Instant::now() + Duration::from_secs(15));
            state.consecutive_failures = 0;
            state.half_open_in_flight = false;
            self.verified.store(false, Ordering::Release);
            self.healthy.store(false, Ordering::Release);
        }
    }
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }
}

#[derive(Debug)]
pub struct Lease {
    endpoint: Arc<Endpoint>,
    half_open_generation: Option<u64>,
}
impl Lease {
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(generation) = self.half_open_generation {
            let mut passive = self
                .endpoint
                .passive
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // Cancellation before an outcome releases only this lease's slot;
            // a late drop must not clear a newer half-open trial.
            if passive.half_open_in_flight && passive.half_open_generation == generation {
                passive.half_open_in_flight = false;
            }
        }
        self.endpoint.active.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct Pool {
    algorithm: Algorithm,
    endpoints: Vec<Arc<Endpoint>>,
    cursor: AtomicUsize,
    selection: Mutex<()>,
    ring: Vec<(u64, usize)>,
}

fn hash(value: &[u8]) -> u64 {
    value.iter().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
    })
}

// FNV-1a followed by an avalanche mixer to distribute similar virtual node names.
fn ring_hash(value: &[u8]) -> u64 {
    let mut h = hash(value);
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51afd7ed558ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ceb9fe1a85ec53);
    h ^ (h >> 33)
}

impl Pool {
    pub fn new(config: &PoolConfig) -> Self {
        let endpoints: Vec<_> = config
            .endpoints
            .iter()
            .map(|e| {
                Arc::new(Endpoint {
                    origin: e.url.clone(),
                    weight: e.weight,
                    healthy: AtomicBool::new(config.health.is_none()),
                    observed: AtomicBool::new(false),
                    verified: AtomicBool::new(false),
                    passive: Mutex::new(Passive {
                        consecutive_failures: 0,
                        ejected_until: None,
                        half_open_in_flight: false,
                        half_open_generation: 0,
                    }),
                    active: AtomicUsize::new(0),
                })
            })
            .collect();
        let mut ring = Vec::new();
        if config.algorithm == Algorithm::ConsistentHash {
            for (i, e) in endpoints.iter().enumerate() {
                for replica in 0..(e.weight * 64) {
                    ring.push((ring_hash(format!("{}#{replica}", e.origin).as_bytes()), i));
                }
            }
            ring.sort_unstable();
        }
        Self {
            algorithm: config.algorithm,
            endpoints,
            cursor: AtomicUsize::new(0),
            selection: Mutex::new(()),
            ring,
        }
    }

    pub fn endpoints(&self) -> &[Arc<Endpoint>] {
        &self.endpoints
    }

    pub fn acquire(&self, key: &[u8]) -> Option<Lease> {
        self.acquire_excluding(key, &std::collections::HashSet::new())
    }

    pub fn acquire_excluding(
        &self,
        key: &[u8],
        excluded: &std::collections::HashSet<String>,
    ) -> Option<Lease> {
        let _guard = self.selection.lock().unwrap_or_else(|e| e.into_inner());
        // Health probes can race selection. Rebuild candidates if the chosen
        // endpoint changes state between eligibility and reservation.
        for _ in 0..self.endpoints.len() {
            let candidates: Vec<_> = self
                .endpoints
                .iter()
                .enumerate()
                .filter(|(_, e)| e.can_select() && !excluded.contains(&e.origin))
                .collect();
            if candidates.is_empty() {
                return None;
            }
            let cursor = self.cursor.fetch_add(1, Ordering::Relaxed);
            let index = match self.algorithm {
                Algorithm::RoundRobin => candidates[cursor % candidates.len()].0,
                Algorithm::WeightedRoundRobin => {
                    let total: usize = candidates.iter().map(|(_, e)| e.weight as usize).sum();
                    let mut slot = cursor % total;
                    let mut chosen = candidates[0].0;
                    for (i, e) in &candidates {
                        if slot < e.weight as usize {
                            chosen = *i;
                            break;
                        }
                        slot -= e.weight as usize;
                    }
                    chosen
                }
                Algorithm::LeastConnections => {
                    let start = cursor % candidates.len();
                    (0..candidates.len())
                        .map(|i| candidates[(i + start) % candidates.len()])
                        .min_by(|(_, a), (_, b)| {
                            ((a.active() as u128) * (b.weight as u128))
                                .cmp(&((b.active() as u128) * (a.weight as u128)))
                        })?
                        .0
                }
                Algorithm::ConsistentHash => {
                    let position = self.ring.partition_point(|(h, _)| *h < ring_hash(key));
                    (0..self.ring.len())
                        .map(|offset| self.ring[(position + offset) % self.ring.len()].1)
                        .find(|i| candidates.iter().any(|(j, _)| j == i))?
                }
            };
            let endpoint = Arc::clone(&self.endpoints[index]);
            if let Some(half_open_generation) = endpoint.reserve_selection() {
                endpoint.active.fetch_add(1, Ordering::Relaxed);
                return Some(Lease {
                    endpoint,
                    half_open_generation,
                });
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use balancer_config::EndpointConfig;
    fn pool(algorithm: Algorithm) -> Pool {
        Pool::new(&PoolConfig {
            algorithm,
            health: None,
            endpoints: vec![
                EndpointConfig {
                    url: "http://a".into(),
                    weight: 1,
                },
                EndpointConfig {
                    url: "http://b".into(),
                    weight: 3,
                },
            ],
        })
    }
    #[test]
    fn round_robin_and_failover() {
        let p = pool(Algorithm::RoundRobin);
        assert_eq!(p.acquire(b"").unwrap().endpoint().origin, "http://a");
        assert_eq!(p.acquire(b"").unwrap().endpoint().origin, "http://b");
        p.endpoints()[0].set_healthy(false);
        assert_eq!(p.acquire(b"").unwrap().endpoint().origin, "http://b");
        p.endpoints()[1].set_healthy(false);
        assert!(p.acquire(b"").is_none());
    }
    #[test]
    fn readiness_requires_observation_and_passive_ejection() {
        let p = pool(Algorithm::RoundRobin);
        let endpoint = &p.endpoints()[0];
        assert!(endpoint.is_healthy());
        assert!(!endpoint.is_ready());
        endpoint.observe_failure();
        assert!(endpoint.has_observation());
        assert!(!endpoint.is_ready());
        endpoint.observe_success();
        assert!(endpoint.is_ready());
        for _ in 0..3 {
            endpoint.observe_failure();
        }
        assert!(!endpoint.is_healthy());
        assert!(!endpoint.is_ready());
    }
    #[test]
    fn active_probe_starts_unready_until_first_success() {
        let config = PoolConfig {
            algorithm: Algorithm::RoundRobin,
            endpoints: vec![EndpointConfig {
                url: "http://a".into(),
                weight: 1,
            }],
            health: Some(balancer_config::HealthConfig {
                path: "/health".into(),
                interval_ms: 500,
                timeout_ms: 100,
                healthy_threshold: 1,
                unhealthy_threshold: 1,
            }),
        };
        let p = Pool::new(&config);
        assert!(p.acquire(b"").is_none());
        p.endpoints()[0].set_healthy(true);
        assert!(p.endpoints()[0].is_ready());
    }
    #[test]
    fn connection_retry_exclusion_preserves_health() {
        let p = pool(Algorithm::RoundRobin);
        let excluded = std::collections::HashSet::from(["http://a".to_string()]);
        assert_eq!(
            p.acquire_excluding(b"", &excluded)
                .unwrap()
                .endpoint()
                .origin,
            "http://b"
        );
        assert!(p.endpoints()[0].is_healthy());
    }
    #[test]
    fn weighted_distribution() {
        let p = pool(Algorithm::WeightedRoundRobin);
        let a = (0..100)
            .filter(|_| p.acquire(b"").unwrap().endpoint().origin == "http://a")
            .count();
        assert_eq!(a, 25);
    }
    #[test]
    fn least_connections_counts_open_leases() {
        let p = pool(Algorithm::LeastConnections);
        let a = p.acquire(b"").unwrap();
        let b = p.acquire(b"").unwrap();
        assert_ne!(a.endpoint().origin, b.endpoint().origin);
        assert_eq!(a.endpoint().active(), 1);
        drop(a);
        assert_eq!(p.endpoints()[0].active(), 0);
    }

    fn single_endpoint_pool() -> Pool {
        Pool::new(&PoolConfig {
            algorithm: Algorithm::RoundRobin,
            health: None,
            endpoints: vec![EndpointConfig {
                url: "http://only".into(),
                weight: 1,
            }],
        })
    }

    fn expire_passive_cooldown(endpoint: &Endpoint) {
        let mut passive = endpoint.passive.lock().unwrap_or_else(|e| e.into_inner());
        passive.ejected_until = Some(Instant::now() - Duration::from_secs(1));
    }

    #[test]
    fn passive_ejection_requires_a_fresh_half_open_success() {
        let pool = single_endpoint_pool();
        let endpoint = &pool.endpoints()[0];
        endpoint.observe_success();
        assert!(endpoint.is_ready());

        for _ in 0..3 {
            endpoint.observe_failure();
        }
        assert!(!endpoint.is_healthy());
        assert!(!endpoint.has_verification());
        assert!(pool.acquire(b"").is_none());

        expire_passive_cooldown(endpoint);
        // Expiring the timer alone must not restore verified health or readiness.
        assert!(!endpoint.is_healthy());
        assert!(!endpoint.is_ready());

        let first_trial = pool.acquire(b"").unwrap();
        assert!(pool.acquire(b"").is_none());
        drop(first_trial); // Cancellation releases the half-open slot.

        let recovered_trial = pool.acquire(b"").unwrap();
        endpoint.observe_success();
        drop(recovered_trial);
        assert!(endpoint.is_healthy());
        assert!(endpoint.has_verification());
        assert!(endpoint.is_ready());
        assert!(pool.acquire(b"").is_some());
    }

    #[test]
    fn failed_half_open_trial_restarts_the_ejection_cooldown() {
        let pool = single_endpoint_pool();
        let endpoint = &pool.endpoints()[0];
        for _ in 0..3 {
            endpoint.observe_failure();
        }
        expire_passive_cooldown(endpoint);

        let trial = pool.acquire(b"").unwrap();
        endpoint.observe_failure();
        drop(trial);

        assert!(!endpoint.is_healthy());
        assert!(!endpoint.has_verification());
        assert!(pool.acquire(b"").is_none());
    }


    #[test]
    fn active_probe_must_wait_for_passive_cooldown_before_reverification() {
        let pool = single_endpoint_pool();
        let endpoint = &pool.endpoints()[0];
        endpoint.observe_success();
        for _ in 0..3 {
            endpoint.observe_failure();
        }

        endpoint.set_healthy(true);
        assert!(!endpoint.is_healthy());
        assert!(!endpoint.has_verification());

        expire_passive_cooldown(endpoint);
        endpoint.set_healthy(true);
        assert!(endpoint.is_healthy());
        assert!(endpoint.has_verification());
        assert!(endpoint.is_ready());
    }

    #[test]
    fn late_half_open_lease_drop_cannot_release_a_newer_trial() {
        let pool = single_endpoint_pool();
        let endpoint = &pool.endpoints()[0];
        for _ in 0..3 {
            endpoint.observe_failure();
        }
        expire_passive_cooldown(endpoint);
        let old_trial = pool.acquire(b"").unwrap();

        // A successful independent observation completes the first trial,
        // but the lease is deliberately retained to exercise a late drop.
        endpoint.observe_success();
        for _ in 0..3 {
            endpoint.observe_failure();
        }
        expire_passive_cooldown(endpoint);
        let current_trial = pool.acquire(b"").unwrap();

        drop(old_trial);
        assert!(pool.acquire(b"").is_none());
        endpoint.observe_success();
        drop(current_trial);
        assert!(endpoint.is_ready());
    }

    #[test]
    fn hash_affinity_and_failover() {
        let p = pool(Algorithm::ConsistentHash);
        let first = p.acquire(b"client-1").unwrap().endpoint().origin.clone();
        assert_eq!(p.acquire(b"client-1").unwrap().endpoint().origin, first);
        p.endpoints()
            .iter()
            .find(|e| e.origin == first)
            .unwrap()
            .set_healthy(false);
        assert_ne!(p.acquire(b"client-1").unwrap().endpoint().origin, first);
    }
}
