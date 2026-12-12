use std::time::{Duration, Instant};

/// Tracks inactivity, session expiry, and authentication retry limits.
pub struct Session {
    pub session_ttl: Duration,
    pub last_activity: Instant,
    pub failed_attempts: u32,
    pub max_failed_attempts: u32,
    pub lockout_until: Option<Instant>,
}

impl Session {
    pub fn new(session_ttl: Duration) -> Self {
        Self {
            session_ttl,
            last_activity: Instant::now(),
            failed_attempts: 0,
            max_failed_attempts: 5,
            lockout_until: None,
        }
    }

    pub fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    /// A zero TTL disables automatic inactivity locking.
    pub fn is_expired(&self) -> bool {
        self.session_ttl != Duration::ZERO && self.last_activity.elapsed() >= self.session_ttl
    }

    pub fn can_attempt(&mut self) -> bool {
        if let Some(until) = self.lockout_until {
            if Instant::now() < until {
                return false;
            }
            self.lockout_until = None;
            self.failed_attempts = 0;
        }
        true
    }

    pub fn record_failure(&mut self) {
        self.failed_attempts += 1;
        if self.failed_attempts >= self.max_failed_attempts {
            self.lockout_until = Some(Instant::now() + Duration::from_secs(30));
            self.failed_attempts = 0;
        }
    }

    pub fn record_success(&mut self) {
        self.failed_attempts = 0;
        self.lockout_until = None;
        self.touch();
    }
}
