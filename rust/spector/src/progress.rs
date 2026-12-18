//! Progress events and the probe clock.
//!
//! With `SPECTOR_PROGRESS=1` the verifier prints one JSON line per event on standard error,
//! after a fixed marker, so a controller's watchdog and this process's own clock follow the
//! same events. The report goes to standard output and is never mixed with them.

use std::cell::Cell;
use std::time::{Duration, Instant};

pub const MARKER: &str = "@@SPECTOR_PROGRESS@@";

/// After the first sink signal the probe deadline is extended once, to this many budgets.
/// Measured on 230 verified exploits of the JavaScript adapter: 95% reproduced within 10 s
/// of the first signal, the slowest within 241 s.
const SIGNAL_BUDGETS: u32 = 2;

pub struct Progress {
    started: Instant,
    enabled: bool,
    debug: bool,
    /// Seconds a candidate may probe after `app_ready` without a sink signal.
    budget: Option<Duration>,
    deadline: Cell<Option<Instant>>,
    extended: Cell<bool>,
}

impl Progress {
    pub fn from_env() -> Progress {
        let flag = |name: &str| std::env::var(name).is_ok_and(|value| !value.is_empty() && value != "0");
        let budget = std::env::var("SPECTOR_PROBE_BUDGET_S")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|seconds| *seconds > 0)
            .map(Duration::from_secs);
        Progress::new(flag("SPECTOR_PROGRESS"), flag("SPECTOR_DEBUG"), budget)
    }

    pub fn new(enabled: bool, debug: bool, budget: Option<Duration>) -> Progress {
        Progress {
            started: Instant::now(),
            enabled,
            debug,
            budget,
            deadline: Cell::new(None),
            extended: Cell::new(false),
        }
    }

    pub fn event(&self, event: &str, fingerprint: Option<&str>, evidence: Option<&str>, duration: Option<Duration>) {
        match event {
            // Probing time starts when the application listens.
            "app_ready" => {
                self.deadline.set(self.budget.map(|budget| Instant::now() + budget));
                self.extended.set(false);
            }
            // An answered request is activity, not evidence: only a sink signal extends.
            "positive_evidence" if evidence != Some("route_reachable") && !self.extended.get() => {
                if let Some(budget) = self.budget {
                    self.deadline.set(Some(Instant::now() + budget * SIGNAL_BUDGETS));
                    self.extended.set(true);
                }
            }
            "fix_started" => self.deadline.set(None),
            _ => {}
        }
        if !self.enabled {
            return;
        }
        print(self.started, event, fingerprint, evidence, duration);
    }

    /// True once the probe budget is spent. Checked before every sandbox call, not only
    /// before a request: marker reads and file checks are sandbox calls too.
    pub fn exhausted(&self) -> bool {
        self.deadline.get().is_some_and(|deadline| Instant::now() >= deadline)
    }

    pub fn budget_seconds(&self) -> Option<u64> {
        self.budget.map(|budget| budget.as_secs())
    }

    pub fn debug(&self, message: impl AsRef<str>) {
        if self.debug {
            eprintln!("[verify] {}", message.as_ref());
        }
    }
}

fn print(started: Instant, event: &str, fingerprint: Option<&str>, evidence: Option<&str>, duration: Option<Duration>) {
    let mut record = serde_json::json!({
        "schema": 1,
        "event": event,
        "elapsed_ms": started.elapsed().as_millis() as u64,
    });
    if let Some(fingerprint) = fingerprint {
        record["fingerprint"] = fingerprint.into();
    }
    if let Some(evidence) = evidence {
        record["evidence"] = evidence.into();
    }
    if let Some(duration) = duration {
        record["duration_ms"] = (duration.as_millis() as u64).into();
    }
    eprintln!("{MARKER}{record}");
}

/// An event of something that has no `Progress` at hand (a sandbox or a scan waiting for one
/// of the host's slots), printed as `Progress` prints one when `SPECTOR_PROGRESS` asks for them.
/// `waiting` (the evidence says for what) and `waited` (its duration) bracket a wait, which a
/// controller does not count against the stage's time limit.
pub fn announce(event: &str, evidence: Option<&str>, duration: Option<Duration>) {
    static STARTED: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let started = *STARTED.get_or_init(Instant::now);
    if std::env::var("SPECTOR_PROGRESS").is_ok_and(|value| !value.is_empty() && value != "0") {
        print(started, event, None, evidence, duration);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clock_starts_at_app_ready_and_a_sink_signal_extends_it_once() {
        let progress = Progress::new(false, false, Some(Duration::from_millis(40)));
        assert!(!progress.exhausted(), "no deadline before the application is ready");
        progress.event("app_ready", None, None, None);
        progress.event("positive_evidence", None, Some("route_reachable"), None);
        std::thread::sleep(Duration::from_millis(60));
        assert!(progress.exhausted(), "an answered request earns no extension");

        progress.event("app_ready", None, None, None);
        progress.event("positive_evidence", None, Some("sink_hit"), None);
        std::thread::sleep(Duration::from_millis(60));
        assert!(!progress.exhausted(), "a sink signal doubles the budget");
        progress.event("positive_evidence", None, Some("sink_hit"), None);
        std::thread::sleep(Duration::from_millis(40));
        assert!(progress.exhausted(), "the extension is granted once");
    }

    #[test]
    fn no_budget_means_no_deadline_and_the_fix_stage_lifts_it() {
        let unbounded = Progress::new(false, false, None);
        unbounded.event("app_ready", None, None, None);
        assert!(!unbounded.exhausted());
        let bounded = Progress::new(false, false, Some(Duration::from_millis(1)));
        bounded.event("app_ready", None, None, None);
        std::thread::sleep(Duration::from_millis(5));
        assert!(bounded.exhausted());
        bounded.event("fix_started", None, None, None);
        assert!(!bounded.exhausted());
    }
}
