//! Spawn miner binaries, restart policy by exit code, shutdown fan-out.

use crate::config::launch::LaunchEntry;
use crate::miner::process::spawn_supervised_child;
use crate::miner::SessionGate;
use crate::types::log::LogLevel;
use std::collections::VecDeque;
use std::time::Duration;
use tokio::sync::watch;

/// Restart decision for a miner child exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restart {
    /// Exit 0: respawn when jobs exist.
    OnDemand,
    /// 64/69/77: operator/env/token error — do not respawn.
    Never,
    /// 70 or signal: exponential backoff + failure budget.
    Backoff,
}

/// Map a process exit code to the coordinator restart policy.
#[must_use]
pub fn restart_policy(exit_code: i32) -> Restart {
    match exit_code {
        0 => Restart::OnDemand,
        // 2 is clap's usage error: the argv this coordinator builds does not
        // match the binary it launched (a miner predating `--device`, or a
        // `binary =` override whose CLI differs). Respawning cannot fix an
        // argv mismatch, so fail loud and once instead of crash-looping until
        // the failure budget marks the miner unhealthy.
        2 | 64 | 69 | 77 => Restart::Never,
        // 70 (crash), negative codes (signals), and anything else → backoff.
        _ => Restart::Backoff,
    }
}

/// What the supervisor should do after a child exits, once backoff and the
/// failure budget are applied on top of the raw [`restart_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartAction {
    /// Clean exit (0): respawn when a job is available. Resets backoff.
    OnDemand,
    /// Operator/env/token error (64/69/77): do not respawn.
    Never,
    /// Crash/signal: respawn after this many milliseconds of backoff.
    Backoff(u64),
    /// Too many crashes inside the window: stop respawning, mark unhealthy.
    Unhealthy,
}

/// Backoff + failure-budget knobs for a crashing miner.
#[derive(Debug, Clone, Copy)]
pub struct BackoffPolicy {
    /// First backoff delay; doubles per consecutive crash.
    pub base_ms: u64,
    /// Ceiling for the doubling.
    pub max_ms: u64,
    /// Crashes allowed within `window_ms` before the miner is marked unhealthy.
    pub budget: usize,
    /// Sliding window over which crashes are counted.
    pub window_ms: u64,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base_ms: 500,
            max_ms: 30_000,
            budget: 5,
            window_ms: 60_000,
        }
    }
}

/// Per-miner restart bookkeeping: exponential backoff with a sliding-window
/// failure budget. Pure and time-injected (`now_ms`) so it is unit-testable
/// without a clock.
#[derive(Debug)]
pub struct RestartTracker {
    policy: BackoffPolicy,
    /// Consecutive crash count driving the exponential delay; reset by a clean
    /// exit.
    consecutive: u32,
    /// Crash timestamps still inside the window.
    crashes: VecDeque<u64>,
}

impl RestartTracker {
    /// Create a tracker with the given backoff policy.
    #[must_use]
    pub fn new(policy: BackoffPolicy) -> Self {
        Self {
            policy,
            consecutive: 0,
            crashes: VecDeque::new(),
        }
    }

    /// Record a child exit at `now_ms` and decide what to do next.
    pub fn on_exit(&mut self, exit_code: i32, now_ms: u64) -> RestartAction {
        match restart_policy(exit_code) {
            Restart::OnDemand => {
                self.consecutive = 0;
                RestartAction::OnDemand
            }
            Restart::Never => RestartAction::Never,
            Restart::Backoff => {
                let cutoff = now_ms.saturating_sub(self.policy.window_ms);
                while self.crashes.front().is_some_and(|&t| t < cutoff) {
                    let _ = self.crashes.pop_front();
                }
                self.crashes.push_back(now_ms);
                if self.crashes.len() > self.policy.budget {
                    return RestartAction::Unhealthy;
                }
                // 2^consecutive * base, saturating and capped at max.
                let shift = self.consecutive.min(16);
                let delay = self
                    .policy
                    .base_ms
                    .saturating_mul(1u64 << shift)
                    .min(self.policy.max_ms);
                self.consecutive = self.consecutive.saturating_add(1);
                RestartAction::Backoff(delay)
            }
        }
    }
}

/// Supervise one miner for the run: (re)spawn per the exit-code policy with
/// backoff + failure budget, re-queue its in-flight + staged jobs to the router
/// on a crash, remove it from the router once it is given up on (`Never` or
/// `Unhealthy`, or a failed spawn), and send an in-band `Shutdown` (then kill
/// after grace) once `stop` flips true.
pub async fn supervise_miner<G: SessionGate>(
    entry: LaunchEntry,
    sock_uri: String,
    gate: G,
    policy: BackoffPolicy,
    grace_ms: u32,
    log_level: LogLevel,
    mut stop: watch::Receiver<bool>,
) {
    let mut tracker = RestartTracker::new(policy);
    let start = tokio::time::Instant::now();

    loop {
        let Some(mut child) = spawn_miner(&entry, &sock_uri, &gate, log_level).await else {
            break;
        };

        // Run until the child exits on its own or shutdown is requested.
        let exited = tokio::select! {
            status = child.wait() => Some(status),
            _ = stop.changed() => None,
        };

        let Some(status) = exited else {
            shutdown_child(&gate, &entry.miner_id, grace_ms, &mut child).await;
            break;
        };

        let code = status.ok().and_then(|s| s.code()).unwrap_or(-1);
        log_exit(&entry.miner_id, code);

        #[expect(
            clippy::cast_possible_truncation,
            reason = "elapsed ms since process start fits u64 for supervisor lifetime"
        )]
        let now_ms = start.elapsed().as_millis() as u64;
        let action = tracker.on_exit(code, now_ms);

        if !reclaim_jobs(&gate, &entry.miner_id, action, code).await {
            break;
        }
        if !wait_before_restart(&entry.miner_id, action, policy, &mut stop).await {
            break;
        }
    }
}

/// Issue a fresh session token and spawn the miner subprocess.
///
/// Retires the miner and returns `None` if spawning fails.
async fn spawn_miner<G: SessionGate>(
    entry: &LaunchEntry,
    sock_uri: &str,
    gate: &G,
    log_level: LogLevel,
) -> Option<tokio::process::Child> {
    // A fresh token per spawn; the session server must expect it.
    let token = gate.expect(&entry.miner_id).await;
    let child = match spawn_supervised_child(entry, &token, sock_uri, log_level) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(miner = %entry.miner_id, binary = %entry.binary, error = %e, "miner spawn failed");
            gate.retire(&entry.miner_id).await;
            return None;
        }
    };
    tracing::info!(
        miner = %entry.miner_id,
        binary = %entry.binary,
        pid = %crate::observe::logging::display_option(child.id()),
        "miner spawned"
    );
    Some(child)
}

/// Graceful shutdown: send in-band `Shutdown`, wait grace, then ensure dead.
async fn shutdown_child<G: SessionGate>(
    gate: &G,
    miner_id: &str,
    grace_ms: u32,
    child: &mut tokio::process::Child,
) {
    gate.request_shutdown(miner_id, grace_ms).await;
    let _ = tokio::time::timeout(
        Duration::from_millis(u64::from(grace_ms) + 500),
        child.wait(),
    )
    .await;
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Log a child exit. A miner dying is never routine: exit 0 is a clean stop,
/// anything else cost this coordinator a backend.
fn log_exit(miner_id: &str, code: i32) {
    if code == 0 {
        tracing::info!(miner = %miner_id, "miner exited cleanly");
    } else {
        tracing::warn!(miner = %miner_id, code, "miner exited");
    }
}

/// Self-exit (crash or clean): return this miner's in-flight + staged jobs to
/// the router. A clean exit (code 0) can still leave in-flight jobs — the
/// Shutdown drain has a grace timeout — so reclaim regardless of code, or
/// `inflight` leaks and any mempool order is silently lost. A miner we will
/// not restart also leaves the router, or work keeps staging onto a queue
/// nobody drains.
///
/// Returns `false` when the miner is given up on.
async fn reclaim_jobs<G: SessionGate>(
    gate: &G,
    miner_id: &str,
    action: RestartAction,
    code: i32,
) -> bool {
    match action {
        RestartAction::OnDemand | RestartAction::Backoff(_) => {
            gate.reclaim(miner_id).await;
            true
        }
        RestartAction::Never | RestartAction::Unhealthy => {
            gate.retire(miner_id).await;
            tracing::warn!(miner = %miner_id, code, "miner not restarting");
            false
        }
    }
}

/// Wait out the delay `action` asks for before the next spawn, honouring
/// `stop` during the wait.
///
/// Returns `false` when shutdown is requested or `action` does not restart.
async fn wait_before_restart(
    miner_id: &str,
    action: RestartAction,
    policy: BackoffPolicy,
    stop: &mut watch::Receiver<bool>,
) -> bool {
    let delay = match action {
        // Guard against a busy respawn loop on an immediate clean exit; the
        // live loop (quip-agm) refines this to "respawn only when jobs exist".
        RestartAction::OnDemand => policy.base_ms,
        RestartAction::Backoff(delay) => {
            tracing::info!(miner = %miner_id, delay_ms = delay, "restarting miner after backoff");
            delay
        }
        RestartAction::Never | RestartAction::Unhealthy => return false,
    };
    tokio::select! {
        () = tokio::time::sleep(Duration::from_millis(delay)) => true,
        _ = stop.changed() => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exit codes map to a restart policy, and an operator error never
    /// restarts through the tracker either.
    #[test]
    fn restart_policy_matches_exit_codes() {
        for code in [64, 69, 77, 2] {
            assert!(matches!(restart_policy(code), Restart::Never), "{code}");
            assert_eq!(tracker().on_exit(code, 0), RestartAction::Never, "{code}");
        }
        assert!(matches!(restart_policy(0), Restart::OnDemand));
        assert!(matches!(restart_policy(70), Restart::Backoff));
        assert!(matches!(restart_policy(-9), Restart::Backoff)); // SIGKILL
    }

    fn tracker() -> RestartTracker {
        RestartTracker::new(BackoffPolicy {
            base_ms: 500,
            max_ms: 4_000,
            budget: 3,
            window_ms: 10_000,
        })
    }

    #[test]
    fn clean_exit_is_on_demand_and_resets_backoff() {
        let mut t = tracker();
        assert_eq!(t.on_exit(70, 0), RestartAction::Backoff(500));
        assert_eq!(t.on_exit(70, 100), RestartAction::Backoff(1000));
        // A clean exit clears the consecutive-crash count…
        assert_eq!(t.on_exit(0, 200), RestartAction::OnDemand);
        // …so the next crash's delay starts from base again.
        assert_eq!(t.on_exit(70, 300), RestartAction::Backoff(500));
    }

    #[test]
    fn backoff_doubles_and_caps_at_max() {
        // The default tracker's budget of 3 crashes trips Unhealthy before the
        // cap, so a wide budget and window exercise the cap directly.
        let mut t2 = RestartTracker::new(BackoffPolicy {
            base_ms: 500,
            max_ms: 4_000,
            budget: 100,
            window_ms: 1_000_000,
        });
        let delays: Vec<RestartAction> = (0..6).map(|i| t2.on_exit(70, i)).collect();
        assert_eq!(
            delays,
            vec![
                RestartAction::Backoff(500),
                RestartAction::Backoff(1000),
                RestartAction::Backoff(2000),
                RestartAction::Backoff(4000), // capped
                RestartAction::Backoff(4000),
                RestartAction::Backoff(4000),
            ]
        );
    }

    #[test]
    fn failure_budget_trips_unhealthy_then_window_slides() {
        let mut t = tracker(); // budget 3 within 10s
        assert!(matches!(t.on_exit(70, 0), RestartAction::Backoff(_)));
        assert!(matches!(t.on_exit(70, 1_000), RestartAction::Backoff(_)));
        assert!(matches!(t.on_exit(70, 2_000), RestartAction::Backoff(_)));
        // 4th crash inside the 10s window exhausts the budget.
        assert_eq!(t.on_exit(70, 3_000), RestartAction::Unhealthy);
        // Far in the future the window has slid clear; a crash is allowed again.
        assert!(matches!(t.on_exit(70, 100_000), RestartAction::Backoff(_)));
    }
}
