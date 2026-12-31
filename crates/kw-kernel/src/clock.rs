// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Local time confidence and validity-window decisions.
//!
//! Offline devices cannot assume their wall clock is correct. The kernel records
//! explicit **time anchors** (a trusted instant plus an uncertainty bound) and
//! derives an interval `[earliest, latest]` from the latest anchor. Authorization
//! window decisions are made against that interval:
//!
//! | Situation | Decision |
//! | --------- | -------- |
//! | interval fully inside the window | admit |
//! | interval fully before `not_before` | reject `KW-1101` |
//! | interval fully after `expires_at` | reject `KW-1102` |
//! | interval overlaps a boundary | quarantine `KW-1104` under `STRICT`; may admit under `ALLOW_DEGRADED` with recorded `DEGRADED` confidence |
//! | no anchor at all | quarantine `KW-1103` |
//! | the window is empty (`not_before` after `expires_at`) | reject `KW-1102`, whatever the time |
//!
//! The model is deliberately conservative and **not** a cryptographic time
//! source. It bounds the damage from a wrong clock; it cannot prove the correct
//! time. Anchors come from an operator or, in a future gate, a verifiable
//! external source.

use kw_contract::{ErrorCode, TimeConfidence, TimePolicy};
use kw_storage::TimeAnchorRow;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Clock abstraction so tests can be deterministic and the kernel never reads
/// ambient time directly.
pub trait Clock: Send + Sync {
    /// Device wall-clock claim in Unix seconds (may be wrong).
    fn now_unix(&self) -> i64;
    /// Monotonic seconds since this clock was created (never goes backwards
    /// within a process lifetime).
    fn monotonic_seconds(&self) -> i64;
}

/// Production clock backed by the system wall clock and a monotonic base.
pub struct SystemClock {
    started: Instant,
    start_unix: i64,
}

impl SystemClock {
    pub fn new() -> Self {
        let start_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Self {
            started: Instant::now(),
            start_unix,
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        self.start_unix + self.started.elapsed().as_secs() as i64
    }

    fn monotonic_seconds(&self) -> i64 {
        self.started.elapsed().as_secs() as i64
    }
}

#[derive(Default)]
struct FixedClockState {
    unix: i64,
}

/// Deterministic clock for tests and scripted demos.
#[derive(Clone)]
pub struct FixedClock {
    state: Arc<Mutex<FixedClockState>>,
}

impl FixedClock {
    pub fn new(unix: i64) -> Self {
        Self {
            state: Arc::new(Mutex::new(FixedClockState { unix })),
        }
    }

    pub fn advance(&self, seconds: i64) {
        let mut state = self.state.lock().expect("fixed clock poisoned");
        state.unix = state.unix.saturating_add(seconds);
    }

    pub fn set(&self, unix: i64) {
        self.state.lock().expect("fixed clock poisoned").unix = unix;
    }
}

impl Clock for FixedClock {
    fn now_unix(&self) -> i64 {
        self.state.lock().expect("fixed clock poisoned").unix
    }

    fn monotonic_seconds(&self) -> i64 {
        0
    }
}

/// A bounded estimate of the current instant, with a confidence label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeAssessment {
    pub confidence: TimeConfidence,
    pub earliest_unix: i64,
    pub latest_unix: i64,
    pub anchor_source: Option<String>,
    pub uncertainty_seconds: i64,
}

impl TimeAssessment {
    /// Unbounded assessment used when no anchor exists.
    pub fn unverified() -> Self {
        Self {
            confidence: TimeConfidence::Unverified,
            earliest_unix: i64::MIN,
            latest_unix: i64::MAX,
            anchor_source: None,
            uncertainty_seconds: i64::MAX,
        }
    }

    /// Derive an assessment from the latest anchor and the device clock.
    ///
    /// Drift budget grows at 0.1% of elapsed wall time plus 5 seconds. A wall
    /// clock that moved backwards since the anchor was recorded makes the
    /// assessment `UNVERIFIED` because elapsed time cannot be bounded.
    pub fn from_anchor(anchor: Option<&TimeAnchorRow>, clock: &dyn Clock) -> Self {
        let Some(anchor) = anchor else {
            return Self::unverified();
        };
        let now = clock.now_unix();
        if now < anchor.recorded_at_unix {
            return Self {
                confidence: TimeConfidence::Unverified,
                earliest_unix: i64::MIN,
                latest_unix: i64::MAX,
                anchor_source: Some(anchor.source.clone()),
                uncertainty_seconds: i64::MAX,
            };
        }
        let elapsed = now - anchor.recorded_at_unix;
        let drift = elapsed / 1000 + 5;
        let uncertainty = anchor.uncertainty_seconds.max(0).saturating_add(drift);
        let confidence = if uncertainty <= 60 {
            TimeConfidence::TrustedAnchor
        } else {
            TimeConfidence::Degraded
        };
        Self {
            confidence,
            earliest_unix: anchor
                .anchored_at_unix
                .saturating_add(elapsed)
                .saturating_sub(uncertainty),
            latest_unix: anchor
                .anchored_at_unix
                .saturating_add(elapsed)
                .saturating_add(uncertainty),
            anchor_source: Some(anchor.source.clone()),
            uncertainty_seconds: uncertainty,
        }
    }

    pub fn is_unverified(&self) -> bool {
        self.confidence == TimeConfidence::Unverified
    }
}

/// Relation between the estimated interval and an authorization window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowCheck {
    Within,
    NotYetValid,
    Expired,
    BoundaryUncertain,
}

/// Pure interval/window comparison.
pub fn check_window(
    assessment: &TimeAssessment,
    not_before_unix: i64,
    expires_at_unix: i64,
) -> WindowCheck {
    // No time is inside, so no uncertainty about the time can help.
    if not_before_unix > expires_at_unix {
        return WindowCheck::Expired;
    }
    if assessment.is_unverified() {
        return WindowCheck::BoundaryUncertain;
    }
    if assessment.latest_unix < not_before_unix {
        WindowCheck::NotYetValid
    } else if assessment.earliest_unix > expires_at_unix {
        WindowCheck::Expired
    } else if assessment.earliest_unix >= not_before_unix
        && assessment.latest_unix <= expires_at_unix
    {
        WindowCheck::Within
    } else {
        WindowCheck::BoundaryUncertain
    }
}

/// Result of applying local time policy to a validity window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeDecision {
    /// Window is established; proceed with the recorded confidence.
    Proceed,
    /// Boundary is uncertain but the capability explicitly allows degraded time.
    ProceedDegraded,
    /// Retain the artifact but do not execute until time confidence improves.
    Quarantine(&'static str),
    /// Hard refusal (outside the window, not merely uncertain).
    Reject(ErrorCode),
}

/// Apply the capability's time policy to the estimated interval.
pub fn decide_time(
    assessment: &TimeAssessment,
    not_before_unix: i64,
    expires_at_unix: i64,
    policy: TimePolicy,
) -> TimeDecision {
    match check_window(assessment, not_before_unix, expires_at_unix) {
        WindowCheck::Within => TimeDecision::Proceed,
        WindowCheck::NotYetValid => TimeDecision::Reject(ErrorCode::NotYetValid),
        WindowCheck::Expired => TimeDecision::Reject(ErrorCode::Expired),
        WindowCheck::BoundaryUncertain if assessment.is_unverified() => {
            TimeDecision::Quarantine(ErrorCode::TimeUnverified.as_str())
        }
        WindowCheck::BoundaryUncertain => match policy {
            TimePolicy::AllowDegraded => TimeDecision::ProceedDegraded,
            TimePolicy::Strict => {
                TimeDecision::Quarantine(ErrorCode::TimeBoundaryUncertain.as_str())
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchor(recorded: i64, anchored: i64, uncertainty: i64) -> TimeAnchorRow {
        TimeAnchorRow {
            anchor_id: 1,
            source: "test".to_owned(),
            anchored_at_unix: anchored,
            uncertainty_seconds: uncertainty,
            recorded_at_unix: recorded,
        }
    }

    #[test]
    fn no_anchor_is_unverified() {
        let clock = FixedClock::new(1_800_000_000);
        let assessment = TimeAssessment::from_anchor(None, &clock);
        assert!(assessment.is_unverified());
        assert_eq!(
            decide_time(&assessment, 0, i64::MAX, TimePolicy::AllowDegraded),
            TimeDecision::Quarantine("KW-1103")
        );
    }

    #[test]
    fn fresh_anchor_is_trusted() {
        let clock = FixedClock::new(1_800_000_000);
        let assessment =
            TimeAssessment::from_anchor(Some(&anchor(1_799_999_990, 1_799_999_990, 5)), &clock);
        assert_eq!(assessment.confidence, TimeConfidence::TrustedAnchor);
        assert_eq!(assessment.uncertainty_seconds, 10);
        assert_eq!(assessment.earliest_unix, 1_800_000_000 - 10);
        assert_eq!(assessment.latest_unix, 1_800_000_000 + 10);
    }

    #[test]
    fn old_anchor_degrades() {
        let clock = FixedClock::new(1_800_000_000);
        let day = 86_400;
        let assessment = TimeAssessment::from_anchor(
            Some(&anchor(1_800_000_000 - day, 1_800_000_000 - day, 30)),
            &clock,
        );
        assert_eq!(assessment.confidence, TimeConfidence::Degraded);
        assert!(assessment.uncertainty_seconds > 60);
        assert_eq!(
            assessment.earliest_unix,
            1_800_000_000 - 30 - (day / 1000 + 5)
        );
    }

    #[test]
    fn backwards_wall_clock_is_unverified() {
        let clock = FixedClock::new(500);
        let assessment = TimeAssessment::from_anchor(Some(&anchor(1000, 1000, 5)), &clock);
        assert!(assessment.is_unverified());
    }

    #[test]
    fn window_relations() {
        let assessment = TimeAssessment {
            confidence: TimeConfidence::TrustedAnchor,
            earliest_unix: 100,
            latest_unix: 110,
            anchor_source: None,
            uncertainty_seconds: 5,
        };
        assert_eq!(check_window(&assessment, 50, 200), WindowCheck::Within);
        assert_eq!(check_window(&assessment, 100, 200), WindowCheck::Within);
        assert_eq!(
            check_window(&assessment, 106, 200),
            WindowCheck::BoundaryUncertain
        );
        assert_eq!(
            check_window(&assessment, 50, 105),
            WindowCheck::BoundaryUncertain
        );
        assert_eq!(
            check_window(&assessment, 200, 300),
            WindowCheck::NotYetValid
        );
        assert_eq!(check_window(&assessment, 0, 90), WindowCheck::Expired);
        assert_eq!(
            decide_time(&assessment, 106, 200, TimePolicy::Strict),
            TimeDecision::Quarantine("KW-1104")
        );
        assert_eq!(
            decide_time(&assessment, 106, 200, TimePolicy::AllowDegraded),
            TimeDecision::ProceedDegraded
        );
        assert_eq!(
            decide_time(&assessment, 200, 300, TimePolicy::Strict),
            TimeDecision::Reject(ErrorCode::NotYetValid)
        );
        assert_eq!(
            decide_time(&assessment, 0, 90, TimePolicy::Strict),
            TimeDecision::Reject(ErrorCode::Expired)
        );
        assert_eq!(
            decide_time(&assessment, 50, 200, TimePolicy::Strict),
            TimeDecision::Proceed
        );
    }

    #[test]
    fn an_empty_window_is_refused_at_any_time() {
        let mut assessment = TimeAssessment::unverified();
        for (earliest, latest) in [
            (i64::MIN, i64::MAX),
            (0, 1000),
            (0, 10),
            (600, 900),
            (450, 460),
        ] {
            for policy in [TimePolicy::Strict, TimePolicy::AllowDegraded] {
                let decision = decide_time(&assessment, 500, 400, policy);
                assert_eq!(decision, TimeDecision::Reject(ErrorCode::Expired));
            }
            assessment.confidence = TimeConfidence::Degraded;
            (assessment.earliest_unix, assessment.latest_unix) = (earliest, latest);
        }
        // One second is not empty.
        (assessment.earliest_unix, assessment.latest_unix) = (400, 400);
        let decision = decide_time(&assessment, 400, 400, TimePolicy::Strict);
        assert_eq!(decision, TimeDecision::Proceed);
    }

    #[test]
    fn system_clock_moves_forward() {
        let clock = SystemClock::new();
        let first = clock.monotonic_seconds();
        let second = clock.monotonic_seconds();
        assert!(second >= first);
        assert!(clock.now_unix() > 1_700_000_000);
    }
}
