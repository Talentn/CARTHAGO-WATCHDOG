use std::time::Duration;

use carthago_proto::v1::FindingCode;
use carthago_sched::{Ctx, Job, JobBudget, Step};

use crate::input;
use crate::seen::{fnv1a, Seen};

/// Periodically snapshots user-mode mouse Raw Input (`WM_INPUT`) and HID profile metadata
/// collected by [`crate::input::InputMonitor`], emitting a sanitized
/// `FINDING_CODE_INPUT_ANOMALY` finding only when bounded thresholds are exceeded.
pub struct InputForensics {
    last_injected: u64,
    seen: Seen,
}

impl InputForensics {
    pub fn new() -> Self {
        Self {
            last_injected: 0,
            seen: Seen::new(32),
        }
    }
}

impl Default for InputForensics {
    fn default() -> Self {
        Self::new()
    }
}

impl Job for InputForensics {
    fn name(&self) -> &'static str {
        "input_forensics"
    }

    fn budget(&self) -> JobBudget {
        JobBudget {
            period_gameplay: Some(Duration::from_secs(15)),
            period_idle: Some(Duration::from_secs(30)),
            max_step: Duration::from_micros(400),
            max_cpu_per_run: Duration::from_millis(3),
            share: 0.02,
            priority: 2,
        }
    }

    fn begin(&mut self) {}

    fn step(&mut self, ctx: &Ctx<'_>) -> Step {
        let c = input::counters();
        let total_inj = c.injected.saturating_add(c.lower_il_injected);
        let delta = total_inj
            .saturating_sub(self.last_injected)
            .min(u32::MAX as u64) as u32;
        self.last_injected = total_inj;

        if let Some(rep) = input::snapshot_raw_input(delta) {
            let key = fnv1a(&[&rep.flags.to_le_bytes(), rep.summary.as_bytes()]);
            if self.seen.first(key) {
                ctx.report_detail(
                    FindingCode::InputAnomaly as u32,
                    rep.flags,
                    rep.metrics,
                    &rep.summary,
                );
            }
        }
        Step::Done
    }
}
