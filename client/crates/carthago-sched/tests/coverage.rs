//! What the scheduler tells the gateway about its own coverage: passes that could not
//! observe, a worker that is not running, and challenges only the worker can answer.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use carthago_sched::{
    drive_report, Answer, AnswerStatus, Challenge, Config, Ctx, FailReason, Job, JobBudget,
    Responder, Scheduler, Step, CHALLENGE_RUN_JOB,
};

fn cfg() -> Config {
    Config {
        cpu_fraction_gameplay: 0.5,
        hitch_guard: None,
        eco_qos: false,
        idle_max_sleep: Duration::from_millis(5),
        ..Config::default()
    }
}

fn budget(period: Duration) -> JobBudget {
    JobBudget {
        period_gameplay: Some(period),
        period_idle: None,
        max_step: Duration::from_micros(200),
        max_cpu_per_run: Duration::from_millis(50),
        share: 0.5,
        priority: 0,
    }
}

/// A job whose passes observe or fail as the test says, and that counts the passes begun.
struct Probe {
    name: &'static str,
    period: Duration,
    fail: Option<FailReason>,
    begun: Arc<AtomicU64>,
    /// Steps of one pass; the pass holds at the first while `hold` is set.
    hold: Arc<AtomicBool>,
}

impl Probe {
    fn new(name: &'static str, period: Duration) -> Self {
        Self {
            name,
            period,
            fail: None,
            begun: Arc::default(),
            hold: Arc::default(),
        }
    }
}

impl Job for Probe {
    fn name(&self) -> &'static str {
        self.name
    }
    fn budget(&self) -> JobBudget {
        budget(self.period)
    }
    fn begin(&mut self) {
        self.begun.fetch_add(1, Relaxed);
    }
    fn step(&mut self, ctx: &Ctx<'_>) -> Step {
        if self.hold.load(Relaxed) {
            return Step::Continue;
        }
        if let Some(why) = self.fail {
            ctx.fail(why);
        }
        Step::Done
    }
}

fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let t = Instant::now();
    while !ok() {
        assert!(t.elapsed() < Duration::from_secs(5), "timed out: {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn answers_until(s: &Scheduler, n: usize) -> Vec<Answer> {
    let mut got = Vec::new();
    wait_for("answers", || {
        got.extend(s.take_answers());
        got.len() >= n
    });
    got
}

/// A pass that says it could not observe is a failed pass with its reason. It is not a
/// completed pass, so the coverage the gateway sees does not count it.
#[test]
fn a_failed_pass_is_not_coverage() {
    let mut denied = Probe::new("denied", Duration::from_millis(5));
    denied.fail = Some(FailReason::Denied);
    let mut absent = Probe::new("absent", Duration::from_millis(5));
    absent.fail = Some(FailReason::Unavailable);
    let fine = Probe::new("fine", Duration::from_millis(5));
    let s = Scheduler::start(
        cfg(),
        vec![Box::new(denied), Box::new(absent), Box::new(fine)],
    )
    .unwrap();
    wait_for("passes", || {
        let st = s.stats();
        st.jobs[0].runs_failed > 1 && st.jobs[1].runs_failed > 1 && st.jobs[2].runs_completed > 1
    });
    let st = s.stop();
    let (denied, absent, fine) = (&st.jobs[0], &st.jobs[1], &st.jobs[2]);
    assert_eq!(denied.runs_completed, 0, "{denied:?}");
    assert_eq!(denied.last_fail, FailReason::Denied as u32);
    assert!(!denied.unavailable && !denied.quarantined);
    assert_eq!(absent.runs_completed, 0, "{absent:?}");
    assert!(absent.unavailable);
    assert_eq!(fine.runs_failed, 0, "{fine:?}");
    assert_eq!(fine.last_fail, 0);
}

#[test]
fn drive_reports_the_failure() {
    let mut p = Probe::new("p", Duration::from_millis(5));
    assert_eq!(drive_report(&mut p, 4).2, None);
    p.fail = Some(FailReason::Read);
    let (findings, done, why) = drive_report(&mut p, 4);
    assert!(findings.is_empty() && done);
    assert_eq!(why, Some(FailReason::Read));
}

/// The tick counter moves while the worker has nothing to do, and stands still while the
/// worker is held: that is what tells an idle scanner from one that is not running.
#[test]
fn ticks_follow_the_worker() {
    let idle = Scheduler::start(cfg(), Vec::new()).unwrap();
    let t0 = idle.worker_ticks();
    wait_for("idle ticks", || idle.worker_ticks() > t0 + 3);
    assert_eq!(idle.stats().worker_ticks, idle.worker_ticks());

    struct Blocks(Arc<AtomicBool>);
    impl Job for Blocks {
        fn name(&self) -> &'static str {
            "blocks"
        }
        fn budget(&self) -> JobBudget {
            budget(Duration::from_millis(1))
        }
        fn begin(&mut self) {}
        fn step(&mut self, _: &Ctx<'_>) -> Step {
            while !self.0.load(Relaxed) {
                std::thread::sleep(Duration::from_millis(1));
            }
            Step::Done
        }
    }
    let release = Arc::new(AtomicBool::new(false));
    let s = Scheduler::start(cfg(), vec![Box::new(Blocks(release.clone()))]).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let held = s.worker_ticks();
    s.challenge(Challenge {
        id: 1,
        kind: 77,
        ..Default::default()
    });
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(s.worker_ticks(), held, "the worker is held in a step");
    assert!(
        s.take_answers().is_empty(),
        "a worker that is not running answered a challenge"
    );
    release.store(true, Relaxed);
    let got = answers_until(&s, 1);
    assert_eq!(got[0].id, 1);
    assert!(s.worker_ticks() > held);
}

/// A run-job challenge brings the job's next pass forward and is answered when a pass that
/// began after the challenge has ended, with how it ended.
#[test]
fn run_job_challenge_is_answered_by_a_fresh_pass() {
    let slow = Probe::new("slow", Duration::from_secs(3600));
    let (begun, hold) = (slow.begun.clone(), slow.hold.clone());
    let mut failing = Probe::new("failing", Duration::from_secs(3600));
    failing.fail = Some(FailReason::Read);
    let s = Scheduler::start(cfg(), vec![Box::new(slow), Box::new(failing)]).unwrap();
    // Both jobs run once at the start, then not again for an hour.
    wait_for("first passes", || {
        let st = s.stats();
        st.jobs[0].runs_completed == 1 && st.jobs[1].runs_failed == 1
    });
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(begun.load(Relaxed), 1);

    s.challenge(Challenge {
        id: 10,
        kind: CHALLENGE_RUN_JOB,
        job: "slow".into(),
        ..Default::default()
    });
    s.challenge(Challenge {
        id: 11,
        kind: CHALLENGE_RUN_JOB,
        job: "failing".into(),
        ..Default::default()
    });
    s.challenge(Challenge {
        id: 12,
        kind: CHALLENGE_RUN_JOB,
        job: "no such job".into(),
        ..Default::default()
    });
    let mut got = answers_until(&s, 3);
    got.sort_by_key(|a| a.id);
    assert_eq!(
        (got[0].id, got[0].status, got[0].runs_completed),
        (10, AnswerStatus::Ok, 2)
    );
    assert_eq!((got[1].id, got[1].status), (11, AnswerStatus::Failed));
    assert_eq!((got[2].id, got[2].status), (12, AnswerStatus::Unsupported));
    assert!(got
        .iter()
        .all(|a| a.kind == CHALLENGE_RUN_JOB && a.ticks > 0));
    assert_eq!(begun.load(Relaxed), 2);

    // A pass that is already under way does not answer: the one after it does.
    hold.store(true, Relaxed);
    s.challenge(Challenge {
        id: 20,
        kind: CHALLENGE_RUN_JOB,
        job: "slow".into(),
        ..Default::default()
    });
    wait_for("the held pass", || begun.load(Relaxed) == 3);
    s.challenge(Challenge {
        id: 21,
        kind: CHALLENGE_RUN_JOB,
        job: "slow".into(),
        ..Default::default()
    });
    std::thread::sleep(Duration::from_millis(50));
    assert!(s.take_answers().is_empty());
    hold.store(false, Relaxed);
    let mut got = answers_until(&s, 2);
    got.sort_by_key(|a| a.id);
    assert_eq!((got[0].id, got[0].runs_completed), (20, 3));
    assert_eq!((got[1].id, got[1].runs_completed), (21, 4));
    assert_eq!(begun.load(Relaxed), 4);
}

/// Kinds that are not the scheduler's own go to the responder, on the worker thread. With
/// no responder, and for a responder that panics, the answer says so.
#[test]
fn other_kinds_go_to_the_responder() {
    struct Echo(std::thread::ThreadId);
    impl Responder for Echo {
        fn answer(&mut self, c: &Challenge) -> (AnswerStatus, Vec<u8>) {
            assert_ne!(
                std::thread::current().id(),
                self.0,
                "answered off the worker"
            );
            assert!(c.kind != 99, "synthetic panic in the responder");
            let mut d = c.nonce.clone();
            d.extend_from_slice(&c.offset.to_le_bytes());
            (AnswerStatus::Ok, d)
        }
    }
    let s = Scheduler::start_with(
        cfg(),
        Vec::new(),
        Some(Box::new(Echo(std::thread::current().id()))),
    )
    .unwrap();
    s.challenge(Challenge {
        id: 1,
        kind: 2,
        nonce: vec![7, 7],
        offset: 5,
        ..Default::default()
    });
    s.challenge(Challenge {
        id: 2,
        kind: 99,
        ..Default::default()
    });
    let mut got = answers_until(&s, 2);
    got.sort_by_key(|a| a.id);
    assert_eq!(got[0].status, AnswerStatus::Ok);
    assert_eq!(got[0].digest, [7, 7, 5, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(got[1].status, AnswerStatus::Failed);
    // The worker survived the panic.
    s.challenge(Challenge {
        id: 3,
        kind: 2,
        ..Default::default()
    });
    assert_eq!(answers_until(&s, 1)[0].id, 3);

    let none = Scheduler::start(cfg(), Vec::new()).unwrap();
    none.challenge(Challenge {
        id: 4,
        kind: 2,
        ..Default::default()
    });
    assert_eq!(answers_until(&none, 1)[0].status, AnswerStatus::Unsupported);
}

/// The queue of challenges is bounded: with the worker held, the ones over the bound are
/// answered as unavailable at once instead of piling up.
#[test]
fn challenge_queue_is_bounded() {
    let held = Probe::new("held", Duration::from_millis(1));
    let hold = held.hold.clone();
    hold.store(true, Relaxed);
    struct Stuck(Arc<AtomicBool>);
    impl Job for Stuck {
        fn name(&self) -> &'static str {
            "stuck"
        }
        fn budget(&self) -> JobBudget {
            budget(Duration::from_millis(1))
        }
        fn begin(&mut self) {}
        fn step(&mut self, _: &Ctx<'_>) -> Step {
            while self.0.load(Relaxed) {
                std::thread::sleep(Duration::from_millis(1));
            }
            Step::Done
        }
    }
    let s = Scheduler::start(cfg(), vec![Box::new(Stuck(hold.clone()))]).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    for id in 0..20 {
        s.challenge(Challenge {
            id,
            kind: 2,
            ..Default::default()
        });
    }
    let refused = s.take_answers();
    assert_eq!(refused.len(), 4, "{refused:?}");
    assert!(refused
        .iter()
        .all(|a| a.status == AnswerStatus::Unavailable));
    hold.store(false, Relaxed);
    assert_eq!(answers_until(&s, 16).len(), 16);
    drop(held);
}
