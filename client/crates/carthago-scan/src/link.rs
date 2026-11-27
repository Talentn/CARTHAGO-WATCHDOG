//! What a client keeps between heartbeats so that the gateway can tell a heartbeat is the
//! next one, was made from a recent state of the session, and carries the scan worker's
//! answers to the checks the gateway asked for.
//!
//! None of this protects the client from a cheat with the privilege of the game: such a
//! cheat can make these numbers and answers itself. It makes a scanner that was switched
//! off, a heartbeat that was held back and a worker that does not run visible to the
//! gateway, which records them as missing coverage and never as proof.

use carthago_sched::{Answer, Challenge, CHALLENGE_RUN_JOB};

use crate::selfcheck::{run_job_answer, CHALLENGE_SELF_CODE};

/// Challenges remembered until the worker answers them.
const MAX_OPEN: usize = 16;

/// A challenge as the gateway sent it.
#[derive(Debug, Clone, Default)]
pub struct WireChallenge {
    pub id: u64,
    pub kind: u32,
    pub nonce: Vec<u8>,
    pub job: String,
    pub rva: u32,
    pub length: u32,
}

/// An answer as it goes into a heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireAnswer {
    pub id: u64,
    pub status: u32,
    pub digest: Vec<u8>,
    pub runs_completed: u64,
    pub worker_ticks: u64,
}

struct Open {
    id: u64,
    nonce: Vec<u8>,
    job: String,
}

/// The state of one session's heartbeats.
#[derive(Default)]
pub struct Link {
    seq: u64,
    server_ts_ms: u64,
    open: Vec<Open>,
}

impl Link {
    /// A new session: heartbeats are numbered from 1 again and nothing is open.
    pub fn begin(&mut self, server_ts_ms: u64) {
        *self = Link {
            server_ts_ms,
            ..Default::default()
        };
    }

    /// Records the timestamp of a server message that was read.
    pub fn server_msg(&mut self, server_ts_ms: u64) {
        self.server_ts_ms = server_ts_ms;
    }

    /// The number of the heartbeat being made and the server timestamp it echoes.
    pub fn next_heartbeat(&mut self) -> (u64, u64) {
        self.seq += 1;
        (self.seq, self.server_ts_ms)
    }

    /// Turns a challenge from the gateway into one for the scan worker. `None` when it
    /// cannot be handed on (too many open); the caller answers nothing and the gateway
    /// counts the challenge as missed.
    pub fn challenge(&mut self, c: WireChallenge) -> Option<Challenge> {
        if self.open.len() >= MAX_OPEN {
            return None;
        }
        if c.kind == CHALLENGE_RUN_JOB {
            self.open.push(Open {
                id: c.id,
                nonce: c.nonce.clone(),
                job: c.job.clone(),
            });
        }
        Some(Challenge {
            id: c.id,
            kind: c.kind,
            nonce: c.nonce,
            job: c.job,
            offset: c.rva as u64,
            length: c.length as u64,
        })
    }

    /// Turns the worker's answers into what the heartbeat carries. A run-job answer gets
    /// its digest here, under the nonce of its challenge, over the pass count the worker
    /// reported: only an answer the worker made can be finished.
    pub fn answers(&mut self, answers: Vec<Answer>) -> Vec<WireAnswer> {
        answers
            .into_iter()
            .map(|a| {
                let mut digest = a.digest;
                if a.kind == CHALLENGE_RUN_JOB {
                    if let Some(i) = self.open.iter().position(|o| o.id == a.id) {
                        let o = self.open.swap_remove(i);
                        digest = run_job_answer(&o.nonce, o.id, &o.job, a.runs_completed)
                            .map(Vec::from)
                            .unwrap_or_default();
                    }
                }
                WireAnswer {
                    id: a.id,
                    status: a.status as u32,
                    digest,
                    runs_completed: a.runs_completed,
                    worker_ticks: a.ticks,
                }
            })
            .collect()
    }
}

/// The challenge kinds this client answers, for documentation and tests.
pub const ANSWERED_KINDS: [u32; 2] = [CHALLENGE_RUN_JOB, CHALLENGE_SELF_CODE];

#[cfg(test)]
mod tests {
    use super::*;
    use carthago_sched::AnswerStatus;

    fn run_job(id: u64, job: &str) -> WireChallenge {
        WireChallenge {
            id,
            kind: CHALLENGE_RUN_JOB,
            nonce: vec![id as u8; 32],
            job: job.into(),
            ..Default::default()
        }
    }

    #[test]
    fn heartbeats_are_numbered_per_session_and_echo_the_latest_server_message() {
        let mut l = Link::default();
        l.begin(1000);
        assert_eq!(l.next_heartbeat(), (1, 1000));
        l.server_msg(1500);
        l.server_msg(1700);
        assert_eq!(l.next_heartbeat(), (2, 1700));
        assert_eq!(l.next_heartbeat(), (3, 1700));
        l.begin(9000);
        assert_eq!(l.next_heartbeat(), (1, 9000));
    }

    #[test]
    fn a_run_job_answer_is_made_under_its_challenge() {
        let mut l = Link::default();
        l.begin(1);
        let c = l.challenge(run_job(7, "modules")).unwrap();
        assert_eq!(
            (c.id, c.kind, c.job.as_str()),
            (7, CHALLENGE_RUN_JOB, "modules")
        );
        let done = Answer {
            id: 7,
            kind: CHALLENGE_RUN_JOB,
            status: AnswerStatus::Ok,
            digest: Vec::new(),
            runs_completed: 12,
            ticks: 340,
        };
        let out = l.answers(vec![done.clone()]);
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0],
            WireAnswer {
                id: 7,
                status: 1,
                digest: run_job_answer(&[7; 32], 7, "modules", 12).unwrap().to_vec(),
                runs_completed: 12,
                worker_ticks: 340,
            }
        );
        // The challenge is used up: the same answer again has no nonce to be made under.
        assert!(l.answers(vec![done])[0].digest.is_empty());
        // An answer to a challenge that was never taken has none either.
        let stray = Answer {
            id: 99,
            kind: CHALLENGE_RUN_JOB,
            status: AnswerStatus::Ok,
            digest: Vec::new(),
            runs_completed: 1,
            ticks: 1,
        };
        assert!(l.answers(vec![stray])[0].digest.is_empty());
    }

    #[test]
    fn other_kinds_keep_the_workers_digest() {
        let mut l = Link::default();
        l.begin(1);
        let c = l
            .challenge(WireChallenge {
                id: 3,
                kind: CHALLENGE_SELF_CODE,
                nonce: vec![9; 32],
                rva: 0x1000,
                length: 64,
                ..Default::default()
            })
            .unwrap();
        assert_eq!((c.offset, c.length), (0x1000, 64));
        let out = l.answers(vec![Answer {
            id: 3,
            kind: CHALLENGE_SELF_CODE,
            status: AnswerStatus::Ok,
            digest: vec![0xaa; 32],
            runs_completed: 0,
            ticks: 5,
        }]);
        assert_eq!(out[0].digest, vec![0xaa; 32]);
        let failed = l.answers(vec![Answer {
            id: 4,
            kind: 77,
            status: AnswerStatus::Unsupported,
            digest: Vec::new(),
            runs_completed: 0,
            ticks: 6,
        }]);
        assert_eq!(failed[0].status, 2);
    }

    #[test]
    fn open_challenges_are_bounded() {
        let mut l = Link::default();
        l.begin(1);
        for id in 0..MAX_OPEN as u64 {
            assert!(l.challenge(run_job(id, "modules")).is_some());
        }
        assert!(l.challenge(run_job(100, "modules")).is_none());
        // A new session forgets them.
        l.begin(2);
        assert!(l.challenge(run_job(100, "modules")).is_some());
    }
}
