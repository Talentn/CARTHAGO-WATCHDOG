//! Gameplay telemetry for the server-side behavioural rules (plan §8, Phase 1): the game
//! server records what it already knows authoritatively (view angles, shots, visibility,
//! user-command counts, trigger timing) with [`MatchRecorder`], and [`GameplayStream`]
//! delivers the batches to the gateway's `/v1/ingest` endpoint.
//!
//! Delivery is in order, one batch in flight, and at-least-once: a batch stays queued until
//! the gateway acknowledges it, survives reconnects, and is resent with the same `batch_seq`
//! (the gateway acks a duplicate with `accepted = false` and does not analyse it twice). A
//! "busy" ack is retried after a short pause. Nothing here blocks the game's tick: `send`
//! only enqueues, and a full queue hands the batch back to the caller.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::mpsc::{
    channel, sync_channel, Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError,
    TrySendError,
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use carthago_net::{Pin, Stream};
use carthago_proto::v1 as pb;
use prost::Message as _;
use tungstenite::{Message as WsMessage, WebSocket};

use crate::kick::connect;

/// Per-flush caps on telemetry v2 events. Anything over a cap is dropped and counted in the
/// batch's `dropped_events`, so a misbehaving game loop costs bounded memory and bandwidth.
pub const MAX_MOTION_SAMPLES_PER_FLUSH: usize = 16_384;
pub const MAX_SOUNDS_PER_FLUSH: usize = 4_096;
pub const MAX_TEAM_INFO_PER_FLUSH: usize = 1_024;
pub const MAX_ITEMS_PER_FLUSH: usize = 1_024;
/// Decoys: at most this many existing per match (replicated or not), sent to at most this many
/// players each, and at most this many decoy position samples per flush.
pub const MAX_DECOYS_ALIVE: usize = 256;
pub const MAX_DECOY_RECIPIENTS: usize = 16;
pub const MAX_DECOY_SAMPLES_PER_FLUSH: usize = 16_384;
/// Minimum unreplicated pre-roll before a decoy is first replicated, and post-roll after it
/// stops, in seconds: longer than the gateway's largest control offset (12 s).
pub const DECOY_ROLL_MIN_S: f32 = 12.5;
/// Default motion sampling: every 4th tick (16 Hz at 64 ticks/s).
pub const DEFAULT_MOTION_STRIDE: u32 = 4;

/// Telemetry v2 schema version written into batches once any v2 call was made.
pub const SCHEMA_V2: u32 = 2;

struct MotionBuf {
    track: pb::MotionTrack,
    last_tick: u32,
    last: [i32; 6],
}

struct DecoyBuf {
    meta: pb::DecoyTrack,
    buf: MotionBuf,
    ended: bool,
}

/// Builds `GameplayBatch`es from per-tick calls. Aim samples for consecutive ticks are packed
/// into one track per player; command counts are summed into one window per flush.
///
/// Telemetry v2 (positions, sounds, team info, items, map geometry) is opt-in: a recorder
/// that never calls a v2 method produces exactly the v1 batches it always did.
pub struct MatchRecorder {
    match_id: String,
    tick_rate: u32,
    seq: u64,
    tick: u32,
    window_from: u32,
    players: BTreeMap<u32, pb::MatchPlayer>,
    players_dirty: bool,
    aim: BTreeMap<u32, pb::AimTrack>,
    aim_done: Vec<pb::AimTrack>,
    view_reset: BTreeSet<u32>,
    shots: Vec<pb::ShotEvent>,
    visibility: Vec<pb::VisibilityEvent>,
    seen: BTreeMap<u32, BTreeSet<u32>>,
    crosshair: Vec<pb::CrosshairEvent>,
    commands: BTreeMap<u32, u32>,
    triggers: BTreeMap<u32, Vec<u64>>,
    v2: bool,
    mode: pb::GameMode,
    map: Option<pb::MapRef>,
    geometry: Option<pb::MapGeometry>,
    motion_stride: u32,
    motion: BTreeMap<u32, MotionBuf>,
    motion_done: Vec<pb::MotionTrack>,
    motion_samples: usize,
    sounds: Vec<pb::SoundEvent>,
    team_info: Vec<pb::TeamInfo>,
    items: Vec<pb::ItemEvent>,
    dropped: u32,
    decoys: BTreeMap<u32, DecoyBuf>,
    decoys_done: Vec<pb::DecoyTrack>,
    decoy_samples: usize,
    decoy_interactions: Vec<pb::DecoyInteraction>,
}

fn cm(m: f32) -> i32 {
    (m * 100.0).round().clamp(i32::MIN as f32, i32::MAX as f32) as i32
}

impl MatchRecorder {
    pub fn new(match_id: impl Into<String>, tick_rate: u32) -> Self {
        Self {
            match_id: match_id.into(),
            tick_rate,
            seq: 0,
            tick: 0,
            window_from: 0,
            players: BTreeMap::new(),
            players_dirty: false,
            aim: BTreeMap::new(),
            aim_done: Vec::new(),
            view_reset: BTreeSet::new(),
            shots: Vec::new(),
            visibility: Vec::new(),
            seen: BTreeMap::new(),
            crosshair: Vec::new(),
            commands: BTreeMap::new(),
            triggers: BTreeMap::new(),
            v2: false,
            mode: pb::GameMode::Unspecified,
            map: None,
            geometry: None,
            motion_stride: DEFAULT_MOTION_STRIDE,
            motion: BTreeMap::new(),
            motion_done: Vec::new(),
            motion_samples: 0,
            sounds: Vec::new(),
            team_info: Vec::new(),
            items: Vec::new(),
            dropped: 0,
            decoys: BTreeMap::new(),
            decoys_done: Vec::new(),
            decoy_samples: 0,
            decoy_interactions: Vec::new(),
        }
    }

    /// v2: the game created a decoy that will be replicated only to `recipients` (see
    /// [`crate::decoy`] for the rules that keep it invisible to them). It is not replicated
    /// yet: move it for at least [`DECOY_ROLL_MIN_S`] and report its motion before calling
    /// [`MatchRecorder::decoy_replicated`]. Returns false, and counts a drop, when `id` is 0 or
    /// already exists, or [`MAX_DECOYS_ALIVE`] exist; recipients past
    /// [`MAX_DECOY_RECIPIENTS`] are dropped.
    pub fn decoy_create(
        &mut self,
        id: u32,
        team: u32,
        recipients: &[u32],
        cloned_from: Option<u32>,
    ) -> bool {
        self.v2 = true;
        if id == 0 || self.decoys.contains_key(&id) || self.decoys.len() >= MAX_DECOYS_ALIVE {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        let keep = recipients.len().min(MAX_DECOY_RECIPIENTS);
        self.dropped = self
            .dropped
            .saturating_add((recipients.len() - keep) as u32);
        let meta = pb::DecoyTrack {
            decoy_id: id,
            recipients: recipients[..keep].to_vec(),
            team,
            spawn_tick: 0,
            despawn_tick: 0,
            track: None,
            cloned_from_slot: cloned_from.map_or(-1, |s| s as i32),
        };
        let stride = self.motion_stride;
        let buf = MotionBuf {
            track: pb::MotionTrack {
                stride,
                ..Default::default()
            },
            last_tick: 0,
            last: [0; 6],
        };
        self.decoys.insert(
            id,
            DecoyBuf {
                meta,
                buf,
                ended: false,
            },
        );
        true
    }

    /// v2: the decoy is replicated to its recipients from `tick`. A decoy is replicated once:
    /// a second call, or one after [`MatchRecorder::decoy_unreplicated`], counts a drop.
    pub fn decoy_replicated(&mut self, id: u32, tick: u32) {
        match self.decoys.get_mut(&id) {
            Some(d) if !d.ended && d.meta.spawn_tick == 0 => d.meta.spawn_tick = tick.max(1),
            _ => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// v2: `tick` is the first tick the decoy is no longer replicated. Keep moving it, and
    /// reporting its motion, for the post-roll before [`MatchRecorder::decoy_end`].
    pub fn decoy_unreplicated(&mut self, id: u32, tick: u32) {
        match self.decoys.get_mut(&id) {
            Some(d) if !d.ended && d.meta.spawn_tick != 0 && d.meta.despawn_tick == 0 => {
                d.meta.despawn_tick = tick.max(d.meta.spawn_tick)
            }
            _ => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// v2: the decoy is gone. It is reported once more and then forgotten.
    pub fn decoy_end(&mut self, id: u32) {
        match self.decoys.get_mut(&id) {
            Some(d) if !d.ended => d.ended = true,
            _ => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// v2: a decoy's eye position and velocity, sampled like [`MatchRecorder::motion`], in
    /// every phase until it ends: the unreplicated pre- and post-roll are what the gateway
    /// compares the replicated positions with.
    pub fn decoy_motion(&mut self, id: u32, tick: u32, pos_m: [f32; 3], vel_m_s: [f32; 3]) {
        let stride = self.motion_stride;
        if !tick.is_multiple_of(stride) {
            return;
        }
        let Some(d) = self.decoys.get_mut(&id).filter(|d| !d.ended) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        if self.decoy_samples >= MAX_DECOY_SAMPLES_PER_FLUSH {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.decoy_samples += 1;
        let v = [
            cm(pos_m[0]),
            cm(pos_m[1]),
            cm(pos_m[2]),
            cm(vel_m_s[0]),
            cm(vel_m_s[1]),
            cm(vel_m_s[2]),
        ];
        let b = &mut d.buf;
        if !b.track.x_cm.is_empty() && tick != b.last_tick + stride {
            let done = std::mem::replace(
                &mut b.track,
                pb::MotionTrack {
                    stride,
                    ..Default::default()
                },
            );
            self.decoys_done.push(pb::DecoyTrack {
                track: Some(done),
                ..d.meta.clone()
            });
            b.last = [0; 6];
        }
        let t = &mut b.track;
        if t.x_cm.is_empty() {
            t.first_tick = tick;
        }
        let dv: [i32; 6] = std::array::from_fn(|i| v[i].wrapping_sub(b.last[i]));
        t.x_cm.push(dv[0]);
        t.y_cm.push(dv[1]);
        t.z_cm.push(dv[2]);
        t.vx_cm_s.push(dv[3]);
        t.vy_cm_s.push(dv[4]);
        t.vz_cm_s.push(dv[5]);
        b.last = v;
        b.last_tick = tick;
    }

    /// v2: the player's team (0 = solo), input device and whether the game assists their aim.
    /// These select the calibration segment the leak scorer judges them in.
    pub fn player_profile(
        &mut self,
        slot: u32,
        team: u32,
        device: pb::InputDevice,
        aim_assist: bool,
    ) {
        self.v2 = true;
        let p = self.players.entry(slot).or_insert_with(|| pb::MatchPlayer {
            slot,
            ..Default::default()
        });
        let (t, d) = (team, device as i32);
        if p.team != t || p.input_device != d || p.aim_assist != aim_assist {
            p.team = t;
            p.input_device = d;
            p.aim_assist = aim_assist;
            self.players_dirty = true;
        }
    }

    /// v2: the match's mode, which picks the scorer's thresholds.
    pub fn set_mode(&mut self, mode: pb::GameMode) {
        self.v2 = true;
        self.mode = mode;
    }

    /// v2: the map the match runs on. The geometry is sent once, with the next batch; later
    /// matches on the same version may call [`MatchRecorder::set_map_ref`] instead.
    pub fn set_map(&mut self, geometry: pb::MapGeometry) {
        self.v2 = true;
        self.map = Some(pb::MapRef {
            map_id: geometry.map_id.clone(),
            version: geometry.version,
        });
        self.geometry = Some(geometry);
    }

    /// v2: names a map version the gateway already holds, without resending its geometry.
    pub fn set_map_ref(&mut self, map_id: &str, version: u32) {
        self.v2 = true;
        self.map = Some(pb::MapRef {
            map_id: map_id.into(),
            version,
        });
    }

    /// v2: motion is kept every `stride` ticks (default 4). Call before recording motion.
    pub fn set_motion_stride(&mut self, stride: u32) {
        self.motion_stride = stride.max(1);
    }

    /// v2: a slot's eye position (metres) and velocity (m/s) at `tick`. Call every tick if
    /// convenient: only ticks that are a multiple of the stride are kept, so samples stay
    /// evenly spaced across batches.
    pub fn motion(&mut self, slot: u32, tick: u32, pos_m: [f32; 3], vel_m_s: [f32; 3]) {
        self.v2 = true;
        let stride = self.motion_stride;
        if !tick.is_multiple_of(stride) {
            return;
        }
        if self.motion_samples >= MAX_MOTION_SAMPLES_PER_FLUSH {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.motion_samples += 1;
        let v = [
            cm(pos_m[0]),
            cm(pos_m[1]),
            cm(pos_m[2]),
            cm(vel_m_s[0]),
            cm(vel_m_s[1]),
            cm(vel_m_s[2]),
        ];
        let fresh = |tick| MotionBuf {
            track: pb::MotionTrack {
                slot,
                first_tick: tick,
                stride,
                ..Default::default()
            },
            last_tick: tick,
            last: [0; 6],
        };
        let b = self.motion.entry(slot).or_insert_with(|| fresh(tick));
        if !b.track.x_cm.is_empty() && tick != b.last_tick + stride {
            let done = std::mem::replace(b, fresh(tick));
            self.motion_done.push(done.track);
        }
        let t = &mut b.track;
        let d: [i32; 6] = std::array::from_fn(|i| v[i].wrapping_sub(b.last[i]));
        t.x_cm.push(d[0]);
        t.y_cm.push(d[1]);
        t.z_cm.push(d[2]);
        t.vx_cm_s.push(d[3]);
        t.vy_cm_s.push(d[4]);
        t.vz_cm_s.push(d[5]);
        b.last = v;
        b.last_tick = tick;
    }

    /// v2: a sound the game played. `radius_m` is the game's own audibility rule for it.
    pub fn sound(
        &mut self,
        tick: u32,
        source_slot: Option<u32>,
        kind: pb::SoundKind,
        pos_m: [f32; 3],
        radius_m: f32,
    ) {
        self.v2 = true;
        if self.sounds.len() >= MAX_SOUNDS_PER_FLUSH {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.sounds.push(pb::SoundEvent {
            tick,
            source_slot: source_slot.map_or(-1, |s| s as i32),
            kind: kind as i32,
            x_cm: cm(pos_m[0]),
            y_cm: cm(pos_m[1]),
            z_cm: cm(pos_m[2]),
            radius_cm: cm(radius_m).max(0) as u32,
        });
    }

    /// v2: information the game gave a whole team (pings, spotted enemies, radar reveals).
    pub fn team_info(&mut self, info: pb::TeamInfo) {
        self.v2 = true;
        if self.team_info.len() >= MAX_TEAM_INFO_PER_FLUSH {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.team_info.push(info);
    }

    /// v2: loot or an objective spawned, moved or was picked up (`removed`).
    pub fn item(&mut self, item: pb::ItemEvent) {
        self.v2 = true;
        if item.item_id == 0 || self.items.len() >= MAX_ITEMS_PER_FLUSH {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.items.push(item);
    }

    /// Declares or updates a slot. `session_id` is the verified token's session ("" for bots),
    /// so the gateway can attach evidence to the session the client is running.
    pub fn player(&mut self, slot: u32, session_id: &str, player_hash: &str, mmr: i32) {
        let p = self.players.entry(slot).or_insert_with(|| pb::MatchPlayer {
            slot,
            ..Default::default()
        });
        if p.session_id != session_id || p.player_hash != player_hash || p.mmr != mmr {
            p.session_id = session_id.into();
            p.player_hash = player_hash.into();
            p.mmr = mmr;
            self.players_dirty = true;
        }
    }

    /// Marks a slot as controlled by the game itself (a bot). Its telemetry is analysed and shown, and
    /// never counts toward a player's risk. The gateway ignores the mark on a slot that names
    /// a verified session.
    pub fn bot(&mut self, slot: u32, bot: bool) {
        let p = self.players.entry(slot).or_insert_with(|| pb::MatchPlayer {
            slot,
            ..Default::default()
        });
        if p.bot != bot {
            p.bot = bot;
            self.players_dirty = true;
        }
    }

    /// `n` user commands received from `slot` at once (see [`MatchRecorder::command`]).
    pub fn commands(&mut self, slot: u32, n: u32) {
        *self.commands.entry(slot).or_default() += n;
    }

    /// Sets the current server tick. Command windows end at the tick current at flush.
    pub fn set_tick(&mut self, tick: u32) {
        if self.window_from == 0 && self.tick == 0 {
            self.window_from = tick;
        }
        self.tick = tick;
    }

    /// The game itself set a slot's view: a spawn, a teleport, a forced camera. Call it before
    /// `aim` for the tick the new view first shows in. That one sample is left out, so the
    /// track ends there and the jump is not measured as the player's own aim movement.
    pub fn view_reset(&mut self, slot: u32) {
        self.view_reset.insert(slot);
    }

    /// The view angles a slot's command carried for `tick`, in degrees.
    pub fn aim(&mut self, slot: u32, tick: u32, yaw: f32, pitch: f32) {
        if self.view_reset.remove(&slot) {
            return;
        }
        let t = self.aim.entry(slot).or_insert_with(|| pb::AimTrack {
            slot,
            first_tick: tick,
            ..Default::default()
        });
        if !t.yaw.is_empty() && t.first_tick + t.yaw.len() as u32 != tick {
            let done = std::mem::replace(
                t,
                pb::AimTrack {
                    slot,
                    first_tick: tick,
                    ..Default::default()
                },
            );
            self.aim_done.push(done);
        }
        t.yaw.push(yaw);
        t.pitch.push(pitch);
    }

    /// One user command received from `slot` (call per command, not per tick).
    pub fn command(&mut self, slot: u32) {
        *self.commands.entry(slot).or_default() += 1;
    }

    pub fn shot(&mut self, shot: pb::ShotEvent) {
        self.shots.push(shot);
    }

    /// Server-side line-of-sight changes: `visible` when `target` enters `observer`'s view.
    pub fn visibility(&mut self, observer: u32, target: u32, tick: u32, visible: bool) {
        self.visibility.push(pb::VisibilityEvent {
            observer_slot: observer,
            target_slot: target,
            tick,
            visible,
        });
    }

    /// Which opponents `observer` could see at `tick`, by the server's own line-of-sight
    /// test: the whole list, every time it is called. The recorder keeps the last list and
    /// records only what changed, as `visibility` would. Use this or `visibility` for an
    /// observer, not both. Call it as often as the server tests sight, a few times a second
    /// at least, and with an empty list when the observer sees nobody or dies. Optional:
    /// with it and `motion` the gateway measures how much a player's aim follows opponents
    /// the player cannot see and has no word of, which is what gives a wallhack away;
    /// without it those signals stay unknown and everything else is unchanged.
    pub fn visible_now(&mut self, observer: u32, tick: u32, opponents: &[u32]) {
        let now: BTreeSet<u32> = opponents.iter().copied().collect();
        let before = self.seen.remove(&observer).unwrap_or_default();
        for &target in now.difference(&before) {
            self.visibility(observer, target, tick, true);
        }
        for &target in before.difference(&now) {
            self.visibility(observer, target, tick, false);
        }
        if !now.is_empty() {
            self.seen.insert(observer, now);
        }
    }

    /// The crosshair of `slot` came onto the enemy `target`: the server's trace along the
    /// player's view direction first met that enemy's body at `tick`. Call it once each time
    /// the crosshair arrives, not on every tick it stays there. The gateway measures how soon
    /// and how evenly the player's fire follows, which is what gives a trigger bot away.
    pub fn crosshair(&mut self, slot: u32, target: u32, tick: u32) {
        self.crosshair.push(pb::CrosshairEvent {
            slot,
            target_slot: target,
            tick,
        });
    }

    /// The client timestamp (µs) of a trigger press, as carried in the user command.
    pub fn trigger(&mut self, slot: u32, client_time_us: u64) {
        self.triggers.entry(slot).or_default().push(client_time_us);
    }

    /// Server-observed interaction between `slot` and an invisible phantom decoy entity.
    /// Bounded per batch so a misbehaving caller cannot grow batch memory unboundedly.
    pub fn decoy_interaction(
        &mut self,
        slot: u32,
        decoy_id: u32,
        tick: u32,
        kind: pb::DecoyInteractionKind,
        aim_error_deg: f32,
        distance_m: f32,
    ) {
        const MAX_DECOY_INTERACTIONS_PER_BATCH: usize = 128;
        if decoy_id == 0
            || kind == pb::DecoyInteractionKind::Unspecified
            || !aim_error_deg.is_finite()
            || aim_error_deg < 0.0
            || !distance_m.is_finite()
            || distance_m < 0.0
        {
            return;
        }
        if self.decoy_interactions.len() >= MAX_DECOY_INTERACTIONS_PER_BATCH {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.decoy_interactions.push(pb::DecoyInteraction {
            slot,
            decoy_id,
            tick,
            kind: kind as i32,
            aim_error_deg,
            distance_m,
        });
    }

    pub fn match_id(&self) -> &str {
        &self.match_id
    }

    /// Takes everything recorded since the last flush as the next batch.
    pub fn flush(&mut self, match_over: bool) -> pb::GameplayBatch {
        self.seq += 1;
        let mut aim = std::mem::take(&mut self.aim_done);
        aim.extend(std::mem::take(&mut self.aim).into_values());
        let mut commands = Vec::new();
        if self.tick > self.window_from {
            commands = std::mem::take(&mut self.commands)
                .into_iter()
                .map(|(slot, n)| pb::CommandWindow {
                    slot,
                    tick_from: self.window_from,
                    tick_to: self.tick,
                    commands: n,
                })
                .collect();
            self.window_from = self.tick;
        }
        let players = if std::mem::take(&mut self.players_dirty) {
            self.players.values().cloned().collect()
        } else {
            Vec::new()
        };
        // Every batch's tracks start from absolute values, so a lost or rejected batch never
        // corrupts the next one.
        let mut motion = std::mem::take(&mut self.motion_done);
        motion.extend(
            std::mem::take(&mut self.motion)
                .into_values()
                .map(|b| b.track),
        );
        self.motion_samples = 0;
        let mut decoys = std::mem::take(&mut self.decoys_done);
        let stride = self.motion_stride;
        for d in self.decoys.values_mut() {
            let track = std::mem::replace(
                &mut d.buf.track,
                pb::MotionTrack {
                    stride,
                    ..Default::default()
                },
            );
            d.buf.last = [0; 6];
            decoys.push(pb::DecoyTrack {
                track: (!track.x_cm.is_empty()).then_some(track),
                ..d.meta.clone()
            });
        }
        self.decoys.retain(|_, d| !d.ended);
        self.decoy_samples = 0;
        pb::GameplayBatch {
            match_id: self.match_id.clone(),
            batch_seq: self.seq,
            tick_rate: self.tick_rate,
            players,
            aim,
            shots: std::mem::take(&mut self.shots),
            visibility: std::mem::take(&mut self.visibility),
            crosshair: std::mem::take(&mut self.crosshair),
            commands,
            triggers: std::mem::take(&mut self.triggers)
                .into_iter()
                .map(|(slot, t)| pb::TriggerPresses {
                    slot,
                    client_time_us: t,
                })
                .collect(),
            match_over,
            schema_version: if self.v2 { SCHEMA_V2 } else { 0 },
            mode: self.mode as i32,
            map: if self.v2 { self.map.clone() } else { None },
            map_geometry: self.geometry.take(),
            motion,
            sounds: std::mem::take(&mut self.sounds),
            team_info: std::mem::take(&mut self.team_info),
            items: std::mem::take(&mut self.items),
            dropped_events: std::mem::take(&mut self.dropped),
            decoys,
            decoy_interactions: std::mem::take(&mut self.decoy_interactions),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestEvent {
    Connected,
    Disconnected(String),
    /// `accepted = false` means the gateway already had this batch (a resend after reconnect).
    /// `warning` is set when the gateway could only partly use it (for example it refused the
    /// map geometry); the batch is not resent.
    Acked {
        match_id: String,
        batch_seq: u64,
        accepted: bool,
        warning: String,
    },
    /// The gateway refused the batch for good (malformed); it is not retried.
    Rejected {
        match_id: String,
        batch_seq: u64,
        error: String,
    },
}

pub struct GameplayStream {
    tx: Option<SyncSender<pb::GameplayBatch>>,
    thread: Option<JoinHandle<()>>,
}

const QUEUE: usize = 256;
const ACK_TIMEOUT: Duration = Duration::from_secs(10);
const BUSY_RETRY: Duration = Duration::from_millis(250);

impl GameplayStream {
    /// `url` is e.g. `wss://gateway.example:8750/v1/ingest`; `server_key` is the tenant's server
    /// API key; `tls_pins` are the gateway's pinned TLS keys (required for `wss://`, empty for
    /// `ws://` on loopback).
    pub fn start(url: &str, server_key: &str, tls_pins: &[Pin]) -> (Self, Receiver<IngestEvent>) {
        let (url, key, pins) = (url.to_owned(), server_key.to_owned(), tls_pins.to_vec());
        Self::start_with(move |rx, ev_tx| {
            std::thread::Builder::new()
                .name("carthago-gs-ingest".into())
                .spawn(move || run(&url, &key, &pins, rx, ev_tx))
        })
    }

    /// A stream whose thread could not be started (the process is out of threads or memory)
    /// reports [`IngestEvent::Disconnected`] once and hands every batch back from
    /// [`GameplayStream::send`]; it does not take the game server down.
    fn start_with(
        spawn: impl FnOnce(
            Receiver<pb::GameplayBatch>,
            Sender<IngestEvent>,
        ) -> std::io::Result<JoinHandle<()>>,
    ) -> (Self, Receiver<IngestEvent>) {
        let (tx, rx) = sync_channel(QUEUE);
        let (ev_tx, ev_rx) = channel();
        match spawn(rx, ev_tx.clone()) {
            Ok(thread) => (
                Self {
                    tx: Some(tx),
                    thread: Some(thread),
                },
                ev_rx,
            ),
            Err(e) => {
                let _ = ev_tx.send(IngestEvent::Disconnected(format!(
                    "gameplay stream thread not started: {e}"
                )));
                (
                    Self {
                        tx: None,
                        thread: None,
                    },
                    ev_rx,
                )
            }
        }
    }

    /// Queues a batch. Never blocks; a full queue returns the batch to the caller.
    pub fn send(&self, batch: pb::GameplayBatch) -> Result<(), Box<pb::GameplayBatch>> {
        let Some(tx) = &self.tx else {
            return Err(Box::new(batch));
        };
        tx.try_send(batch).map_err(|e| match e {
            TrySendError::Full(b) | TrySendError::Disconnected(b) => Box::new(b),
        })
    }
}

impl Drop for GameplayStream {
    /// Stops accepting batches and waits until queued ones are acknowledged or the gateway
    /// becomes unreachable.
    fn drop(&mut self) {
        self.tx.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

enum Outcome {
    Done,
    Retry,
    Lost(String),
}

fn deliver(ws: &mut WebSocket<Stream>, b: &pb::GameplayBatch, ev: &Sender<IngestEvent>) -> Outcome {
    if let Err(e) = ws.send(WsMessage::Binary(b.encode_to_vec().into())) {
        return Outcome::Lost(e.to_string());
    }
    let deadline = Instant::now() + ACK_TIMEOUT;
    while Instant::now() < deadline {
        match ws.read() {
            Ok(WsMessage::Binary(data)) => {
                let Ok(ack) = pb::IngestAck::decode(&data[..]) else {
                    return Outcome::Lost("undecodable ack".into());
                };
                if ack.match_id != b.match_id || ack.batch_seq != b.batch_seq {
                    continue;
                }
                return match ack.error.as_str() {
                    "" => {
                        let _ = ev.send(IngestEvent::Acked {
                            match_id: ack.match_id,
                            batch_seq: ack.batch_seq,
                            accepted: ack.accepted,
                            warning: ack.warning,
                        });
                        Outcome::Done
                    }
                    "busy" | "context deadline exceeded" => Outcome::Retry,
                    _ => {
                        let _ = ev.send(IngestEvent::Rejected {
                            match_id: ack.match_id,
                            batch_seq: ack.batch_seq,
                            error: ack.error,
                        });
                        Outcome::Done
                    }
                };
            }
            Ok(WsMessage::Close(_)) => return Outcome::Lost("closed by gateway".into()),
            Ok(_) => {}
            Err(tungstenite::Error::Io(e)) if carthago_net::no_frame_yet(e.kind()) => {}
            Err(e) => return Outcome::Lost(e.to_string()),
        }
    }
    Outcome::Lost("no ack".into())
}

fn run(
    url: &str,
    key: &str,
    pins: &[Pin],
    rx: Receiver<pb::GameplayBatch>,
    ev: Sender<IngestEvent>,
) {
    let mut pending: VecDeque<pb::GameplayBatch> = VecDeque::new();
    let mut closed = false;
    let mut backoff = Duration::from_millis(250);
    // Pull whatever is queued without blocking; note when the owner has gone away.
    let drain = |pending: &mut VecDeque<pb::GameplayBatch>, closed: &mut bool| loop {
        match rx.try_recv() {
            Ok(b) => pending.push_back(b),
            Err(TryRecvError::Empty) => break,
            Err(TryRecvError::Disconnected) => {
                *closed = true;
                break;
            }
        }
    };
    loop {
        drain(&mut pending, &mut closed);
        if closed && pending.is_empty() {
            return;
        }
        let mut ws = match connect(url, key, pins) {
            Ok(ws) => ws,
            Err(e) => {
                let _ = ev.send(IngestEvent::Disconnected(e));
                // After the owner dropped the stream, an unreachable gateway ends delivery
                // rather than holding the game server's shutdown hostage.
                if closed {
                    return;
                }
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_secs(10));
                continue;
            }
        };
        backoff = Duration::from_millis(250);
        let _ = ev.send(IngestEvent::Connected);
        loop {
            drain(&mut pending, &mut closed);
            let Some(front) = pending.front() else {
                if closed {
                    let _ = ws.close(None);
                    let _ = ws.flush();
                    return;
                }
                match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(b) => pending.push_back(b),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => closed = true,
                }
                continue;
            };
            match deliver(&mut ws, front, &ev) {
                Outcome::Done => {
                    pending.pop_front();
                }
                Outcome::Retry => std::thread::sleep(BUSY_RETRY),
                Outcome::Lost(why) => {
                    let _ = ev.send(IngestEvent::Disconnected(why));
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn a_stream_that_cannot_start_reports_it_and_returns_batches() {
        let (stream, events) =
            GameplayStream::start_with(|_, _| Err(std::io::Error::other("no threads left")));
        match events.try_recv() {
            Ok(IngestEvent::Disconnected(why)) => assert!(why.contains("no threads left"), "{why}"),
            other => panic!("expected a Disconnected event, got {other:?}"),
        }
        let batch = pb::GameplayBatch {
            match_id: "m".into(),
            batch_seq: 1,
            ..Default::default()
        };
        let back = stream
            .send(batch.clone())
            .expect_err("nothing can deliver the batch");
        assert_eq!(*back, batch);
        drop(stream);
        assert!(events.try_recv().is_err());
    }

    #[test]
    fn visible_now_records_only_what_changed() {
        let mut r = MatchRecorder::new("m", 64);
        r.visible_now(1, 10, &[]);
        r.visible_now(1, 20, &[4, 2]);
        r.visible_now(1, 30, &[2, 4]);
        r.visible_now(1, 40, &[4, 7]);
        r.visible_now(3, 40, &[1]);
        r.visible_now(1, 50, &[]);
        let got: Vec<(u32, u32, u32, bool)> = r
            .flush(false)
            .visibility
            .iter()
            .map(|v| (v.observer_slot, v.target_slot, v.tick, v.visible))
            .collect();
        assert_eq!(
            got,
            vec![
                (1, 2, 20, true),
                (1, 4, 20, true),
                (1, 7, 40, true),
                (1, 2, 40, false),
                (3, 1, 40, true),
                (1, 4, 50, false),
                (1, 7, 50, false)
            ]
        );
        // The last list is kept across a flush.
        r.visible_now(3, 60, &[1]);
        r.visible_now(3, 70, &[]);
        let got: Vec<(u32, u32, bool)> = r
            .flush(true)
            .visibility
            .iter()
            .map(|v| (v.target_slot, v.tick, v.visible))
            .collect();
        assert_eq!(got, vec![(1, 70, false)]);
    }

    #[test]
    fn view_reset_ends_the_aim_track() {
        let mut r = MatchRecorder::new("m", 64);
        for t in 100..103 {
            r.aim(1, t, 10.0, 0.0);
        }
        r.view_reset(1);
        let _ = r.flush(false); // a reset outlives a flush
        for t in 103..106 {
            r.aim(1, t, 170.0, 0.0);
            r.aim(2, t, 0.0, 0.0);
        }
        let b = r.flush(true);
        let own: Vec<_> = b.aim.iter().filter(|a| a.slot == 1).collect();
        assert_eq!(own.len(), 1);
        assert_eq!((own[0].first_tick, own[0].yaw.len()), (104, 2));
        assert_eq!(b.aim.iter().find(|a| a.slot == 2).unwrap().yaw.len(), 3);
    }

    #[test]
    fn recorder_packs_tracks_windows_and_players() {
        let mut r = MatchRecorder::new("m", 64);
        r.player(1, "sess", "p1", 1500);
        r.set_tick(100);
        for t in 100..104 {
            r.set_tick(t);
            r.aim(1, t, t as f32, 0.0);
            r.command(1);
        }
        r.aim(1, 110, 5.0, 1.0); // gap: new track
        r.set_tick(110);
        r.trigger(1, 1000);
        r.crosshair(1, 2, 101);
        r.shot(pb::ShotEvent {
            slot: 1,
            tick: 102,
            target_slot: -1,
            ..Default::default()
        });
        let b = r.flush(false);
        assert_eq!(
            (b.match_id.as_str(), b.batch_seq, b.tick_rate),
            ("m", 1, 64)
        );
        assert_eq!(b.players.len(), 1);
        assert_eq!(b.aim.len(), 2);
        assert_eq!((b.aim[0].first_tick, b.aim[0].yaw.len()), (100, 4));
        assert_eq!((b.aim[1].first_tick, b.aim[1].yaw.len()), (110, 1));
        assert_eq!(
            b.commands,
            vec![pb::CommandWindow {
                slot: 1,
                tick_from: 100,
                tick_to: 110,
                commands: 4
            }]
        );
        assert_eq!(b.triggers[0].client_time_us, vec![1000]);
        assert_eq!(b.shots.len(), 1);
        assert_eq!(
            b.crosshair,
            vec![pb::CrosshairEvent {
                slot: 1,
                target_slot: 2,
                tick: 101
            }]
        );

        // Unchanged players are not resent; an empty window carries its commands forward.
        r.player(1, "sess", "p1", 1500);
        r.command(1);
        let b = r.flush(false);
        assert_eq!(b.batch_seq, 2);
        assert!(b.players.is_empty() && b.commands.is_empty() && b.aim.is_empty());
        r.set_tick(120);
        let b = r.flush(true);
        assert_eq!(
            b.commands,
            vec![pb::CommandWindow {
                slot: 1,
                tick_from: 110,
                tick_to: 120,
                commands: 1
            }]
        );
        assert!(b.match_over);
    }

    fn decode_track(t: &pb::MotionTrack) -> Vec<[i32; 6]> {
        let mut cur = [0i32; 6];
        (0..t.x_cm.len())
            .map(|i| {
                for (k, v) in [
                    &t.x_cm, &t.y_cm, &t.z_cm, &t.vx_cm_s, &t.vy_cm_s, &t.vz_cm_s,
                ]
                .iter()
                .enumerate()
                {
                    cur[k] = cur[k].wrapping_add(v[i]);
                }
                cur
            })
            .collect()
    }

    #[test]
    fn v1_callers_get_v1_batches() {
        let mut r = MatchRecorder::new("m", 64);
        r.player(1, "s", "p", 0);
        r.aim(1, 1, 0.0, 0.0);
        let b = r.flush(true);
        assert_eq!(b.schema_version, 0);
        assert!(b.map.is_none() && b.map_geometry.is_none() && b.motion.is_empty() && b.mode == 0);
    }

    #[test]
    fn motion_is_strided_delta_coded_and_absolute_per_batch() {
        let mut r = MatchRecorder::new("m", 64);
        r.set_mode(pb::GameMode::Extraction);
        r.set_map(pb::MapGeometry {
            map_id: "yard".into(),
            version: 3,
            ..Default::default()
        });
        r.player(2, "s", "p", 0);
        r.player_profile(2, 1, pb::InputDevice::Controller, true);
        for t in 0..16u32 {
            r.motion(2, 100 + t, [t as f32 * 0.25, 1.0, 1.7], [4.0, 0.0, 0.0]);
        }
        r.motion(2, 140, [9.0, 9.0, 1.7], [0.0; 3]); // gap: new track
        let b = r.flush(false);
        assert_eq!(b.schema_version, SCHEMA_V2);
        assert_eq!(b.mode, pb::GameMode::Extraction as i32);
        assert_eq!(
            b.map,
            Some(pb::MapRef {
                map_id: "yard".into(),
                version: 3
            })
        );
        assert!(b.map_geometry.is_some());
        assert_eq!(
            (
                b.players[0].team,
                b.players[0].input_device,
                b.players[0].aim_assist
            ),
            (1, pb::InputDevice::Controller as i32, true)
        );
        assert_eq!(b.motion.len(), 2);
        let t = &b.motion[0];
        assert_eq!(
            (t.slot, t.first_tick, t.stride, t.x_cm.len()),
            (2, 100, 4, 4)
        );
        let s = decode_track(t);
        assert_eq!(s[0], [0, 100, 170, 400, 0, 0]);
        assert_eq!(s[3], [300, 100, 170, 400, 0, 0]);
        assert_eq!(
            (b.motion[1].first_tick, decode_track(&b.motion[1])[0][0]),
            (140, 900)
        );

        r.motion(2, 144, [9.5, 9.0, 1.7], [0.0; 3]);
        let b = r.flush(true);
        assert!(
            b.map_geometry.is_none(),
            "geometry goes with one batch only"
        );
        assert_eq!(b.map.as_ref().unwrap().map_id, "yard");
        assert_eq!(
            decode_track(&b.motion[0])[0][0],
            950,
            "each batch starts absolute"
        );
    }

    #[test]
    fn v2_events_are_capped_and_counted() {
        let mut r = MatchRecorder::new("m", 64);
        for i in 0..(MAX_SOUNDS_PER_FLUSH + 5) {
            r.sound(
                i as u32,
                Some(1),
                pb::SoundKind::Footstep,
                [1.0, 2.0, 0.0],
                18.0,
            );
        }
        r.item(pb::ItemEvent {
            item_id: 0,
            ..Default::default()
        });
        for slot in 0..200u32 {
            for t in 0..400u32 {
                r.motion(slot, t * 4, [0.0; 3], [0.0; 3]);
            }
        }
        let b = r.flush(false);
        assert_eq!(b.sounds.len(), MAX_SOUNDS_PER_FLUSH);
        assert_eq!(b.sounds[0].radius_cm, 1800);
        let samples: usize = b.motion.iter().map(|t| t.x_cm.len()).sum();
        assert_eq!(samples, MAX_MOTION_SAMPLES_PER_FLUSH);
        assert_eq!(
            b.dropped_events as usize,
            5 + 1 + (200 * 400 - MAX_MOTION_SAMPLES_PER_FLUSH)
        );
        assert_eq!(r.flush(false).dropped_events, 0);
    }

    #[test]
    fn decoys_report_lifecycle_track_and_recipients() {
        let mut r = MatchRecorder::new("m", 64);
        assert!(
            r.flush(false).decoys.is_empty(),
            "no decoys unless the game creates one"
        );
        assert!(r.decoy_create(7, 2, &[3], Some(5)));
        assert!(
            !r.decoy_create(7, 2, &[3], None),
            "ids are unique while the decoy exists"
        );
        assert!(!r.decoy_create(0, 2, &[3], None));
        for t in 100..112u32 {
            r.decoy_motion(7, t, [30.0 + t as f32 * 0.05, 12.0, 1.6], [3.2, 0.0, 0.0]);
        }
        r.decoy_motion(8, 100, [0.0; 3], [0.0; 3]); // unknown decoy
        r.decoy_unreplicated(7, 105); // never replicated
        let b = r.flush(false);
        assert_eq!(b.schema_version, SCHEMA_V2);
        assert_eq!(b.dropped_events, 4);
        let d = &b.decoys[0];
        assert_eq!(
            (
                d.decoy_id,
                d.team,
                d.spawn_tick,
                d.despawn_tick,
                d.cloned_from_slot
            ),
            (7, 2, 0, 0, 5),
            "pre-roll: reported, not replicated"
        );
        assert_eq!(d.recipients, vec![3]);
        let t = d.track.as_ref().unwrap();
        assert_eq!((t.first_tick, t.stride, t.x_cm.len()), (100, 4, 3));
        assert_eq!(decode_track(t)[0][..3], [3500, 1200, 160]);

        r.decoy_replicated(7, 113);
        r.decoy_replicated(7, 114); // replicated once only
        r.decoy_motion(7, 112, [36.0, 12.0, 1.6], [0.0; 3]);
        r.decoy_motion(7, 116, [36.0, 12.0, 1.6], [0.0; 3]);
        r.decoy_unreplicated(7, 118);
        r.decoy_motion(7, 120, [36.0, 13.0, 1.6], [0.0; 3]); // post-roll
        let b = r.flush(false);
        let d = &b.decoys[0];
        assert_eq!(
            (d.spawn_tick, d.despawn_tick, b.dropped_events),
            (113, 118, 1)
        );
        assert_eq!(
            decode_track(d.track.as_ref().unwrap())[0][0],
            3600,
            "each batch starts absolute"
        );
        assert_eq!(
            d.track.as_ref().unwrap().x_cm.len(),
            3,
            "post-roll motion is kept"
        );

        r.decoy_end(7);
        r.decoy_motion(7, 124, [36.0, 12.0, 1.6], [0.0; 3]); // after the end
        let b = r.flush(false);
        assert_eq!(
            (b.decoys.len(), b.decoys[0].despawn_tick, b.dropped_events),
            (1, 118, 1)
        );
        assert!(
            r.flush(false).decoys.is_empty(),
            "forgotten once its end was sent"
        );

        for id in 1..=(MAX_DECOYS_ALIVE as u32 + 2) {
            r.decoy_create(id, 1, &[1; MAX_DECOY_RECIPIENTS + 1], None);
        }
        let b = r.flush(false);
        assert_eq!(b.decoys.len(), MAX_DECOYS_ALIVE);
        assert!(b
            .decoys
            .iter()
            .all(|d| d.recipients.len() == MAX_DECOY_RECIPIENTS && d.track.is_none()));
        assert_eq!(b.dropped_events as usize, MAX_DECOYS_ALIVE + 2);
    }

    /// The client budget for the game server: a 10-player match at 64 ticks/s with motion at
    /// the default stride adds only a few bytes per player-tick on top of v1 aim tracks.
    #[test]
    fn motion_bytes_per_player_tick() {
        let mut r = MatchRecorder::new("m", 64);
        let mut seed = 0x9e3779b97f4a7c15u64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % 1000) as f32 / 1000.0
        };
        let mut pos = [[0.0f32; 3]; 10];
        for t in 0..64u32 {
            for (slot, p) in pos.iter_mut().enumerate() {
                let v = [5.0 * (rnd() - 0.5) * 2.0, 5.0 * (rnd() - 0.5) * 2.0, 0.0];
                p[0] += v[0] / 64.0;
                p[1] += v[1] / 64.0;
                r.motion(slot as u32, t, [30.0 + p[0], 20.0 + p[1], 1.7], v);
            }
        }
        let b = r.flush(false);
        let bytes: usize = b.motion.iter().map(|t| t.encoded_len()).sum();
        let per = bytes as f64 / (10.0 * 64.0);
        eprintln!("motion: {per:.2} bytes per player-tick");
        assert!(per < 4.0, "motion costs {per:.2} bytes per player-tick");
    }

    /// A minimal /v1/ingest: answers the first copy of each batch "busy", then accepts it;
    /// drops the connection once to force a resend.
    fn fake_gateway(listener: TcpListener, batches: usize) -> JoinHandle<Vec<u64>> {
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            let mut busy_sent = std::collections::HashSet::new();
            let mut dropped_once = false;
            while seen.len() < batches {
                let (tcp, _) = listener.accept().unwrap();
                let mut ws = tungstenite::accept(tcp).unwrap();
                while let Ok(msg) = ws.read() {
                    let WsMessage::Binary(data) = msg else {
                        continue;
                    };
                    let b = pb::GameplayBatch::decode(&data[..]).unwrap();
                    if b.batch_seq == 2 && !dropped_once {
                        dropped_once = true;
                        break; // connection lost before the ack
                    }
                    let mut ack = pb::IngestAck {
                        match_id: b.match_id.clone(),
                        batch_seq: b.batch_seq,
                        accepted: true,
                        ..Default::default()
                    };
                    if busy_sent.insert(b.batch_seq) {
                        ack.accepted = false;
                        ack.error = "busy".into();
                    } else {
                        seen.push(b.batch_seq);
                    }
                    ws.send(WsMessage::Binary(ack.encode_to_vec().into()))
                        .unwrap();
                    if seen.len() == batches {
                        break;
                    }
                }
            }
            seen
        })
    }

    #[test]
    fn stream_delivers_in_order_through_busy_and_reconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = fake_gateway(listener, 3);
        let (stream, events) = GameplayStream::start(&format!("ws://{addr}/v1/ingest"), "k", &[]);
        let mut rec = MatchRecorder::new("m1", 64);
        for _ in 0..3 {
            stream.send(rec.flush(false)).unwrap();
        }
        drop(stream); // waits for all three acks
        assert_eq!(server.join().unwrap(), vec![1, 2, 3]);
        let acked: Vec<u64> = events
            .try_iter()
            .filter_map(|e| match e {
                IngestEvent::Acked {
                    batch_seq,
                    accepted: true,
                    ..
                } => Some(batch_seq),
                _ => None,
            })
            .collect();
        assert_eq!(acked, vec![1, 2, 3]);
    }

    #[test]
    fn drop_does_not_hang_without_a_gateway() {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (stream, _events) =
            GameplayStream::start(&format!("ws://127.0.0.1:{port}/v1/ingest"), "k", &[]);
        stream
            .send(MatchRecorder::new("m", 64).flush(true))
            .unwrap();
        let t = Instant::now();
        drop(stream);
        assert!(t.elapsed() < Duration::from_secs(15));
    }

    #[test]
    fn decoy_interactions_are_recorded_and_bounded() {
        let mut r = MatchRecorder::new("m-decoy", 64);
        r.decoy_interaction(1, 42, 100, pb::DecoyInteractionKind::AimSnap, 1.2, 19.5);
        // Invalid decoy_id (0) and negative aim error are ignored.
        r.decoy_interaction(1, 0, 101, pb::DecoyInteractionKind::Fire, 0.5, 10.0);
        r.decoy_interaction(1, 42, 102, pb::DecoyInteractionKind::Fire, -1.0, 10.0);
        let b = r.flush(false);
        assert_eq!(b.decoy_interactions.len(), 1);
        assert_eq!(b.decoy_interactions[0].decoy_id, 42);
        assert_eq!(
            b.decoy_interactions[0].kind,
            pb::DecoyInteractionKind::AimSnap as i32
        );
    }
}
