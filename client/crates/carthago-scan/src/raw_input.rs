//! User-mode Raw Input (`WM_INPUT`) mouse/HID forensics (pure Rust, portable, bounded memory).
//!
//! Strictly observes **mouse/pointer** HID metadata and numeric inter-event timing kinematics:
//! - NEVER captures keyboard events or keystrokes (`RIM_TYPEMOUSE` / Usage `0x01:0x02` only).
//! - NEVER stores or transmits device serial numbers, Windows device paths, user paths, or
//!   cursor coordinates.
//! - Runs with fixed-size stack/struct buffers (zero heap allocation on the mouse event hot path)
//!   so CPU and memory overhead stay strictly bounded.

use carthago_proto::v1::InputAnomalyFlag;

/// Configurable USB VID/PID profile for microcontroller / HID-bridge mouse emulators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HidProfile {
    pub vid: u16,
    /// `None` matches any PID under `vid`; `Some(pid)` requires exact PID match.
    pub pid: Option<u16>,
    pub label: &'static str,
}

/// Publicly documented microcontroller and USB HID bridge VID/PID profiles commonly used by
/// external hardware mouse-injection devices (Arduino, Teensy, RP2040, ESP32 TinyUSB, WCH
/// KMBox/CH9329 bridges). Matches are advisory/trial indicators only — legitimate makers and
/// custom peripherals also use these VID/PIDs.
pub const DEFAULT_SUSPICIOUS_HID_PROFILES: &[HidProfile] = &[
    HidProfile {
        vid: 0x2341,
        pid: Some(0x8036),
        label: "arduino_leonardo",
    },
    HidProfile {
        vid: 0x2341,
        pid: Some(0x8037),
        label: "arduino_micro",
    },
    HidProfile {
        vid: 0x2341,
        pid: Some(0x803c),
        label: "arduino_esplora",
    },
    HidProfile {
        vid: 0x2341,
        pid: Some(0x003e),
        label: "arduino_due",
    },
    HidProfile {
        vid: 0x1b4f,
        pid: Some(0x9206),
        label: "sparkfun_promicro",
    },
    HidProfile {
        vid: 0x239a,
        pid: Some(0x800c),
        label: "adafruit_hid",
    },
    HidProfile {
        vid: 0x16c0,
        pid: Some(0x0482),
        label: "teensy_hid",
    },
    HidProfile {
        vid: 0x16c0,
        pid: Some(0x0486),
        label: "teensy_rawhid",
    },
    HidProfile {
        vid: 0x2e8a,
        pid: Some(0x0005),
        label: "rp2040_pico",
    },
    HidProfile {
        vid: 0x2e8a,
        pid: Some(0x000a),
        label: "rp2040_hid",
    },
    HidProfile {
        vid: 0x303a,
        pid: Some(0x1001),
        label: "esp32_tinyusb",
    },
    HidProfile {
        vid: 0x303a,
        pid: Some(0x4001),
        label: "esp32_s3_hid",
    },
    HidProfile {
        vid: 0x1a86,
        pid: Some(0xe029),
        label: "wch_ch9329_hid",
    },
    HidProfile {
        vid: 0x1a86,
        pid: Some(0xfe07),
        label: "wch_hid_bridge",
    },
];

/// Extracts only `(VID, PID)` from a Windows `RIDI_DEVICENAME` HID path such as
/// `\\?\HID#VID_2341&PID_8036&MI_02#7&12345678&0&0000#{378de44c-...}` and immediately discards
/// all remaining path components and serial numbers.
pub fn parse_hid_vid_pid(device_name: &str) -> Option<(u16, u16)> {
    let bytes = device_name.as_bytes();
    let vid = find_hex_tag(bytes, b"VID_")?;
    let pid = find_hex_tag(bytes, b"PID_")?;
    Some((vid, pid))
}

fn find_hex_tag(haystack: &[u8], tag: &[u8; 4]) -> Option<u16> {
    if haystack.len() < 8 {
        return None;
    }
    for i in 0..=haystack.len() - 8 {
        if haystack[i..i + 4].eq_ignore_ascii_case(tag) {
            let hex_slice = &haystack[i + 4..i + 8];
            let s = std::str::from_utf8(hex_slice).ok()?;
            if let Ok(v) = u16::from_str_radix(s, 16) {
                return Some(v);
            }
        }
    }
    None
}

/// Checks whether `(vid, pid)` matches any profile in `profiles`.
pub fn match_hid_profile(vid: u16, pid: u16, profiles: &[HidProfile]) -> Option<&'static str> {
    profiles
        .iter()
        .find(|p| p.vid == vid && p.pid.is_none_or(|want| want == pid))
        .map(|p| p.label)
}

/// Configuration thresholds for [`RawInputAnalyzer`].
#[derive(Debug, Clone, Copy)]
pub struct RawInputConfig {
    /// Burst threshold for `hDevice == NULL` raw mouse events in one reporting window.
    pub min_null_device_events: u32,
    /// Burst threshold for `LLMHF_INJECTED` / `LLMHF_LOWER_IL_INJECTED` events in one window.
    pub min_injected_events: u32,
    /// Activity window (microseconds) in which >=2 distinct mouse HID handles must both
    /// deliver active movement to count as concurrent mice.
    pub concurrent_window_us: u64,
    /// Minimum events per handle within `concurrent_window_us` to consider that handle active
    /// (filters accidental single-tick touchpad brushes).
    pub min_events_per_mouse: u32,
    /// Minimum inter-event intervals required before evaluating polling quantization.
    pub min_quantization_samples: usize,
    /// Mode bin share (0..=1000) above which a low-jitter non-standard interval stream is
    /// flagged as quantized.
    pub quantization_threshold_x1000: u16,
    /// Standard deviation ceiling (microseconds) for the dominant cluster to distinguish
    /// synthetic fixed-period timer injection from natural USB polling jitter.
    pub quantization_max_stddev_us: f64,
}

impl Default for RawInputConfig {
    fn default() -> Self {
        Self {
            min_null_device_events: 8,
            min_injected_events: 12,
            concurrent_window_us: 5_000_000, // 5 seconds
            min_events_per_mouse: 6,
            min_quantization_samples: 32,
            quantization_threshold_x1000: 940, // >= 94% in one 250us bin
            quantization_max_stddev_us: 15.0,
        }
    }
}

/// Packed counters and sanitized summary emitted as `FINDING_CODE_INPUT_ANOMALY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputAnomalyReport {
    /// Bitmask of `InputAnomalyFlag`.
    pub flags: u64,
    /// Packed numeric counters (wire field `Finding.b`).
    pub metrics: u64,
    /// Sanitized ASCII indicator summary (`<= 47` bytes; never paths, serials, or keystrokes).
    pub summary: String,
}

/// Packs bounded input anomaly counters into `Finding.b`.
pub fn pack_metrics(
    null_device_events: u32,
    injected_events: u32,
    concurrent_mice: u8,
    suspicious_hid_count: u8,
    quantization_x1000: u16,
) -> u64 {
    let n = u64::from(null_device_events.min(u16::MAX as u32));
    let inj = u64::from(injected_events.min(u16::MAX as u32));
    let mice = u64::from(concurrent_mice);
    let hid = u64::from(suspicious_hid_count);
    let q = u64::from(quantization_x1000.min(1000));
    n | (inj << 16) | (mice << 32) | (hid << 40) | (q << 48)
}

#[derive(Debug, Clone, Copy, Default)]
struct ActiveHandle {
    handle: u64,
    last_us: u64,
    events: u32,
}

const MAX_TRACKED_HANDLES: usize = 8;
const MAX_INTERVAL_SAMPLES: usize = 64;
const MAX_SUSPICIOUS_PROFILES: usize = 4;

/// Zero-allocation hot-path analyzer for user-mode mouse Raw Input metadata & kinematics.
pub struct RawInputAnalyzer {
    cfg: RawInputConfig,
    profiles: &'static [HidProfile],
    null_device_events: u32,
    injected_events: u32,
    handles: [ActiveHandle; MAX_TRACKED_HANDLES],
    intervals_us: [u32; MAX_INTERVAL_SAMPLES],
    interval_len: usize,
    interval_pos: usize,
    last_event_us: u64,
    suspicious_hid: [(u16, u16); MAX_SUSPICIOUS_PROFILES],
    suspicious_hid_len: usize,
}

impl Default for RawInputAnalyzer {
    fn default() -> Self {
        Self::new(RawInputConfig::default(), DEFAULT_SUSPICIOUS_HID_PROFILES)
    }
}

impl RawInputAnalyzer {
    pub fn new(cfg: RawInputConfig, profiles: &'static [HidProfile]) -> Self {
        Self {
            cfg,
            profiles,
            null_device_events: 0,
            injected_events: 0,
            handles: [ActiveHandle::default(); MAX_TRACKED_HANDLES],
            intervals_us: [0; MAX_INTERVAL_SAMPLES],
            interval_len: 0,
            interval_pos: 0,
            last_event_us: 0,
            suspicious_hid: [(0, 0); MAX_SUSPICIOUS_PROFILES],
            suspicious_hid_len: 0,
        }
    }

    /// Records one `WM_INPUT` mouse event (`RIM_TYPEMOUSE` only).
    /// `device_handle == 0` corresponds to `RAWINPUTHEADER.hDevice == NULL`.
    /// `timestamp_us` is a monotonic microsecond timestamp.
    /// `has_motion` indicates non-zero pointer delta or button state change.
    pub fn record_raw_mouse(&mut self, device_handle: u64, timestamp_us: u64, has_motion: bool) {
        if device_handle == 0 {
            self.null_device_events = self.null_device_events.saturating_add(1);
        } else {
            self.touch_handle(device_handle, timestamp_us);
        }

        if has_motion {
            if self.last_event_us != 0 && timestamp_us > self.last_event_us {
                let dt = timestamp_us - self.last_event_us;
                // Only record plausible active-movement intervals (200us..=250ms).
                if (200..=250_000).contains(&dt) {
                    self.intervals_us[self.interval_pos] = dt as u32;
                    self.interval_pos = (self.interval_pos + 1) % MAX_INTERVAL_SAMPLES;
                    if self.interval_len < MAX_INTERVAL_SAMPLES {
                        self.interval_len += 1;
                    }
                }
            }
            self.last_event_us = timestamp_us;
        }
    }

    /// Adds a delta of `LLMHF_INJECTED` / `LLMHF_LOWER_IL_INJECTED` mouse events observed by
    /// the low-level mouse hook during the reporting window.
    pub fn record_injected_delta(&mut self, delta: u32) {
        self.injected_events = self.injected_events.saturating_add(delta);
    }

    /// Replaces the currently detected suspicious mouse HID `(vid, pid)` list from a fresh
    /// `GetRawInputDeviceList` / `GetRawInputDeviceInfoW` (`RIM_TYPEMOUSE` only) enumeration.
    pub fn set_enumerated_mouse_devices<'a, I>(&mut self, device_names: I)
    where
        I: IntoIterator<Item = &'a str>,
    {
        self.suspicious_hid_len = 0;
        for name in device_names {
            let Some((vid, pid)) = parse_hid_vid_pid(name) else {
                continue;
            };
            if match_hid_profile(vid, pid, self.profiles).is_none() {
                continue;
            }
            if self.suspicious_hid[..self.suspicious_hid_len].contains(&(vid, pid)) {
                continue;
            }
            if self.suspicious_hid_len < MAX_SUSPICIOUS_PROFILES {
                self.suspicious_hid[self.suspicious_hid_len] = (vid, pid);
                self.suspicious_hid_len += 1;
            }
        }
    }

    fn touch_handle(&mut self, handle: u64, now_us: u64) {
        // Update existing slot or expire stale slots outside the concurrent window.
        let mut empty_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_us = u64::MAX;

        for (i, slot) in self.handles.iter_mut().enumerate() {
            if slot.handle == handle {
                if now_us.saturating_sub(slot.last_us) > self.cfg.concurrent_window_us {
                    slot.events = 0;
                }
                slot.last_us = now_us;
                slot.events = slot.events.saturating_add(1);
                return;
            }
            if slot.handle == 0 && empty_idx.is_none() {
                empty_idx = Some(i);
            }
            if slot.last_us < oldest_us {
                oldest_us = slot.last_us;
                oldest_idx = i;
            }
        }

        let target = empty_idx.unwrap_or(oldest_idx);
        self.handles[target] = ActiveHandle {
            handle,
            last_us: now_us,
            events: 1,
        };
    }

    fn concurrent_active_mice(&self, now_us: u64) -> u8 {
        let mut count = 0u8;
        for slot in &self.handles {
            if slot.handle != 0
                && slot.events >= self.cfg.min_events_per_mouse
                && now_us.saturating_sub(slot.last_us) <= self.cfg.concurrent_window_us
            {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Evaluates polling-interval quantization across the bounded ring buffer.
    /// Returns `(is_anomalous, mode_share_x1000)`.
    fn evaluate_quantization(&self) -> (bool, u16) {
        let n = self.interval_len;
        if n < self.cfg.min_quantization_samples {
            return (false, 0);
        }
        let samples = &self.intervals_us[..n];

        // Find dominant 250us bucket without allocating.
        let mut best_bin = 0u32;
        let mut best_count = 0usize;
        for &dt in samples {
            let bin = dt / 250;
            let mut c = 0usize;
            for &other in samples {
                if other / 250 == bin {
                    c += 1;
                }
            }
            if c > best_count {
                best_count = c;
                best_bin = bin;
            }
        }

        let share_x1000 = ((best_count * 1000) / n).min(1000) as u16;
        if share_x1000 < self.cfg.quantization_threshold_x1000 {
            return (false, share_x1000);
        }

        // Compute mean and standard deviation within the dominant cluster.
        let mut sum = 0.0f64;
        let mut cnt = 0usize;
        for &dt in samples {
            if dt / 250 == best_bin {
                sum += f64::from(dt);
                cnt += 1;
            }
        }
        if cnt < 2 {
            return (false, share_x1000);
        }
        let mean = sum / (cnt as f64);

        // Natural hardware USB mice poll on exact 1ms / 2ms / 4ms / 8ms USB frames (1000,
        // 2000, 4000, 8000 us) with small jitter. Only flag extreme zero-jitter timer lock
        // when the period is non-standard (> 9ms, e.g. 15ms/16ms Sleep-loop aimbot) OR jitter
        // collapses below hardware USB scheduling variance (< 15us) on >= 32 consecutive samples.
        let mut var = 0.0f64;
        for &dt in samples {
            if dt / 250 == best_bin {
                let d = f64::from(dt) - mean;
                var += d * d;
            }
        }
        let stddev = (var / (cnt as f64)).sqrt();
        let is_standard_usb_period = [1000.0, 2000.0, 4000.0, 8000.0]
            .iter()
            .any(|&p| (mean - p).abs() <= 150.0);

        let anomalous = stddev <= self.cfg.quantization_max_stddev_us
            && (!is_standard_usb_period || stddev <= 2.0);
        (anomalous, share_x1000)
    }

    /// Snapshots any active input anomalies at `now_us` and resets per-window event counters.
    /// Enumerated suspicious HID profiles remain cached until the next device refresh.
    pub fn snapshot_and_reset(&mut self, now_us: u64) -> Option<InputAnomalyReport> {
        let mut flags = 0u64;
        if self.null_device_events >= self.cfg.min_null_device_events {
            flags |= InputAnomalyFlag::NullDeviceBurst as u64;
        }
        if self.injected_events >= self.cfg.min_injected_events {
            flags |= InputAnomalyFlag::LlmhfInjected as u64;
        }
        let concurrent_mice = self.concurrent_active_mice(now_us);
        if concurrent_mice >= 2 {
            flags |= InputAnomalyFlag::ConcurrentMice as u64;
        }
        let hid_count = self.suspicious_hid_len as u8;
        if hid_count > 0 {
            flags |= InputAnomalyFlag::SuspiciousHidProfile as u64;
        }
        let (quantized, quant_x1000) = self.evaluate_quantization();
        if quantized {
            flags |= InputAnomalyFlag::PollingQuantization as u64;
        }

        let null_events = self.null_device_events;
        let injected = self.injected_events;

        // Reset per-window counters (preserve handle timestamps and enumerated HID profiles).
        self.null_device_events = 0;
        self.injected_events = 0;
        self.interval_len = 0;
        self.interval_pos = 0;
        self.last_event_us = 0;

        if flags == 0 {
            return None;
        }

        let metrics = pack_metrics(
            null_events,
            injected,
            concurrent_mice,
            hid_count,
            if quantized { quant_x1000 } else { 0 },
        );
        let summary = self.format_summary(flags);
        Some(InputAnomalyReport {
            flags,
            metrics,
            summary,
        })
    }

    /// Formats a sanitized ASCII summary (`<= 47` bytes) containing ONLY indicator names and
    /// optional `vid:pid` hex pairs — never device serials, Windows paths, or keystrokes.
    fn format_summary(&self, flags: u64) -> String {
        let mut parts: Vec<String> = Vec::with_capacity(5);
        if flags & (InputAnomalyFlag::NullDeviceBurst as u64) != 0 {
            parts.push("null_dev".to_string());
        }
        if flags & (InputAnomalyFlag::LlmhfInjected as u64) != 0 {
            parts.push("llmhf_inj".to_string());
        }
        if flags & (InputAnomalyFlag::ConcurrentMice as u64) != 0 {
            parts.push("multi_mouse".to_string());
        }
        if flags & (InputAnomalyFlag::SuspiciousHidProfile as u64) != 0 {
            if self.suspicious_hid_len > 0 {
                let (vid, pid) = self.suspicious_hid[0];
                parts.push(format!("hid:{vid:04x}:{pid:04x}"));
            } else {
                parts.push("hid_profile".to_string());
            }
        }
        if flags & (InputAnomalyFlag::PollingQuantization as u64) != 0 {
            parts.push("quant_poll".to_string());
        }
        let mut joined = parts.join(",");
        if joined.len() > 47 {
            joined.truncate(47);
        }
        joined
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_single_mouse_produces_no_anomaly() {
        let mut an = RawInputAnalyzer::default();
        an.set_enumerated_mouse_devices([
            r"\\?\HID#VID_046D&PID_C547&MI_01#7&1a2b3c4d&0&0000#{378de44c-56ef-11d1-bc8c-00a0c91405dd}",
        ]);
        // Natural 1000Hz USB mouse with typical +/- 80us jitter.
        let mut t = 1_000_000u64;
        for i in 0..48u64 {
            let jitter = (i * 37) % 160;
            t += 920 + jitter;
            an.record_raw_mouse(0x1001, t, true);
        }
        assert!(an.snapshot_and_reset(t).is_none());
    }

    #[test]
    fn null_device_handle_burst_flags_null_dev() {
        let mut an = RawInputAnalyzer::default();
        let mut t = 1_000_000u64;
        for _ in 0..10 {
            t += 12_000;
            an.record_raw_mouse(0, t, true);
        }
        let rep = an.snapshot_and_reset(t).expect("expected null_dev anomaly");
        assert_ne!(rep.flags & (InputAnomalyFlag::NullDeviceBurst as u64), 0);
        assert_eq!(rep.metrics & 0xffff, 10);
        assert!(rep.summary.contains("null_dev"));
    }

    #[test]
    fn llmhf_injected_burst_flags_injected() {
        let mut an = RawInputAnalyzer::default();
        an.record_injected_delta(15);
        let rep = an
            .snapshot_and_reset(2_000_000)
            .expect("expected injected anomaly");
        assert_ne!(rep.flags & (InputAnomalyFlag::LlmhfInjected as u64), 0);
        assert_eq!((rep.metrics >> 16) & 0xffff, 15);
        assert!(rep.summary.contains("llmhf_inj"));
    }

    #[test]
    fn concurrent_active_mice_triggers_only_inside_window() {
        let mut an = RawInputAnalyzer::default();
        // Device A active, then 10 seconds later Device B active -> NOT concurrent.
        for i in 0..8u64 {
            an.record_raw_mouse(0xAA, 1_000_000 + i * 10_000, true);
        }
        for i in 0..8u64 {
            an.record_raw_mouse(0xBB, 11_000_000 + i * 10_000, true);
        }
        assert!(an.snapshot_and_reset(11_100_000).is_none());

        // Both Device A and Device B delivering movement within the same 5s window -> flagged.
        for i in 0..8u64 {
            an.record_raw_mouse(0xAA, 20_000_000 + i * 20_000, true);
            an.record_raw_mouse(0xBB, 20_005_000 + i * 20_000, true);
        }
        let rep = an
            .snapshot_and_reset(20_200_000)
            .expect("expected concurrent mice");
        assert_ne!(rep.flags & (InputAnomalyFlag::ConcurrentMice as u64), 0);
        assert_eq!((rep.metrics >> 32) & 0xff, 2);
        assert!(rep.summary.contains("multi_mouse"));
    }

    #[test]
    fn suspicious_hid_profile_strips_serial_and_path() {
        let mut an = RawInputAnalyzer::default();
        an.set_enumerated_mouse_devices([
            r"\\?\HID#VID_2341&PID_8036&MI_02#7&SECRET_SERIAL_999&0&0000#{378de44c-56ef-11d1-bc8c-00a0c91405dd}",
        ]);
        let rep = an
            .snapshot_and_reset(1_000_000)
            .expect("expected suspicious HID profile");
        assert_ne!(
            rep.flags & (InputAnomalyFlag::SuspiciousHidProfile as u64),
            0
        );
        assert_eq!((rep.metrics >> 40) & 0xff, 1);
        assert!(rep.summary.contains("hid:2341:8036"));
        assert!(!rep.summary.contains("SECRET"));
        assert!(!rep.summary.contains("HID#"));
        assert!(rep.summary.len() <= 47);
    }

    #[test]
    fn quantized_synthetic_polling_loop_is_detected() {
        let mut an = RawInputAnalyzer::default();
        let mut t = 1_000_000u64;
        // Synthetic 15ms exact-period timer loop (15_000us with +/- 2us).
        for i in 0..40u64 {
            t += 15_000 + (i % 3);
            an.record_raw_mouse(0x2002, t, true);
        }
        let rep = an
            .snapshot_and_reset(t)
            .expect("expected polling quantization");
        assert_ne!(
            rep.flags & (InputAnomalyFlag::PollingQuantization as u64),
            0
        );
        assert_eq!((rep.metrics >> 48) & 0xffff, 1000);
        assert!(rep.summary.contains("quant_poll"));
    }

    #[test]
    fn parse_hid_vid_pid_handles_case_and_rejects_malformed() {
        assert_eq!(
            parse_hid_vid_pid(r"\\?\HID#vid_1a86&pid_e029&MI_01#serial"),
            Some((0x1a86, 0xe029))
        );
        assert_eq!(parse_hid_vid_pid(r"\\?\HID#VID_ZZZZ&PID_0001"), None);
        assert_eq!(parse_hid_vid_pid("plain_device"), None);
    }
}
