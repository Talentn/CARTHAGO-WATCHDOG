//! Injected-input and Raw Input (`WM_INPUT`) mouse/HID forensics (plan §6.1).
//!
//! Strictly observes **mouse/pointer** metadata and numeric timing only:
//! - A `WH_MOUSE_LL` hook counts mouse events flagged `LLMHF_INJECTED` /
//!   `LLMHF_LOWER_IL_INJECTED` while a window of the game process has focus.
//! - A hidden message-only window (`HWND_MESSAGE`) registers **mouse-only** Raw Input
//!   (`usUsagePage = 0x01`, `usUsage = 0x02`, `RIDEV_INPUTSINK`) while the game window has
//!   focus and unregisters (`RIDEV_REMOVE`) on focus loss. It reads only
//!   `RAWINPUTHEADER.hDevice` (to detect `NULL`-handle injected bursts and concurrent distinct
//!   mouse handles) and non-zero motion presence (for bounded inter-event timing quantization).
//! - NEVER registers keyboard Raw Input, NEVER reads keystrokes, NEVER records coordinates,
//!   and NEVER retains device serials or paths.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Instant;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetCurrentThread, GetCurrentThreadId, SetThreadPriority,
    THREAD_PRIORITY_ABOVE_NORMAL,
};
use windows_sys::Win32::UI::Input::{
    GetRawInputData, GetRawInputDeviceInfoW, GetRawInputDeviceList, RegisterRawInputDevices,
    HRAWINPUT, RAWINPUT, RAWINPUTDEVICE, RAWINPUTDEVICELIST, RAWINPUTHEADER, RIDEV_INPUTSINK,
    RIDEV_REMOVE, RIDI_DEVICENAME, RID_INPUT, RIM_TYPEMOUSE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    GetForegroundWindow, GetMessageW, GetWindowThreadProcessId, KillTimer, PeekMessageW,
    PostThreadMessageW, RegisterClassW, SetTimer, SetWindowsHookExW, UnhookWindowsHookEx,
    HC_ACTION, HHOOK, HWND_MESSAGE, LLMHF_INJECTED, LLMHF_LOWER_IL_INJECTED, MSG, MSLLHOOKSTRUCT,
    PM_NOREMOVE, WH_MOUSE_LL, WM_INPUT, WM_QUIT, WM_TIMER, WNDCLASSW,
};

use crate::raw_input::{InputAnomalyReport, RawInputAnalyzer};

static EVENTS: AtomicU64 = AtomicU64::new(0);
static INJECTED: AtomicU64 = AtomicU64::new(0);
static LOWER_IL: AtomicU64 = AtomicU64::new(0);
static FOCUSED_MS: AtomicU64 = AtomicU64::new(0);
static THREAD_CPU_NS: AtomicU64 = AtomicU64::new(0);
static RUNNING: AtomicBool = AtomicBool::new(false);
/// The process whose focus arms the hook; 0 = this process.
static WATCHED_PID: AtomicU32 = AtomicU32::new(0);

static EPOCH: OnceLock<Instant> = OnceLock::new();
static ANALYZER: OnceLock<Mutex<RawInputAnalyzer>> = OnceLock::new();

fn monotonic_us() -> u64 {
    EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_micros()
        .min(u64::MAX as u128) as u64
}

fn analyzer() -> &'static Mutex<RawInputAnalyzer> {
    ANALYZER.get_or_init(|| Mutex::new(RawInputAnalyzer::default()))
}

/// Counts input while a window of `pid` has focus instead of this process's own (for a
/// companion that sits beside the game). 0 restores the default.
pub fn watch_pid(pid: u32) {
    WATCHED_PID.store(pid, Relaxed);
}

const POLL_MS: u32 = 250;
const HID_USAGE_PAGE_GENERIC: u16 = 0x01;
const HID_USAGE_GENERIC_MOUSE: u16 = 0x02;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InputCounters {
    pub mouse_events: u64,
    pub injected: u64,
    pub lower_il_injected: u64,
    pub focused_ms: u64,
}

pub fn counters() -> InputCounters {
    InputCounters {
        mouse_events: EVENTS.load(Relaxed),
        injected: INJECTED.load(Relaxed),
        lower_il_injected: LOWER_IL.load(Relaxed),
        focused_ms: FOCUSED_MS.load(Relaxed),
    }
}

pub fn thread_cpu_ns() -> u64 {
    THREAD_CPU_NS.load(Relaxed)
}

/// Refreshes the enumerated mouse HID device profiles via `GetRawInputDeviceList` /
/// `GetRawInputDeviceInfoW` (strictly `RIM_TYPEMOUSE` only, discarding device paths and serials
/// immediately after extracting `(VID, PID)`), folds in `injected_delta`, and snapshots any
/// active Raw Input mouse anomaly for the reporting window.
pub fn snapshot_raw_input(injected_delta: u32) -> Option<InputAnomalyReport> {
    let device_names = enumerate_mouse_device_names();
    let now = monotonic_us();
    let mut guard = analyzer().lock().ok()?;
    guard.set_enumerated_mouse_devices(device_names.iter().map(String::as_str));
    guard.record_injected_delta(injected_delta);
    guard.snapshot_and_reset(now)
}

/// Enumerates attached `RIM_TYPEMOUSE` Raw Input devices only (bounded at 64 devices).
/// Caller immediately extracts only `(VID, PID)` and discards the strings.
fn enumerate_mouse_device_names() -> Vec<String> {
    let mut count = 0u32;
    let entry_size = std::mem::size_of::<RAWINPUTDEVICELIST>() as u32;
    if unsafe { GetRawInputDeviceList(std::ptr::null_mut(), &mut count, entry_size) } != 0 {
        return Vec::new();
    }
    if count == 0 {
        return Vec::new();
    }
    let capped = (count as usize).min(64);
    let mut list: Vec<RAWINPUTDEVICELIST> = vec![unsafe { std::mem::zeroed() }; capped];
    let mut actual = capped as u32;
    let got = unsafe { GetRawInputDeviceList(list.as_mut_ptr(), &mut actual, entry_size) };
    if got == u32::MAX {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut name_buf = [0u16; 260];
    for dev in &list[..(got as usize).min(capped)] {
        if dev.dwType != RIM_TYPEMOUSE {
            continue;
        }
        let mut chars = name_buf.len() as u32;
        let rc = unsafe {
            GetRawInputDeviceInfoW(
                dev.hDevice,
                RIDI_DEVICENAME,
                name_buf.as_mut_ptr().cast(),
                &mut chars,
            )
        };
        if rc != u32::MAX && rc > 0 {
            let len = name_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or((rc as usize).min(name_buf.len()));
            out.push(String::from_utf16_lossy(&name_buf[..len]));
        }
    }
    out
}

unsafe extern "system" fn mouse_proc(code: i32, w: WPARAM, l: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 && l != 0 {
        let ev = unsafe { &*(l as *const MSLLHOOKSTRUCT) };
        EVENTS.fetch_add(1, Relaxed);
        if ev.flags & LLMHF_INJECTED != 0 {
            INJECTED.fetch_add(1, Relaxed);
        }
        if ev.flags & LLMHF_LOWER_IL_INJECTED != 0 {
            LOWER_IL.fetch_add(1, Relaxed);
        }
    }
    unsafe { CallNextHookEx(std::ptr::null_mut(), code, w, l) }
}

unsafe extern "system" fn raw_wnd_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if msg == WM_INPUT {
        handle_wm_input(l as HRAWINPUT);
        return 0;
    }
    unsafe { DefWindowProcW(hwnd, msg, w, l) }
}

fn handle_wm_input(hraw: HRAWINPUT) {
    let mut buf = [0u8; 96];
    let mut size = buf.len() as u32;
    let header_size = std::mem::size_of::<RAWINPUTHEADER>() as u32;
    let got = unsafe {
        GetRawInputData(
            hraw,
            RID_INPUT,
            buf.as_mut_ptr().cast(),
            &mut size,
            header_size,
        )
    };
    if got == u32::MAX || (got as usize) < std::mem::size_of::<RAWINPUT>() {
        return;
    }
    let raw = unsafe { &*(buf.as_ptr() as *const RAWINPUT) };
    if raw.header.dwType != RIM_TYPEMOUSE {
        return;
    }
    let handle = raw.header.hDevice as usize as u64;
    let mouse = unsafe { &raw.data.mouse };
    let has_motion = mouse.lLastX != 0
        || mouse.lLastY != 0
        || unsafe { mouse.Anonymous.Anonymous.usButtonFlags } != 0;
    let now = monotonic_us();
    // Never block the message pump thread: skip sample if scheduler is currently snapshotting.
    if let Ok(mut guard) = analyzer().try_lock() {
        guard.record_raw_mouse(handle, now, has_motion);
    }
}

fn create_message_window(module: windows_sys::Win32::Foundation::HMODULE) -> HWND {
    // "CarthagoRawMouse\0"
    let class_name: Vec<u16> = "CarthagoRawMouse\0".encode_utf16().collect();
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(raw_wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: module,
        hIcon: std::ptr::null_mut(),
        hCursor: std::ptr::null_mut(),
        hbrBackground: std::ptr::null_mut(),
        lpszMenuName: std::ptr::null(),
        lpszClassName: class_name.as_ptr(),
    };
    unsafe { RegisterClassW(&wc) };
    unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            module,
            std::ptr::null(),
        )
    }
}

fn set_raw_mouse_registration(hwnd: HWND, enable: bool) -> bool {
    if hwnd.is_null() {
        return false;
    }
    let rid = RAWINPUTDEVICE {
        usUsagePage: HID_USAGE_PAGE_GENERIC,
        usUsage: HID_USAGE_GENERIC_MOUSE,
        dwFlags: if enable {
            RIDEV_INPUTSINK
        } else {
            RIDEV_REMOVE
        },
        hwndTarget: if enable { hwnd } else { std::ptr::null_mut() },
    };
    unsafe { RegisterRawInputDevices(&rid, 1, std::mem::size_of::<RAWINPUTDEVICE>() as u32) != 0 }
}

fn game_focused(pid: u32) -> bool {
    let fg = unsafe { GetForegroundWindow() };
    if fg.is_null() {
        return false;
    }
    let mut owner = 0u32;
    unsafe { GetWindowThreadProcessId(fg, &mut owner) };
    owner == pid
}

fn run(tid_out: Arc<AtomicU32>) {
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL) };
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    // Creates this thread's message queue before the id is published, so a WM_QUIT posted
    // right after start is not lost.
    unsafe { PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_NOREMOVE) };
    tid_out.store(unsafe { GetCurrentThreadId() }, Relaxed);
    let pid = unsafe { GetCurrentProcessId() };
    let timer = unsafe { SetTimer(std::ptr::null_mut(), 0, POLL_MS, None) };
    let module = unsafe { GetModuleHandleW(std::ptr::null()) };
    let raw_hwnd = create_message_window(module);
    let mut raw_registered = false;
    let mut hook: HHOOK = std::ptr::null_mut();
    while unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) } > 0 {
        if msg.message != WM_TIMER {
            unsafe { DispatchMessageW(&msg) };
            continue;
        }
        let focused = game_focused(match WATCHED_PID.load(Relaxed) {
            0 => pid,
            other => other,
        });
        if focused {
            FOCUSED_MS.fetch_add(POLL_MS as u64, Relaxed);
            if hook.is_null() {
                hook = unsafe { SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_proc), module, 0) };
            }
            if !raw_registered {
                raw_registered = set_raw_mouse_registration(raw_hwnd, true);
            }
        } else {
            if !hook.is_null() {
                unsafe { UnhookWindowsHookEx(hook) };
                hook = std::ptr::null_mut();
            }
            if raw_registered {
                let _ = set_raw_mouse_registration(raw_hwnd, false);
                raw_registered = false;
            }
        }
        THREAD_CPU_NS.store(
            carthago_sched::clock::cycles_to_ns(carthago_sched::clock::thread_cycles()),
            Relaxed,
        );
    }
    if raw_registered {
        let _ = set_raw_mouse_registration(raw_hwnd, false);
    }
    if !raw_hwnd.is_null() {
        unsafe { DestroyWindow(raw_hwnd) };
    }
    if !hook.is_null() {
        unsafe { UnhookWindowsHookEx(hook) };
    }
    unsafe { KillTimer(std::ptr::null_mut(), timer) };
}

/// The hook + Raw Input thread; dropped (or [`InputMonitor::stop`]) unhooks and joins it. One per process.
pub struct InputMonitor {
    tid: Arc<AtomicU32>,
    thread: Option<JoinHandle<()>>,
}

impl InputMonitor {
    pub fn start() -> std::io::Result<Self> {
        if RUNNING.swap(true, Relaxed) {
            return Err(std::io::Error::other("input monitor already running"));
        }
        let tid = Arc::new(AtomicU32::new(0));
        let t = tid.clone();
        match std::thread::Builder::new()
            .name("carthago-input".into())
            .stack_size(64 * 1024)
            .spawn(move || run(t))
        {
            Ok(thread) => Ok(Self {
                tid,
                thread: Some(thread),
            }),
            Err(e) => {
                RUNNING.store(false, Relaxed);
                Err(e)
            }
        }
    }

    pub fn stop(&mut self) {
        let Some(t) = self.thread.take() else { return };
        loop {
            let tid = self.tid.load(Relaxed);
            if tid != 0 && unsafe { PostThreadMessageW(tid, WM_QUIT, 0, 0) } != 0 {
                break;
            }
            if t.is_finished() {
                break;
            }
            std::thread::yield_now();
        }
        let _ = t.join();
        RUNNING.store(false, Relaxed);
    }
}

impl Drop for InputMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}
