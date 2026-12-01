//! Read-only user-mode Kernel DMA Protection (IOMMU / VT-d / AMD-Vi) query.
//!
//! Queries `NtQuerySystemInformation(SystemDmaGuardPolicyInformation)` (class 202 / `0xCA`)
//! from `ntdll.dll` at run time without elevation and without a kernel driver. Older Windows
//! versions (and non-Windows environments) where the information class is absent fall back
//! gracefully to [`DmaProtection::Unavailable`].

use std::ffi::c_void;

use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

/// `SYSTEM_INFORMATION_CLASS::SystemDmaGuardPolicyInformation` (Windows 10 1803+ / Windows 11).
const SYSTEM_DMA_GUARD_POLICY_INFORMATION: i32 = 202;

/// Observed Windows Kernel DMA Protection (IOMMU) status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaProtection {
    /// Kernel DMA Protection policy is enabled (`DmaGuardPolicyEnabled != 0`).
    Enabled,
    /// Kernel DMA Protection policy is disabled (`DmaGuardPolicyEnabled == 0`).
    Disabled,
    /// The OS does not expose `SystemDmaGuardPolicyInformation` or refused the query.
    Unavailable,
}

impl DmaProtection {
    /// One short phrase for a log line.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Unavailable => "unavailable",
        }
    }
}

type NtQuerySystemInformationFn = unsafe extern "system" fn(
    system_information_class: i32,
    system_information: *mut c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> i32;

fn resolve() -> Option<NtQuerySystemInformationFn> {
    let module = unsafe { GetModuleHandleA(c"ntdll.dll".as_ptr().cast()) };
    if module.is_null() {
        return None;
    }
    unsafe { GetProcAddress(module, c"NtQuerySystemInformation".as_ptr().cast()) }.map(|f| unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, NtQuerySystemInformationFn>(f)
    })
}

/// Interprets the raw NTSTATUS and `SYSTEM_DMA_GUARD_POLICY_INFORMATION` byte returned by
/// `NtQuerySystemInformation(SystemDmaGuardPolicyInformation)`.
pub fn parse_dma_guard_policy(status: i32, buf: &[u8], returned_len: u32) -> DmaProtection {
    if status < 0 || returned_len == 0 || buf.is_empty() {
        return DmaProtection::Unavailable;
    }
    if buf[0] != 0 {
        DmaProtection::Enabled
    } else {
        DmaProtection::Disabled
    }
}

/// Queries Windows for Kernel DMA Protection (IOMMU / VT-d / AMD-Vi) status from user mode.
/// Pure read-only query; never modifies OS or firmware settings and never requires elevation.
pub fn dma_protection() -> DmaProtection {
    let Some(query) = resolve() else {
        return DmaProtection::Unavailable;
    };
    query_with(|buf, len| unsafe {
        query(
            SYSTEM_DMA_GUARD_POLICY_INFORMATION,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            len,
        )
    })
}

fn query_with(mut call: impl FnMut(&mut [u8], &mut u32) -> i32) -> DmaProtection {
    let mut buf = [0u8; 4];
    let mut returned = 0u32;
    let status = call(&mut buf[..1], &mut returned);
    if status >= 0 && returned == 0 {
        // Some builds succeed without writing ReturnLength when the buffer is exact-sized.
        return if buf[0] != 0 {
            DmaProtection::Enabled
        } else {
            DmaProtection::Disabled
        };
    }
    parse_dma_guard_policy(status, &buf[..1], returned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_enabled_disabled_and_errors() {
        assert_eq!(parse_dma_guard_policy(0, &[1], 1), DmaProtection::Enabled);
        assert_eq!(parse_dma_guard_policy(0, &[0], 1), DmaProtection::Disabled);
        // STATUS_INVALID_INFO_CLASS (0xC0000003)
        assert_eq!(
            parse_dma_guard_policy(-1073741821, &[1], 1),
            DmaProtection::Unavailable
        );
        // STATUS_NOT_IMPLEMENTED (0xC0000002)
        assert_eq!(
            parse_dma_guard_policy(-1073741822, &[0], 0),
            DmaProtection::Unavailable
        );
        assert_eq!(
            parse_dma_guard_policy(0, &[], 1),
            DmaProtection::Unavailable
        );
        assert_eq!(
            parse_dma_guard_policy(0, &[1], 0),
            DmaProtection::Unavailable
        );
    }

    #[test]
    fn query_with_handles_zero_return_len_and_failure() {
        assert_eq!(
            query_with(|buf, ret| {
                buf[0] = 1;
                *ret = 1;
                0
            }),
            DmaProtection::Enabled
        );
        assert_eq!(
            query_with(|buf, ret| {
                buf[0] = 1;
                *ret = 0;
                0
            }),
            DmaProtection::Enabled
        );
        assert_eq!(
            query_with(|buf, ret| {
                buf[0] = 0;
                *ret = 1;
                0
            }),
            DmaProtection::Disabled
        );
        assert_eq!(query_with(|_, _| -1073741821), DmaProtection::Unavailable);
    }

    #[test]
    fn live_query_falls_back_gracefully() {
        let got = dma_protection();
        assert!(matches!(
            got,
            DmaProtection::Enabled | DmaProtection::Disabled | DmaProtection::Unavailable
        ));
    }
}
