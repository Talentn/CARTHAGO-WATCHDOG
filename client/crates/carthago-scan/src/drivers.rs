//! Known-vulnerable kernel drivers by file name (a subset of publicly documented BYOVD
//! families abused to map unsigned kernel code). This scan reports only matches, never the
//! machine's full driver list (plan §10); Windows' signed driver list is sent whole at the
//! handshake instead (`docs/driver-list.md`). Several of these ship with legitimate tools
//! (RTCore64 with MSI Afterburner, procexp with Process Explorer), so the server treats a
//! match as a corroborating / trial review signal, never a standalone ban reason.

use sha2::{Digest, Sha256};

pub const VULNERABLE: &[&str] = &[
    "asio.sys",
    "asio2.sys",
    "asio64.sys",
    "asrdrv101.sys",
    "asrdrv102.sys",
    "asrdrv104.sys",
    "asrdrv106.sys",
    "asupio.sys",
    "aswarpot.sys",
    "atillk64.sys",
    "bs_def64.sys",
    "cpuz141_x64.sys",
    "dbk32.sys",
    "dbk64.sys",
    "dbutil_2_3.sys",
    "echo_driver.sys",
    "ene.sys",
    "gdrv.sys",
    "glckio2.sys",
    "inpoutx64.sys",
    "iqvw64e.sys",
    "kprocesshacker.sys",
    "mhyprot2.sys",
    "msio64.sys",
    "nicm.sys",
    "ntiolib_x64.sys",
    "phymemx64.sys",
    "procexp152.sys",
    "rtcore64.sys",
    "rwdrv.sys",
    "speedfan.sys",
    "truesight.sys",
    "winio64.sys",
    "winring0x64.sys",
    "zam64.sys",
    "zamguard64.sys",
];

/// Upper bound when hashing a matched system driver under `%SystemRoot%\System32\drivers\`.
const MAX_DRIVER_HASH_BYTES: u64 = 16 * 1024 * 1024;

/// Returns only the sanitized base filename from a driver path or name slice, stripping any
/// directory components so user paths never leave the client.
pub fn sanitize_base_name(raw: &[u8]) -> Option<&[u8]> {
    let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    let trimmed = &raw[..end];
    let start = trimmed
        .iter()
        .rposition(|&c| c == b'\\' || c == b'/')
        .map_or(0, |i| i + 1);
    let base = &trimmed[start..];
    if base.is_empty() || base == b"." || base == b".." {
        return None;
    }
    Some(base)
}

/// Case-insensitive match on a driver's file name (`FullPathName` + `OffsetToFileName` or
/// full path).
pub fn match_name(file_name: &[u8]) -> Option<&'static str> {
    let base = sanitize_base_name(file_name)?;
    VULNERABLE
        .iter()
        .copied()
        .find(|v| v.as_bytes().eq_ignore_ascii_case(base))
}

/// Computes the SHA-256 of a reader up to `MAX_DRIVER_HASH_BYTES`. Returns `None` if the
/// file exceeds the limit or fails to read.
pub fn hash_bounded<R: std::io::Read>(mut r: R) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        let n = r.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_DRIVER_HASH_BYTES {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize().into())
}

/// Read-only SHA-256 of a matched driver image strictly inside `%SystemRoot%\System32\drivers\`.
/// Never reads outside the Windows system drivers directory (never user directories).
#[cfg(windows)]
pub fn hash_system_driver(base_name: &str) -> Option<[u8; 32]> {
    if base_name.is_empty()
        || base_name.contains('\\')
        || base_name.contains('/')
        || base_name.contains("..")
    {
        return None;
    }
    let sys_root = std::env::var_os("SystemRoot")?;
    let path = std::path::PathBuf::from(sys_root)
        .join("System32")
        .join("drivers")
        .join(base_name);
    let f = std::fs::File::open(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_DRIVER_HASH_BYTES {
        return None;
    }
    hash_bounded(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_case_insensitively() {
        assert_eq!(match_name(b"IQVW64E.SYS"), Some("iqvw64e.sys"));
        assert_eq!(match_name(b"dbk64.sys"), Some("dbk64.sys"));
        assert_eq!(match_name(b"AsIO2.sys"), Some("asio2.sys"));
        assert_eq!(match_name(b"AsUpIO.sys"), Some("asupio.sys"));
        assert_eq!(
            match_name(br"\SystemRoot\System32\drivers\RTCore64.sys"),
            Some("rtcore64.sys")
        );
        assert_eq!(match_name(b"ntoskrnl.exe"), None);
        assert_eq!(match_name(b"dbk64.sys.bak"), None);
    }

    #[test]
    fn list_is_lowercase_and_unique() {
        let mut v: Vec<_> = VULNERABLE.to_vec();
        assert!(v.iter().all(|n| n.chars().all(|c| !c.is_ascii_uppercase())));
        v.sort_unstable();
        v.dedup();
        assert_eq!(v.len(), VULNERABLE.len());
    }

    #[test]
    fn hashes_bounded_bytes() {
        let digest = hash_bounded(&b"carthago-test-fixture-driver"[..]).unwrap();
        let expected: [u8; 32] = Sha256::digest(b"carthago-test-fixture-driver").into();
        assert_eq!(digest, expected);
    }
}
