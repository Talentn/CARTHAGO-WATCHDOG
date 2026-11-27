//! What the SDK says about its own code when the gateway asks (a scan challenge), and
//! which build of the SDK it is.
//!
//! Both are computed over the executable sections brought back to the bytes of the file:
//! relocations taken out, the import address table blanked. The gateway computes the same
//! from the file the studio registered, so the two agree for an untouched SDK at any load
//! address and need nothing but that file as a reference.
//!
//! This raises the cost of patching the SDK and makes the cheap ways visible. It is not
//! proof: a cheat with the same privilege can keep an untouched copy of these bytes and
//! answer from it, and a cheat in the kernel can show a reader one memory and run another.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::pe::{DiskImage, Reader, Section, DIR_IAT, MAX_EXEC_SECTION};

/// The challenge kind answered here: a keyed digest of a range of the SDK's own code.
pub const CHALLENGE_SELF_CODE: u32 = 2;

/// The longest range one challenge may ask for.
pub const MAX_RANGE: u32 = 64 << 10;
/// The shortest nonce accepted: a shorter one could be tried out in advance.
pub const MIN_NONCE: usize = 16;

const ANSWER_DOMAIN: &[u8] = b"carthago/v1/self-code";
const ID_DOMAIN: &[u8] = b"carthago/v1/sdk-code";
const RUN_JOB_DOMAIN: &[u8] = b"carthago/v1/run-job";

/// The bytes of a section that are code: its virtual size, or its raw size when the
/// virtual size is not given.
pub fn code_len(s: &Section) -> u32 {
    if s.vsize != 0 {
        s.vsize
    } else {
        s.raw_size
    }
}

fn blank_iat<R: Reader>(disk: &DiskImage<R>, rva: u32, buf: &mut [u8]) {
    let iat = disk.h.dirs[DIR_IAT];
    if iat.size == 0 {
        return;
    }
    for (i, b) in buf.iter_mut().enumerate() {
        if iat.contains(rva.wrapping_add(i as u32)) {
            *b = 0;
        }
    }
}

/// The answer to a self-code challenge: HMAC-SHA-256 under the gateway's nonce over the
/// range `rva..rva+len` of the loaded SDK, as the file holds it. `mem` reads the loaded
/// image by RVA and `actual_base` is where it is loaded. `None` when the range is not
/// inside one executable section, is too long, the nonce is too short or a read fails.
pub fn code_answer<R: Reader>(
    disk: &DiskImage<R>,
    mem: &dyn Fn(u32, &mut [u8]) -> bool,
    actual_base: u64,
    nonce: &[u8],
    rva: u32,
    len: u32,
) -> Option<[u8; 32]> {
    if len == 0 || len > MAX_RANGE || nonce.len() < MIN_NONCE {
        return None;
    }
    let s = disk.h.section_of(rva)?;
    let end = rva.checked_add(len)?;
    if !s.is_exec() || end > s.va.checked_add(code_len(s))? {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    if !mem(rva, &mut buf) || !disk.unrelocate(rva, &mut buf, actual_base, mem) {
        return None;
    }
    blank_iat(disk, rva, &mut buf);
    let mut mac = Hmac::<Sha256>::new_from_slice(nonce).ok()?;
    mac.update(ANSWER_DOMAIN);
    mac.update(&rva.to_le_bytes());
    mac.update(&len.to_le_bytes());
    mac.update(&buf);
    Some(mac.finalize().into_bytes().into())
}

/// The digest of a run-job answer: HMAC-SHA-256 under the challenge's nonce over the
/// challenge id, the job's name and the number of completed passes the answer reports. It
/// ties the answer to this one challenge. `None` for a nonce that is too short.
pub fn run_job_answer(nonce: &[u8], id: u64, job: &str, runs_completed: u64) -> Option<[u8; 32]> {
    if nonce.len() < MIN_NONCE {
        return None;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(nonce).ok()?;
    mac.update(RUN_JOB_DOMAIN);
    mac.update(&id.to_le_bytes());
    mac.update(&(job.len() as u32).to_le_bytes());
    mac.update(job.as_bytes());
    mac.update(&runs_completed.to_le_bytes());
    Some(mac.finalize().into_bytes().into())
}

/// Which SDK build a file is: SHA-256 over its executable sections as the loader maps them
/// before relocation, with the import address table blanked. `None` for an image with no
/// executable section, or one too large to be an SDK.
pub fn code_id<R: Reader>(disk: &DiskImage<R>) -> Option<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(ID_DOMAIN);
    let mut any = false;
    let mut buf = vec![0u8; MAX_RANGE as usize];
    for s in disk.h.exec_sections() {
        let len = code_len(s);
        if len == 0 || len > MAX_EXEC_SECTION {
            return None;
        }
        any = true;
        h.update(s.va.to_le_bytes());
        h.update(len.to_le_bytes());
        let mut at = 0u32;
        while at < len {
            let n = (len - at).min(MAX_RANGE) as usize;
            let rva = s.va.checked_add(at)?;
            if !disk.read_rva(rva, &mut buf[..n]) {
                return None;
            }
            blank_iat(disk, rva, &mut buf[..n]);
            h.update(&buf[..n]);
            at += n as u32;
        }
    }
    any.then(|| h.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::testpe::{self, BASE, TEXT_RVA, TEXT_SIZE};
    use crate::pe::Headers;

    const NONCE: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn image() -> testpe::Built {
        let mut text = vec![0u8; TEXT_SIZE as usize];
        for (i, b) in text.iter_mut().enumerate() {
            *b = (i * 7 + 3) as u8;
        }
        // Absolute addresses the loader rebases, one of them across the range used below.
        for at in [0x10usize, 0x1fc, 0x800] {
            text[at..at + 8].copy_from_slice(&(BASE + 0x1234 + at as u64).to_le_bytes());
        }
        testpe::build(
            &text,
            &[("carthago_init", TEXT_RVA + 0x40)],
            &[TEXT_RVA + 0x10, TEXT_RVA + 0x1fc, TEXT_RVA + 0x800],
            None,
        )
    }

    fn disk(b: &testpe::Built) -> DiskImage<Vec<u8>> {
        let mut d = DiskImage::open(b.file.clone()).unwrap();
        assert!(d.load_relocs());
        d
    }

    fn reader(m: &[u8]) -> impl Fn(u32, &mut [u8]) -> bool + '_ {
        move |rva, buf| match m.get(rva as usize..rva as usize + buf.len()) {
            Some(src) => {
                buf.copy_from_slice(src);
                true
            }
            None => false,
        }
    }

    /// An untouched SDK gives the same answer wherever it is loaded, and the answer is the
    /// one the file gives. That is what lets the gateway check it from the file alone.
    #[test]
    fn answer_does_not_depend_on_the_load_address() {
        let b = image();
        let d = disk(&b);
        let at_home = testpe::map(&b, BASE);
        let want = code_answer(&d, &reader(&at_home), BASE, NONCE, TEXT_RVA, 0x200).unwrap();
        for base in [BASE + 0x10000, 0x7ff6_1234_0000, 0x1_0000] {
            let m = testpe::map(&b, base);
            assert_ne!(m[0x1010..0x1018], at_home[0x1010..0x1018], "not rebased");
            // The range ends inside the relocated value at 0x1fc.
            let got = code_answer(&d, &reader(&m), base, NONCE, TEXT_RVA, 0x200).unwrap();
            assert_eq!(got, want, "base {base:#x}");
        }
        // From the file's own bytes, as the gateway does it.
        let from_file = |rva, buf: &mut [u8]| d.read_rva(rva, buf);
        assert_eq!(
            code_answer(&d, &from_file, BASE, NONCE, TEXT_RVA, 0x200).unwrap(),
            want
        );
    }

    /// One changed byte inside the range changes the answer; one outside it does not; and
    /// an answer made for one nonce or one range is no answer for another.
    #[test]
    fn answer_follows_the_bytes_the_nonce_and_the_range() {
        let b = image();
        let d = disk(&b);
        let base = BASE + 0x40_0000;
        let clean = testpe::map(&b, base);
        let want = code_answer(&d, &reader(&clean), base, NONCE, TEXT_RVA + 0x100, 0x300).unwrap();

        let mut patched = clean.clone();
        patched[0x1000 + 0x250] ^= 0xcc;
        assert_ne!(
            code_answer(&d, &reader(&patched), base, NONCE, TEXT_RVA + 0x100, 0x300).unwrap(),
            want
        );
        let mut elsewhere = clean.clone();
        elsewhere[0x1000 + 0x900] ^= 0xcc;
        assert_eq!(
            code_answer(
                &d,
                &reader(&elsewhere),
                base,
                NONCE,
                TEXT_RVA + 0x100,
                0x300
            )
            .unwrap(),
            want
        );
        let other = b"fedcba9876543210fedcba9876543210";
        assert_ne!(
            code_answer(&d, &reader(&clean), base, other, TEXT_RVA + 0x100, 0x300).unwrap(),
            want
        );
        assert_ne!(
            code_answer(&d, &reader(&clean), base, NONCE, TEXT_RVA + 0x101, 0x300).unwrap(),
            want
        );
    }

    #[test]
    fn answer_refuses_what_it_should_not_read() {
        let b = image();
        let d = disk(&b);
        let m = testpe::map(&b, BASE);
        let r = reader(&m);
        let ask = |nonce: &[u8], rva, len| code_answer(&d, &r, BASE, nonce, rva, len);
        assert!(ask(NONCE, TEXT_RVA, 16).is_some());
        assert!(ask(NONCE, TEXT_RVA + TEXT_SIZE - 16, 16).is_some());
        assert!(ask(NONCE, TEXT_RVA, 0).is_none(), "empty range");
        assert!(ask(NONCE, TEXT_RVA, MAX_RANGE + 1).is_none(), "too long");
        assert!(
            ask(NONCE, TEXT_RVA + TEXT_SIZE - 8, 16).is_none(),
            "past the section"
        );
        assert!(ask(NONCE, testpe::EDATA_RVA, 16).is_none(), "not code");
        assert!(ask(NONCE, 0, 16).is_none(), "headers");
        assert!(ask(NONCE, u32::MAX - 4, 16).is_none(), "overflow");
        assert!(ask(&NONCE[..8], TEXT_RVA, 16).is_none(), "short nonce");
        let unreadable = |_: u32, _: &mut [u8]| false;
        assert!(code_answer(&d, &unreadable, BASE, NONCE, TEXT_RVA, 16).is_none());
        // Without the relocation table a rebased image cannot be brought back.
        let no_relocs = DiskImage::open(b.file.clone()).unwrap();
        let moved = testpe::map(&b, BASE + 0x1000);
        assert!(code_answer(
            &no_relocs,
            &reader(&moved),
            BASE + 0x1000,
            NONCE,
            TEXT_RVA,
            16
        )
        .is_none());
    }

    #[test]
    fn code_id_names_the_build() {
        let b = image();
        let id = code_id(&disk(&b)).unwrap();
        assert_eq!(code_id(&disk(&b)).unwrap(), id);
        let mut other = image();
        other.file[testpe::TEXT_RAW as usize + 5] ^= 1;
        assert_ne!(code_id(&disk(&other)).unwrap(), id);
        // Data that is not code does not change which build it is.
        let mut data = image();
        data.file[testpe::EDATA_RAW as usize + 0x180] ^= 1;
        assert_eq!(code_id(&disk(&data)).unwrap(), id);
    }

    fn hx(v: &serde_json::Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex string")).expect("valid hex")
    }

    /// The gateway's side of the same computation (backend/internal/sdkref), through the
    /// shared vector: a file, where it was loaded, and what both sides must get.
    #[test]
    fn matches_the_gateway_vector() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../proto/testvectors/selfcheck.json"
        );
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let file = hx(&v["file"]);
        let mut d = DiskImage::open(file.clone()).unwrap();
        assert!(d.load_relocs());
        assert_eq!(code_id(&d).unwrap().to_vec(), hx(&v["code_id"]));

        // Map the file as the loader would, at the vector's base.
        let h = Headers::parse(&file).unwrap();
        let base = v["loaded_base"].as_u64().unwrap();
        let mut m = vec![0u8; h.size_of_image as usize];
        m[..h.size_of_headers as usize].copy_from_slice(&file[..h.size_of_headers as usize]);
        for s in &h.sections {
            let n = s.raw_size.min(s.vsize) as usize;
            m[s.va as usize..s.va as usize + n]
                .copy_from_slice(&file[s.raw_off as usize..s.raw_off as usize + n]);
        }
        let delta = base.wrapping_sub(h.image_base);
        for r in v["relocs"].as_array().unwrap() {
            let r = r.as_u64().unwrap() as usize;
            let x = u64::from_le_bytes(m[r..r + 8].try_into().unwrap()).wrapping_add(delta);
            m[r..r + 8].copy_from_slice(&x.to_le_bytes());
        }
        assert_eq!(d.reloc_count(), v["relocs"].as_array().unwrap().len());

        let j = &v["run_job"];
        assert_eq!(
            run_job_answer(
                &hx(&j["nonce"]),
                j["id"].as_u64().unwrap(),
                j["job"].as_str().unwrap(),
                j["runs_completed"].as_u64().unwrap()
            )
            .unwrap()
            .to_vec(),
            hx(&j["answer"])
        );
        assert!(run_job_answer(&[0; 8], 1, "modules", 1).is_none());

        for c in v["challenges"].as_array().unwrap() {
            let (rva, len) = (
                c["rva"].as_u64().unwrap() as u32,
                c["len"].as_u64().unwrap() as u32,
            );
            let got = code_answer(&d, &reader(&m), base, &hx(&c["nonce"]), rva, len);
            assert_eq!(
                got.unwrap().to_vec(),
                hx(&c["answer"]),
                "rva {rva:#x} len {len:#x}"
            );
        }
        // The vector's patched image must not give the vector's answer.
        let c = &v["challenges"][0];
        let (rva, len) = (
            c["rva"].as_u64().unwrap() as u32,
            c["len"].as_u64().unwrap() as u32,
        );
        m[rva as usize + 1] ^= 0x90;
        let got = code_answer(&d, &reader(&m), base, &hx(&c["nonce"]), rva, len);
        assert_ne!(got.unwrap().to_vec(), hx(&c["answer"]));
    }
}
