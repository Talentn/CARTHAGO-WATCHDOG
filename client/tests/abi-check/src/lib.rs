//! What the C compiler says about `sdk/native/include/*.h`: the value of every constant,
//! the size of every struct, the offset of every field, and the argument count of every
//! function. `build.rs` reads the names out of the headers and has the C compiler of the
//! target evaluate them; `tests/abi.rs` compares the result with the Rust source.

use std::ffi::{c_char, c_longlong, CStr};

#[repr(C)]
struct Entry {
    name: *const c_char,
    value: c_longlong,
}

extern "C" {
    fn carthago_abi_check_entries(n: *mut usize) -> *const Entry;
}

/// `(name, value)` as the C compiler evaluated them. Names: a constant by its name,
/// `sizeof X`, `X.field` (the offset), `fn name` (the argument count).
pub fn header() -> Vec<(String, i128)> {
    let mut n = 0usize;
    // SAFETY: the probe returns a static table and its length; names are string literals.
    unsafe {
        let p = carthago_abi_check_entries(&mut n);
        std::slice::from_raw_parts(p, n)
            .iter()
            .map(|e| {
                (
                    CStr::from_ptr(e.name).to_string_lossy().into_owned(),
                    i128::from(e.value),
                )
            })
            .collect()
    }
}
