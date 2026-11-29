// Murk Seal #![no_std] Rust guard SDK.
// Zero external crates; compiles in ~150ms via:
//   rustc --target wasm32-unknown-unknown --crate-type=cdylib \
//     -C opt-level=z -C panic=abort \
//     -C link-arg=-zstack-size=32768 \
//     -C link-arg=--initial-memory=65536 \
//     -C link-arg=--max-memory=262144
#![allow(dead_code)]

#[panic_handler]
fn _murk_panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

pub const FIELD_METHOD: i32 = 0;
pub const FIELD_PATH: i32 = 1;
pub const FIELD_NORM_PATH: i32 = 2;
pub const FIELD_QUERY: i32 = 3;
pub const FIELD_REQ_HEADER: i32 = 4;
pub const FIELD_REQ_BODY: i32 = 5;
pub const FIELD_REQ_JSON: i32 = 6;
pub const FIELD_JWT_CLAIM: i32 = 7;
pub const FIELD_RESP_STATUS: i32 = 8;
pub const FIELD_RESP_HEADER: i32 = 9;
pub const FIELD_RESP_BODY: i32 = 10;
pub const FIELD_RESP_JSON: i32 = 11;
pub const FIELD_COOKIE: i32 = 12;
pub const FIELD_REQ_FORM: i32 = 13;

pub const PHASE_REQ: i32 = 0;
pub const PHASE_RESP: i32 = 1;

pub const URL_INVALID: i32 = 1 << 0;
pub const URL_NON_HTTP: i32 = 1 << 1;
pub const URL_USERINFO: i32 = 1 << 2;
pub const URL_LOOPBACK: i32 = 1 << 3;
pub const URL_PRIVATE_IP: i32 = 1 << 4;
pub const URL_LINK_LOCAL: i32 = 1 << 5;
pub const URL_LOCALHOST: i32 = 1 << 6;
pub const URL_NON_STANDARD: i32 = 1 << 7;
pub const URL_ANY_SSRF: i32 =
    URL_INVALID | URL_NON_HTTP | URL_USERINFO | URL_LOOPBACK | URL_PRIVATE_IP | URL_LINK_LOCAL | URL_LOCALHOST | URL_NON_STANDARD;

#[link(wasm_import_module = "murk_seal")]
extern "C" {
    fn get_field(kind: i32, key_ptr: *const u8, key_len: i32, out_ptr: *mut u8, out_cap: i32) -> i32;
    fn deny(status: i32, reason_ptr: *const u8, reason_len: i32);
    fn strip_json_key(phase: i32, path_ptr: *const u8, path_len: i32) -> i32;
    fn set_header(phase: i32, name_ptr: *const u8, name_len: i32, val_ptr: *const u8, val_len: i32) -> i32;
    fn check_url(url_ptr: *const u8, url_len: i32) -> i32;
    fn kv_has(ns_ptr: *const u8, ns_len: i32, key_ptr: *const u8, key_len: i32) -> i32;
    fn kv_put(ns_ptr: *const u8, ns_len: i32, key_ptr: *const u8, key_len: i32, ttl_ms: i32) -> i32;
    fn lease_acquire(key_ptr: *const u8, key_len: i32, ttl_ms: i32) -> i32;
}

pub fn field<'a>(kind: i32, key: &[u8], buf: &'a mut [u8]) -> Option<&'a [u8]> {
    let n = unsafe { get_field(kind, key.as_ptr(), key.len() as i32, buf.as_mut_ptr(), buf.len() as i32) };
    if n < 0 { None } else { Some(&buf[..(n as usize).min(buf.len())]) }
}

pub fn block(status: i32, reason: &[u8]) -> i32 {
    unsafe { deny(status, reason.as_ptr(), reason.len() as i32) };
    1
}

pub fn strip_key(phase: i32, path: &[u8]) -> bool {
    unsafe { strip_json_key(phase, path.as_ptr(), path.len() as i32) > 0 }
}

pub fn header_set(phase: i32, name: &[u8], val: &[u8]) -> bool {
    unsafe { set_header(phase, name.as_ptr(), name.len() as i32, val.as_ptr(), val.len() as i32) > 0 }
}

pub fn url_risk(url: &[u8]) -> i32 {
    unsafe { check_url(url.as_ptr(), url.len() as i32) }
}

pub fn allowlist_has(ns: &[u8], key: &[u8]) -> bool {
    unsafe { kv_has(ns.as_ptr(), ns.len() as i32, key.as_ptr(), key.len() as i32) != 0 }
}

pub fn allowlist_put(ns: &[u8], key: &[u8], ttl_ms: i32) {
    unsafe { kv_put(ns.as_ptr(), ns.len() as i32, key.as_ptr(), key.len() as i32, ttl_ms) };
}

pub fn acquire_lease(key: &[u8], ttl_ms: i32) -> bool {
    unsafe { lease_acquire(key.as_ptr(), key.len() as i32, ttl_ms) != 0 }
}

pub fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] { return false; }
        i += 1;
    }
    true
}

pub fn bytes_starts_with(hay: &[u8], prefix: &[u8]) -> bool {
    if prefix.len() > hay.len() { return false; }
    bytes_eq(&hay[..prefix.len()], prefix)
}

pub fn bytes_contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() { return false; }
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        let mut j = 0;
        while j < needle.len() && hay[i + j].to_ascii_lowercase() == needle[j].to_ascii_lowercase() {
            j += 1;
        }
        if j == needle.len() { return true; }
        i += 1;
    }
    false
}
