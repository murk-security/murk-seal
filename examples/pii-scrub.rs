// Tier-2 Response Guard: scrub leaked credential/PII fields from JSON responses in-flight.
// Usage: murk-seal build --src examples/pii-scrub.rs --finding F-PII --tier 2 --route GET:/api/users/
#[no_mangle]
pub extern "C" fn on_response() -> i32 {
    strip_key(PHASE_RESP, b"passwordHash");
    strip_key(PHASE_RESP, b"apiKey");
    strip_key(PHASE_RESP, b"[*].passwordHash");
    strip_key(PHASE_RESP, b"[*].apiKey");
    0
}
