// Tier-1 Request Guard: strip privileged fields from JSON bodies to neutralize mass assignment.
// Usage: murk-seal build --src examples/mass-assignment.rs --finding F-MA --tier 1 --route PATCH:/api/profile
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    strip_key(PHASE_REQ, b"role");
    strip_key(PHASE_REQ, b"isAdmin");
    strip_key(PHASE_REQ, b"workspaceId");
    0
}
