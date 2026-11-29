// Tier-2 Response Guard: block cross-tenant leaks inside JSON array responses on GET /api/invoices.
// Usage: murk-seal build --src examples/idor-array-list.rs --finding F-IDOR-LIST --tier 2 --route GET:/api/invoices
#[no_mangle]
pub extern "C" fn on_response() -> i32 {
    let mut caller = [0u8; 64];
    let mut owners = [0u8; 1024];
    let Some(raw) = field(FIELD_RESP_JSON, b"[*].workspaceId", &mut owners) else {
        return 0;
    };
    let Some(c) = field(FIELD_JWT_CLAIM, b"ws_id", &mut caller) else {
        return block(404, b"unauthenticated");
    };
    let mut start = 0;
    let mut i = 0;
    while i <= raw.len() {
        if i == raw.len() || raw[i] == b'\n' {
            if i > start && !bytes_eq(c, &raw[start..i]) {
                return block(404, b"cross-tenant array leak blocked");
            }
            start = i + 1;
        }
        i += 1;
    }
    0
}
