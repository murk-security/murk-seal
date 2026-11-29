// Tier-2 Response Guard: block cross-tenant invoice reads on GET /api/invoices/{id}.
// Usage: murk-seal build --src examples/idor-invoice.rs --finding F-IDOR --tier 2 --route GET:/api/invoices/
#[no_mangle]
pub extern "C" fn on_response() -> i32 {
    let mut caller = [0u8; 64];
    let mut owner = [0u8; 64];
    let Some(r) = field(FIELD_RESP_JSON, b"workspaceId", &mut owner) else {
        return 0;
    };
    let Some(c) = field(FIELD_JWT_CLAIM, b"ws_id", &mut caller) else {
        return block(404, b"unauthenticated");
    };
    if !bytes_eq(c, r) {
        return block(404, b"cross-tenant invoice blocked");
    }
    0
}
