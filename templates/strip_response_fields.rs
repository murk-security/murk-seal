// murk-seal template: strip_response_fields (v1, response phase)
//
// Parameters: 1-32 JSON dot-paths ("password_hash", "user.api_key", "[*].password_hash").
// - JSON responses: every path is removed by the host's strip (all duplicates, [*] fan-out).
//   Only the listed paths are touched; list every path where the field occurs.
// - Non-JSON responses: denied if any path's leaf key appears (case-insensitive), because it
//   cannot be stripped safely. Non-JSON bodies over 16 KiB are denied (cannot be inspected).
#[no_mangle]
pub extern "C" fn on_response() -> i32 {
    let p = match load_params() {
        Some(p) => p,
        None => return deny_invalid_params(),
    };
    let mut i = 0;
    while i < p.count {
        strip_key(PHASE_RESP, p.get(i));
        i += 1;
    }
    if body_is_json(FIELD_RESP_JSON) {
        return 0;
    }
    let body = match read_body(FIELD_RESP_BODY) {
        Some(b) => b,
        None => return block(502, b"murk-seal: non-JSON response too large to inspect"),
    };
    if find_any_leaf_ci(body, &p) {
        return block(502, b"murk-seal: protected field in non-JSON response");
    }
    0
}
