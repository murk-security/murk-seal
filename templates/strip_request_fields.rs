// murk-seal template: strip_request_fields (v1, request phase)
//
// Parameters: 1-32 JSON dot-paths ("role", "user.is_admin", "[*].role").
// - JSON bodies (whatever the Content-Type): every path is removed by the host's
//   decode-aware strip, which also catches duplicate keys and \u-escaped keys.
// - Non-JSON bodies, and every urlencoded body, are denied if any path's leaf key appears:
//   * application/x-www-form-urlencoded: as a field name, case-insensitive, also inside
//     bracket/dot notation (role, ROLE, user[role], user.role, role[]);
//   * anything else (multipart, text, XML, ...): anywhere, case-insensitive.
//   Non-JSON bodies over 16 KiB are denied (cannot be inspected).
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    let p = match load_params() {
        Some(p) => p,
        None => return deny_invalid_params(),
    };
    let mut i = 0;
    while i < p.count {
        strip_key(PHASE_REQ, p.get(i));
        i += 1;
    }
    // Form parsers are driven by the Content-Type, so an urlencoded body is always checked as a
    // form, even if it also happens to parse as JSON (e.g. the JSON string "a&role=admin").
    let form = header_contains_ci(b"content-type", b"application/x-www-form-urlencoded");
    if !form && body_is_json(FIELD_REQ_JSON) {
        return 0;
    }
    let body = match read_body(FIELD_REQ_BODY) {
        Some(b) => b,
        None => return block(403, b"murk-seal: request body too large to inspect"),
    };
    if body.is_empty() {
        return 0;
    }
    let hit = if form { form_names_any_leaf(body, &p) } else { find_any_leaf_ci(body, &p) };
    if hit {
        return block(403, b"murk-seal: protected field in request body");
    }
    0
}
