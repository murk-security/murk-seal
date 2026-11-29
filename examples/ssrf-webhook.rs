// Tier-1 Request Guard: block SSRF targets (IMDS, loopback, RFC1918, IPv6-mapped, hex/octal, nip.io/sslip.io).
// Usage: murk-seal build --src examples/ssrf-webhook.rs --finding F-SSRF --tier 1 --route POST:/api/webhooks
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    let mut u = [0u8; 512];
    if let Some(val) = field(FIELD_REQ_JSON, b"url", &mut u) {
        if (url_risk(val) & URL_ANY_SSRF) != 0 {
            return block(403, b"ssrf target blocked");
        }
    }
    0
}
