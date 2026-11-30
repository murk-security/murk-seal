// murk-seal template: block_header (v1, request phase)
//
// Parameters: 1-32 request header names (lowercase), e.g. "x-middleware-subrequest".
// A request carrying any of them is denied. Each name is also checked with '-' and '_'
// swapped, because some stacks (CGI/PHP, some proxies) fold the two together.
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    let p = match load_params() {
        Some(p) => p,
        None => return deny_invalid_params(),
    };
    let mut probe = [0u8; 8];
    let mut alt = [0u8; 255];
    let mut i = 0;
    while i < p.count {
        let name = p.get(i);
        if field(FIELD_REQ_HEADER, name, &mut probe).is_some() {
            return block(403, b"murk-seal: request header blocked");
        }
        let mut j = 0;
        while j < name.len() {
            alt[j] = match name[j] {
                b'-' => b'_',
                b'_' => b'-',
                c => c,
            };
            j += 1;
        }
        if field(FIELD_REQ_HEADER, &alt[..name.len()], &mut probe).is_some() {
            return block(403, b"murk-seal: request header blocked");
        }
        i += 1;
    }
    0
}
