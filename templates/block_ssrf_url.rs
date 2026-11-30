// murk-seal template: block_ssrf_url (v1, request phase)
//
// Parameters: 1-32 locators naming where an outbound URL is supplied:
//   json:<dot.path>   JSON body value(s) (every duplicate key and [*] element); for a non-JSON
//                     body the path's leaf is looked up as a form field instead
//   query:<name>      every occurrence of the query parameter (case-insensitive name)
//   form:<name>       every occurrence of the urlencoded body field
//   header:<name>     the request header
// A request is denied if any located, non-empty value is not a plain public http(s) URL per
// the host's canonical classifier: loopback, private/CGNAT/NAT64, link-local/IMDS, localhost
// and metadata names, wildcard DNS (nip.io, ...), userinfo@, non-http schemes, integer/hex/
// octal hosts, or unparseable. Values that cannot be fully read are denied.
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    let p = match load_params() {
        Some(p) => p,
        None => return deny_invalid_params(),
    };
    let is_json = body_is_json(FIELD_REQ_JSON);
    let mut i = 0;
    while i < p.count {
        let loc = p.get(i);
        let verdict = if starts_with(loc, b"json:") {
            let path = &loc[5..];
            if is_json { check_json(path) } else { check_pairs(FIELD_REQ_BODY, leaf_key(path)) }
        } else if starts_with(loc, b"query:") {
            check_pairs(FIELD_QUERY, &loc[6..])
        } else if starts_with(loc, b"form:") {
            check_pairs(FIELD_REQ_BODY, &loc[5..])
        } else if starts_with(loc, b"header:") {
            match read_val(FIELD_REQ_HEADER, &loc[7..]) {
                Ok(Some(v)) => risky(v),
                Ok(None) => false,
                Err(()) => true,
            }
        } else {
            true // unknown locator kind: fail closed
        };
        if verdict {
            return block(403, b"murk-seal: outbound URL target blocked (SSRF)");
        }
        i += 1;
    }
    0
}

fn risky(v: &[u8]) -> bool {
    !v.is_empty() && (url_risk(v) & URL_ANY_SSRF) != 0
}

// QueryJSON returns every matching value joined by '\n'.
fn check_json(path: &[u8]) -> bool {
    let vals = match read_val(FIELD_REQ_JSON, path) {
        Ok(Some(v)) => v,
        Ok(None) => return false,
        Err(()) => return true,
    };
    let mut start = 0;
    let mut i = 0;
    while i <= vals.len() {
        if i == vals.len() || vals[i] == b'\n' {
            if risky(&vals[start..i]) {
                return true;
            }
            start = i + 1;
        }
        i += 1;
    }
    false
}

fn check_pairs(kind: i32, name: &[u8]) -> bool {
    let src = match read_body(kind) {
        Some(b) => b,
        None => return true,
    };
    let mut kb = [0u8; 256];
    let mut vb = [0u8; 2048];
    any_pair(src, &mut |k: &[u8], v: &[u8]| {
        let named = match form_decode(k, &mut kb) {
            Some(dk) => eq_ci(dk, name),
            None => find_ci(k, name),
        };
        if !named {
            return false;
        }
        match form_decode(v, &mut vb) {
            Some(dv) => risky(dv),
            None => true, // value too long to decode: fail closed
        }
    })
}
