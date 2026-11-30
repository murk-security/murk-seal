// murk-seal template: block_route (v1, request phase)
//
// Parameters: 1-32 path prefixes (canonical, lowercase), e.g. "/.git", "/.env",
// "/actuator", "/debug". Every request whose canonical path starts with a prefix on a segment
// boundary is denied. Matching is case-insensitive, ignores ";params" in every segment and
// resolves "." / ".." after removing them (Tomcat-style "/..;/" tricks). Paths longer than
// 4 KiB are denied.
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    let p = match load_params() {
        Some(p) => p,
        None => return deny_invalid_params(),
    };
    let raw = match read_val(FIELD_NORM_PATH, b"") {
        Ok(Some(v)) => v,
        Ok(None) => &[][..],
        Err(()) => return block(403, b"murk-seal: request path too long to inspect"),
    };
    let mut segs = Segs::new();
    if !segs.parse(raw) {
        return block(403, b"murk-seal: request path too deep to inspect");
    }
    let mut i = 0;
    while i < p.count {
        let mut want = Segs::new();
        if !want.parse(p.get(i)) || segs.has_prefix(&want, raw, p.get(i)) {
            return block(403, b"murk-seal: route blocked");
        }
        i += 1;
    }
    0
}

const MAX_SEGS: usize = 128;

struct Segs {
    start: [u16; MAX_SEGS],
    len: [u16; MAX_SEGS],
    n: usize,
}

impl Segs {
    fn new() -> Segs {
        Segs { start: [0; MAX_SEGS], len: [0; MAX_SEGS], n: 0 }
    }

    // Splits on '/', cuts each segment at ';', drops empty and "." segments, resolves "..".
    fn parse(&mut self, path: &[u8]) -> bool {
        let mut i = 0;
        while i < path.len() {
            while i < path.len() && path[i] == b'/' {
                i += 1;
            }
            let s = i;
            while i < path.len() && path[i] != b'/' {
                i += 1;
            }
            let mut e = s;
            while e < i && path[e] != b';' {
                e += 1;
            }
            let seg = &path[s..e];
            if seg.is_empty() || bytes_eq(seg, b".") {
                continue;
            }
            if bytes_eq(seg, b"..") {
                if self.n > 0 {
                    self.n -= 1;
                }
                continue;
            }
            if self.n >= MAX_SEGS {
                return false;
            }
            self.start[self.n] = s as u16;
            self.len[self.n] = (e - s) as u16;
            self.n += 1;
        }
        true
    }

    fn has_prefix(&self, want: &Segs, path: &[u8], wpath: &[u8]) -> bool {
        if want.n > self.n {
            return false;
        }
        let mut k = 0;
        while k < want.n {
            let a = &path[self.start[k] as usize..(self.start[k] + self.len[k]) as usize];
            let b = &wpath[want.start[k] as usize..(want.start[k] + want.len[k]) as usize];
            if !eq_ci(a, b) {
                return false;
            }
            k += 1;
        }
        true
    }
}
