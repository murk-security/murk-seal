// ── murk-seal template runtime (shared by every prebuilt template) ──────────────────────
//
// Parameter region. `murk-seal template build` locates the 16-byte magic in the module's
// data section and overwrites the length + payload in place, so the code section and every
// offset stay byte-identical (no compiler on the product path). Layout:
//
//   [0..16)        magic "MURK-SEAL-PARAM1"   (only the builder reads it)
//   [16..20)       payload length, u32 little-endian; 0xFFFFFFFF = unparameterised
//   [20..20+1024)  payload: 0x01 (format), count (1..=32), count x { len u8 (1..=255), bytes }
//
// Every read goes through read_volatile so the compiler cannot constant-fold the shipped
// defaults. Anything malformed fails closed: the guard denies the request.

pub const PARAM_CAP: usize = 1024;
pub const MAX_PARAMS: usize = 32;

#[repr(C)]
pub struct ParamRegion {
    pub magic: [u8; 16],
    pub len: [u8; 4],
    pub data: [u8; PARAM_CAP],
}

pub static MURK_SEAL_PARAMS: ParamRegion = ParamRegion {
    magic: *b"MURK-SEAL-PARAM1",
    len: [0xff, 0xff, 0xff, 0xff],
    data: [0xa5; PARAM_CAP],
};

pub struct Params {
    buf: [u8; PARAM_CAP],
    start: [u16; MAX_PARAMS],
    len: [u8; MAX_PARAMS],
    pub count: usize,
}

impl Params {
    pub fn get(&self, i: usize) -> &[u8] {
        let s = self.start[i] as usize;
        &self.buf[s..s + self.len[i] as usize]
    }
}

#[inline(never)]
fn vol(p: *const u8, i: usize) -> u8 {
    unsafe { core::ptr::read_volatile(p.add(i)) }
}

/// Copies and validates the parameter payload; None means "fail closed".
pub fn load_params() -> Option<Params> {
    let lp = core::ptr::addr_of!(MURK_SEAL_PARAMS.len) as *const u8;
    let n = u32::from_le_bytes([vol(lp, 0), vol(lp, 1), vol(lp, 2), vol(lp, 3)]) as usize;
    if n < 2 || n > PARAM_CAP {
        return None;
    }
    let mut p = Params { buf: [0u8; PARAM_CAP], start: [0u16; MAX_PARAMS], len: [0u8; MAX_PARAMS], count: 0 };
    let dp = core::ptr::addr_of!(MURK_SEAL_PARAMS.data) as *const u8;
    let mut i = 0;
    while i < n {
        p.buf[i] = vol(dp, i);
        i += 1;
    }
    if p.buf[0] != 1 {
        return None;
    }
    let count = p.buf[1] as usize;
    if count == 0 || count > MAX_PARAMS {
        return None;
    }
    let mut pos = 2;
    let mut k = 0;
    while k < count {
        if pos >= n {
            return None;
        }
        let l = p.buf[pos] as usize;
        pos += 1;
        if l == 0 || pos + l > n {
            return None;
        }
        p.start[k] = pos as u16;
        p.len[k] = l as u8;
        pos += l;
        k += 1;
    }
    if pos != n {
        return None;
    }
    p.count = count;
    Some(p)
}

pub fn deny_invalid_params() -> i32 {
    block(403, b"murk-seal: template parameters invalid (fail-closed)")
}

// ── Buffers & field access ──────────────────────────────────────────────────────────────

pub const BODY_CAP: usize = 16 * 1024;
pub const VAL_CAP: usize = 4 * 1024;

static mut BODY: [u8; BODY_CAP + 1] = [0u8; BODY_CAP + 1];
static mut VAL: [u8; VAL_CAP + 1] = [0u8; VAL_CAP + 1];

/// Reads a body-like field. Some(empty) when absent; None when larger than BODY_CAP
/// (cannot be fully inspected => callers fail closed).
pub fn read_body(kind: i32) -> Option<&'static [u8]> {
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(BODY) };
    match field(kind, b"", buf) {
        None => Some(&[]),
        Some(v) if v.len() > BODY_CAP => None,
        Some(v) => Some(v),
    }
}

/// Reads a keyed field into the shared value buffer. Ok(None) when absent, Err(()) when the
/// value is larger than VAL_CAP.
pub fn read_val(kind: i32, key: &[u8]) -> Result<Option<&'static [u8]>, ()> {
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(VAL) };
    match field(kind, key, buf) {
        None => Ok(None),
        Some(v) if v.len() > VAL_CAP => Err(()),
        Some(v) => Ok(Some(v)),
    }
}

/// True when the host's JSON parser accepts the body (FIELD_REQ_JSON / FIELD_RESP_JSON with an
/// empty path yields the root value for any non-null JSON document).
pub fn body_is_json(kind: i32) -> bool {
    let mut b = [0u8; 4];
    field(kind, b"", &mut b).is_some()
}

pub fn header_contains_ci(name: &[u8], needle: &[u8]) -> bool {
    let mut b = [0u8; 256];
    match field(FIELD_REQ_HEADER, name, &mut b) {
        Some(v) => find_ci(v, needle),
        None => false,
    }
}

// ── Byte helpers ────────────────────────────────────────────────────────────────────────

#[inline(always)]
pub fn lc(c: u8) -> u8 {
    if c >= b'A' && c <= b'Z' {
        c + 32
    } else {
        c
    }
}

pub fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if lc(a[i]) != lc(b[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// Case-insensitive substring search.
pub fn find_ci(hay: &[u8], needle: &[u8]) -> bool {
    let m = needle.len();
    if m == 0 || m > hay.len() {
        return false;
    }
    let first = lc(needle[0]);
    let mut i = 0;
    while i + m <= hay.len() {
        if lc(hay[i]) == first && eq_ci(&hay[i..i + m], needle) {
            return true;
        }
        i += 1;
    }
    false
}

/// Leaf keys of every parameter, computed once.
pub struct Leaves<'a> {
    keys: [&'a [u8]; MAX_PARAMS],
    n: usize,
    firsts: [bool; 256],
}

impl<'a> Leaves<'a> {
    pub fn of(p: &'a Params) -> Leaves<'a> {
        let mut l = Leaves { keys: [&[]; MAX_PARAMS], n: 0, firsts: [false; 256] };
        let mut k = 0;
        while k < p.count {
            let leaf = leaf_key(p.get(k));
            if !leaf.is_empty() {
                l.firsts[lc(leaf[0]) as usize] = true;
                l.keys[l.n] = leaf;
                l.n += 1;
            }
            k += 1;
        }
        l
    }

    /// Single pass: true if any leaf occurs in `hay` (case-insensitive). Only positions whose
    /// byte starts some key are compared, so ordinary bodies cost about one table lookup per
    /// byte. Pathological bodies can exhaust fuel, which denies the request (fail closed).
    pub fn find_in(&self, hay: &[u8]) -> bool {
        let mut i = 0;
        while i < hay.len() {
            let c = lc(hay[i]);
            if self.firsts[c as usize] {
                let mut k = 0;
                while k < self.n {
                    let leaf = self.keys[k];
                    let m = leaf.len();
                    if i + m <= hay.len() && lc(leaf[0]) == c && eq_ci(&hay[i..i + m], leaf) {
                        return true;
                    }
                    k += 1;
                }
            }
            i += 1;
        }
        false
    }

    /// True if a decoded urlencoded field name names any leaf (see form_key_names).
    pub fn names(&self, decoded: &[u8]) -> bool {
        let mut k = 0;
        while k < self.n {
            if form_key_names(decoded, self.keys[k]) {
                return true;
            }
            k += 1;
        }
        false
    }
}

pub fn find_any_leaf_ci(hay: &[u8], p: &Params) -> bool {
    Leaves::of(p).find_in(hay)
}

/// True if any urlencoded field name in `body` names a parameter's leaf key (see
/// form_key_names). Each key is decoded once.
pub fn form_names_any_leaf(body: &[u8], p: &Params) -> bool {
    let leaves = Leaves::of(p);
    let mut kb = [0u8; 1024];
    any_pair(body, &mut |k: &[u8], _v: &[u8]| match form_decode(k, &mut kb) {
        Some(dk) => leaves.names(dk),
        None => leaves.find_in(k), // over-long key: raw search
    })
}

pub fn starts_with(hay: &[u8], prefix: &[u8]) -> bool {
    hay.len() >= prefix.len() && bytes_eq(&hay[..prefix.len()], prefix)
}

/// The last dot-path segment that is not "[*]" ("user.roles.[*].name" -> "name").
pub fn leaf_key(path: &[u8]) -> &[u8] {
    let mut end = path.len();
    loop {
        let mut start = end;
        while start > 0 && path[start - 1] != b'.' {
            start -= 1;
        }
        let seg = &path[start..end];
        if !bytes_eq(seg, b"[*]") || start == 0 {
            return seg;
        }
        end = start - 1;
    }
}

fn hexv(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// application/x-www-form-urlencoded decoding ('+' => ' ', %XX => byte; a malformed escape
/// is kept literally). Returns None if `out` is too small.
pub fn form_decode<'a>(src: &[u8], out: &'a mut [u8]) -> Option<&'a [u8]> {
    let mut i = 0;
    let mut o = 0;
    while i < src.len() {
        if o >= out.len() {
            return None;
        }
        let c = src[i];
        if c == b'+' {
            out[o] = b' ';
            i += 1;
        } else if c == b'%' && i + 2 < src.len() {
            match (hexv(src[i + 1]), hexv(src[i + 2])) {
                (Some(h), Some(l)) => {
                    out[o] = (h << 4) | l;
                    i += 3;
                }
                _ => {
                    out[o] = c;
                    i += 1;
                }
            }
        } else {
            out[o] = c;
            i += 1;
        }
        o += 1;
    }
    Some(&out[..o])
}

/// Calls f(raw_key, raw_value) for every "k=v" pair separated by '&' or ';'. Stops and
/// returns true as soon as f returns true.
pub fn any_pair(body: &[u8], f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> bool {
    let mut start = 0;
    let mut i = 0;
    while i <= body.len() {
        if i == body.len() || body[i] == b'&' || body[i] == b';' {
            let pair = &body[start..i];
            if !pair.is_empty() {
                let mut eq = 0;
                while eq < pair.len() && pair[eq] != b'=' {
                    eq += 1;
                }
                let (k, v) = if eq < pair.len() { (&pair[..eq], &pair[eq + 1..]) } else { (pair, &pair[pair.len()..]) };
                if f(k, v) {
                    return true;
                }
            }
            start = i + 1;
        }
        i += 1;
    }
    false
}

/// True if a decoded form key names `leaf` (case-insensitive) directly or as a component of
/// bracket/dot notation: role, ROLE, user[role], user.role, role[].
pub fn form_key_names(decoded: &[u8], leaf: &[u8]) -> bool {
    let mut start = 0;
    let mut i = 0;
    while i <= decoded.len() {
        if i == decoded.len() || decoded[i] == b'[' || decoded[i] == b']' || decoded[i] == b'.' {
            if eq_ci(&decoded[start..i], leaf) {
                return true;
            }
            start = i + 1;
        }
        i += 1;
    }
    false
}
