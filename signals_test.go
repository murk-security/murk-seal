package seal

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strings"
	"testing"
)

func compileGuardOrSkip(t *testing.T, src string) []byte {
	t.Helper()
	if _, err := exec.LookPath("rustc"); err != nil {
		t.Skip("rustc not installed")
	}
	raw, err := CompileRust(src)
	if err != nil {
		t.Fatalf("CompileRust: %v", err)
	}
	return raw
}

// signalRig is a proxy in front of a scripted upstream; the upstream response for each
// path is chosen by the test.
type signalRig struct {
	t        *testing.T
	p        *Proxy
	upstream map[string]func(w http.ResponseWriter, r *http.Request)
	gotBody  map[string][]byte
}

func newSignalRig(t *testing.T, lim Limits) *signalRig {
	rig := &signalRig{t: t, upstream: map[string]func(http.ResponseWriter, *http.Request){}, gotBody: map[string][]byte{}}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b []byte
		if r.Body != nil {
			b, _ = io.ReadAll(r.Body)
		}
		rig.gotBody[r.URL.Path] = b
		if f, ok := rig.upstream[r.URL.Path]; ok {
			f(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	up, _ := url.Parse("http://target.internal")
	p, err := NewProxy(context.Background(), ProxyConfig{Upstream: up, AllowUnsignedDev: true, Limits: lim, Transport: handlerRoundTripper{h: h}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close(context.Background()) })
	rig.p = p
	return rig
}

func (rig *signalRig) load(id, mode string, raw []byte, lim Limits, routes ...RouteRule) {
	rig.t.Helper()
	b, _, err := BuildBundle(Manifest{ID: id, FindingID: "F-" + id, Mode: mode, Routes: routes, Limits: lim}, raw, "", nil)
	if err != nil {
		rig.t.Fatal(err)
	}
	if err := rig.p.LoadBundle(context.Background(), b); err != nil {
		rig.t.Fatal(err)
	}
}

func (rig *signalRig) do(method, path, body string) *httptest.ResponseRecorder {
	var br io.Reader
	if body != "" {
		br = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, "http://proxy.internal"+path, br)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	rig.p.ServeHTTP(w, r)
	return w
}

const (
	srcDenyReq = `
#[no_mangle]
pub extern "C" fn on_request() -> i32 { block(403, b"denied by request guard") }`
	srcDenyResp = `
#[no_mangle]
pub extern "C" fn on_response() -> i32 {
    let mut b = [0u8; 8];
    if field(FIELD_RESP_JSON, b"secret", &mut b).is_some() { return block(451, b"secret response"); }
    0
}`
	srcLoopReq = `
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    let mut i: u32 = 0;
    loop { i = i.wrapping_add(1); if i == 0xffff_fff0 { unsafe { core::ptr::read_volatile(&i); } } }
}`
	srcStripReq = `
#[no_mangle]
pub extern "C" fn on_request() -> i32 { strip_key(PHASE_REQ, b"role"); 0 }`
	srcStripResp = `
#[no_mangle]
pub extern "C" fn on_response() -> i32 { strip_key(PHASE_RESP, b"password_hash"); 0 }`
	srcSetRespHeader = `
#[no_mangle]
pub extern "C" fn on_response() -> i32 { header_set(PHASE_RESP, b"x-debug-token", b""); 0 }`
)

// TestMarkerOnEveryDenyPath asserts that every response a seal causes to be denied carries
// X-Murk-Seal (the seal ID, or "*" for proxy-level fail-closed paths) so a retest can never
// mistake a seal decision for the app's own behaviour.
func TestMarkerOnEveryDenyPath(t *testing.T) {
	lim := DefaultLimits()
	lim.MaxBodyBytes = 1024
	rig := newSignalRig(t, lim)
	rig.load("deny-req", "enforce", compileGuardOrSkip(t, srcDenyReq), lim, RouteRule{PathPrefix: "/deny-req"})
	rig.load("deny-resp", "enforce", compileGuardOrSkip(t, srcDenyResp), lim, RouteRule{PathPrefix: "/resp"})
	rig.load("loop", "enforce", compileGuardOrSkip(t, srcLoopReq), lim, RouteRule{PathPrefix: "/loop"})
	rig.load("big-req", "enforce", compileGuardOrSkip(t, srcStripReq), lim, RouteRule{PathPrefix: "/big"})

	gz := func(s string) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write([]byte(s))
		_ = zw.Close()
		return buf.Bytes()
	}
	rig.upstream["/resp/secret"] = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"secret":"s3cr3t"}`)
	}
	rig.upstream["/resp/badgzip"] = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = io.WriteString(w, "not-gzip")
	}
	rig.upstream["/resp/br"] = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "br")
		_, _ = io.WriteString(w, "brotli-bytes")
	}
	rig.upstream["/resp/huge"] = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"pad":"`+strings.Repeat("A", 4096)+`"}`)
	}
	rig.upstream["/resp/gzip-ok"] = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(gz(`{"ok":1}`))
	}

	cases := []struct {
		name, method, path, body string
		status                   int
		marker                   string
	}{
		{"request-phase deny", "GET", "/deny-req/x", "", 403, "deny-req"},
		{"response-phase deny", "GET", "/resp/secret", "", 451, "deny-resp"},
		{"fuel trap (enforce)", "GET", "/loop", "", 403, "loop"},
		{"oversized request body (413)", "POST", "/big", `{"pad":"` + strings.Repeat("B", 2048) + `"}`, 413, "*"},
		{"undecodable gzip (502)", "GET", "/resp/badgzip", "", 502, "*"},
		{"unsupported encoding (502)", "GET", "/resp/br", "", 502, "*"},
		{"oversized response (502)", "GET", "/resp/huge", "", 502, "*"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := rig.do(c.method, c.path, c.body)
			if w.Code != c.status || w.Header().Get(HeaderSeal) != c.marker {
				t.Fatalf("code=%d marker=%q want %d %q (body %s)", w.Code, w.Header().Get(HeaderSeal), c.status, c.marker, w.Body.String())
			}
		})
	}

	// Allowed traffic on guarded and unguarded routes carries no marker at all.
	for _, path := range []string{"/resp/gzip-ok", "/unguarded"} {
		w := rig.do("GET", path, "")
		if w.Code != 200 {
			t.Fatalf("%s: code=%d", path, w.Code)
		}
		for k := range w.Header() {
			if strings.HasPrefix(strings.ToLower(k), "x-murk-seal") {
				t.Fatalf("%s: unexpected signal header %s", path, k)
			}
		}
	}
}

func TestMutationMarker(t *testing.T) {
	lim := DefaultLimits()
	rig := newSignalRig(t, lim)
	rig.load("strip-req", "enforce", compileGuardOrSkip(t, srcStripReq), lim, RouteRule{Methods: []string{"PATCH"}, PathPrefix: "/api/profile"})
	rig.load("strip-resp", "enforce", compileGuardOrSkip(t, srcStripResp), lim, RouteRule{PathPrefix: "/api/users"})
	rig.load("shadow-strip", "shadow", compileGuardOrSkip(t, srcStripResp), lim, RouteRule{PathPrefix: "/api/shadow"})
	rig.load("hdr", "enforce", compileGuardOrSkip(t, srcSetRespHeader), lim, RouteRule{PathPrefix: "/api/hdr"})
	rig.upstream["/api/users/u_2"] = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"id":"u_2","password_hash":"$2b$x"}`)
	}
	rig.upstream["/api/users/u_3"] = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"id":"u_3"}`)
	}
	rig.upstream["/api/shadow/u_2"] = rig.upstream["/api/users/u_2"]
	rig.upstream["/api/hdr/a"] = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Debug-Token", "leaky")
		_, _ = io.WriteString(w, `{}`)
	}
	rig.upstream["/api/hdr/b"] = func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{}`) }

	// Response body rewritten.
	w := rig.do("GET", "/api/users/u_2", "")
	if w.Code != 200 || w.Header().Get(HeaderMutated) != "strip-resp" || strings.Contains(w.Body.String(), "password_hash") || w.Header().Get(HeaderSeal) != "" {
		t.Fatalf("resp strip: code=%d hdr=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	// Nothing to strip: no marker.
	if w := rig.do("GET", "/api/users/u_3", ""); w.Header().Get(HeaderMutated) != "" {
		t.Fatalf("no-op strip marked as mutation: %v", w.Header())
	}
	// Request body rewritten: the marker rides on the (passthrough) response.
	w = rig.do("PATCH", "/api/profile", `{"name":"a","role":"admin"}`)
	if w.Code != 200 || w.Header().Get(HeaderMutated) != "strip-req" || strings.Contains(string(rig.gotBody["/api/profile"]), "role") {
		t.Fatalf("req strip: code=%d hdr=%v upstream=%s", w.Code, w.Header(), rig.gotBody["/api/profile"])
	}
	if w := rig.do("PATCH", "/api/profile", `{"name":"a"}`); w.Header().Get(HeaderMutated) != "" {
		t.Fatalf("benign PATCH marked: %v", w.Header())
	}
	// Shadow seals never alter traffic and never emit the marker.
	w = rig.do("GET", "/api/shadow/u_2", "")
	if w.Header().Get(HeaderMutated) != "" || !strings.Contains(w.Body.String(), "password_hash") {
		t.Fatalf("shadow mutated traffic: hdr=%v body=%s", w.Header(), w.Body.String())
	}
	// Header rewrites count as mutations only when they change something.
	if w := rig.do("GET", "/api/hdr/a", ""); w.Header().Get(HeaderMutated) != "hdr" || w.Header().Get("X-Debug-Token") != "" {
		t.Fatalf("header strip: %v", w.Header())
	}
	if w := rig.do("GET", "/api/hdr/b", ""); w.Header().Get(HeaderMutated) != "" {
		t.Fatalf("no-op header strip marked: %v", w.Header())
	}
}
