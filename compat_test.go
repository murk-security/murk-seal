package seal

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ── Frozen copies of the v0.1.0 bundle types (bundle.go @ 6536031) ─────────────────────
// They let this test reproduce exactly what a v0.1 proxy does with a v0.2 bundle.

type v01RouteRule struct {
	Methods    []string `json:"methods,omitempty"`
	PathPrefix string   `json:"path_prefix,omitempty"`
}

type v01Manifest struct {
	ID           string         `json:"id"`
	FindingID    string         `json:"finding_id"`
	Title        string         `json:"title"`
	Tier         int            `json:"tier"`
	Mode         string         `json:"mode"`
	Routes       []v01RouteRule `json:"routes"`
	Hooks        []string       `json:"hooks"`
	Limits       Limits         `json:"limits"`
	WasmSHA256   string         `json:"wasm_sha256"`
	SourceSHA256 string         `json:"source_sha256,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
	ExpiresAt    time.Time      `json:"expires_at"`
}

type v01Bundle struct {
	Version   string        `json:"version"`
	Manifest  v01Manifest   `json:"manifest"`
	WasmB64   string        `json:"wasm_b64"`
	Source    string        `json:"source,omitempty"`
	Proof     *ProofReceipt `json:"proof,omitempty"`
	Signature *Signature    `json:"signature,omitempty"`
}

// v01VerifySignature is v0.1's VerifyBundle signature check, verbatim in effect.
func v01VerifySignature(raw []byte, pub ed25519.PublicKey) bool {
	var b v01Bundle
	if err := json.Unmarshal(raw, &b); err != nil || b.Signature == nil {
		return false
	}
	payload, _ := json.Marshal(struct {
		Version  string        `json:"version"`
		Manifest v01Manifest   `json:"manifest"`
		Proof    *ProofReceipt `json:"proof,omitempty"`
	}{b.Version, b.Manifest, b.Proof})
	sig, err := base64.StdEncoding.DecodeString(b.Signature.SigB64)
	return err == nil && ed25519.Verify(pub, payload, sig)
}

func readCompat(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "compat", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func compatPub(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, err := LoadPublicKey(filepath.Join("testdata", "compat", "v01_operator.pub"))
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// TestV01BundleLoadsAndBehavesUnchanged loads a bundle signed by a real v0.1.0 binary.
func TestV01BundleLoadsAndBehavesUnchanged(t *testing.T) {
	raw := readCompat(t, "v01_signed.mseal.json")
	pub := compatPub(t)
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyBundle(&b, pub, time.Now()); err != nil {
		t.Fatalf("v0.2 rejected a v0.1-signed bundle: %v", err)
	}
	if !v01VerifySignature(raw, pub) {
		t.Fatal("fixture no longer verifies under v0.1 rules")
	}
	// v0.2's canonical sign payload for a v0.1 bundle is byte-identical to v0.1's.
	var old v01Bundle
	_ = json.Unmarshal(raw, &old)
	p01, _ := json.Marshal(struct {
		Version  string        `json:"version"`
		Manifest v01Manifest   `json:"manifest"`
		Proof    *ProofReceipt `json:"proof,omitempty"`
	}{old.Version, old.Manifest, old.Proof})
	p02, _ := bundleSignPayload(&b)
	if string(p01) != string(p02) {
		t.Fatalf("sign payload drifted:\nv0.1 %s\nv0.2 %s", p01, p02)
	}

	// Behaviour through the v0.2 proxy is the v0.1 behaviour: legacy prefix route, IDOR blocked.
	ctx := context.Background()
	jwtSecret := []byte("compat-jwt")
	up, _ := url.Parse("http://target.internal")
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws := "ws_bob"
		if strings.HasSuffix(r.URL.Path, "inv_100") {
			ws = "ws_alice"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","workspaceId":"` + ws + `"}`))
	})
	p, err := NewProxy(ctx, ProxyConfig{Upstream: up, OperatorPubKey: pub, JWTSecret: jwtSecret, Transport: handlerRoundTripper{h: upstream}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close(ctx)
	if err := p.LoadBundle(ctx, &b); err != nil {
		t.Fatalf("LoadBundle: %v", err)
	}
	alice := makeHS256JWT(jwtSecret, map[string]any{"ws_id": "ws_alice"})
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://proxy.internal"+path, nil)
		r.Header.Set("Authorization", "Bearer "+alice)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		return w
	}
	if w := get("/api/invoices/inv_200"); w.Code != 404 || w.Header().Get(HeaderSeal) != "seal-v01-compat" {
		t.Fatalf("cross-tenant: %d %v", w.Code, w.Header())
	}
	if w := get("/api/invoices/inv_100"); w.Code != 200 {
		t.Fatalf("owner: %d", w.Code)
	}
	// Legacy prefix semantics are preserved bit-for-bit, quirks included: "/api/invoices/"
	// canonicalises to "/api/invoices", so "/api/invoicesX" is covered and matching is
	// case-sensitive.
	if w := get("/api/invoicesX/inv_200"); w.Code != 404 {
		t.Fatalf("legacy prefix quirk changed: %d", w.Code)
	}
	if w := get("/API/invoices/inv_200"); w.Code != 200 {
		t.Fatalf("legacy prefix became case-insensitive: %d", w.Code)
	}
}

// TestV02SegmentBundleFailsClosedOnV01 shows a bundle using match:"segment" cannot be loaded
// by a v0.1 proxy: v0.1 drops the unknown field when re-marshalling the manifest, so the
// signature never verifies and the bundle is rejected instead of running with prefix
// semantics. (Also checked manually against a real v0.1.0 binary; see testdata/compat.)
func TestV02SegmentBundleFailsClosedOnV01(t *testing.T) {
	raw := readCompat(t, "v02_segment.mseal.json")
	pub := compatPub(t)
	if v01VerifySignature(raw, pub) {
		t.Fatal("v0.1 would accept a segment-match bundle (fail-open)")
	}
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	if b.Manifest.Routes[0].Match != RouteMatchSegment {
		t.Fatalf("fixture lost its match field: %+v", b.Manifest.Routes)
	}
	if _, _, err := VerifyBundle(&b, pub, time.Now()); err != nil {
		t.Fatalf("v0.2 must accept it: %v", err)
	}

	// Bundles with a mode no released version understands fail closed on v0.2 too.
	future := b
	future.Manifest.Routes = []RouteRule{{PathPrefix: "/api", Match: "regex"}}
	if _, _, err := BuildBundle(future.Manifest, demoIDORWasm(t), "", nil); err == nil {
		t.Fatal("BuildBundle accepted an unknown match mode")
	}
	future.Signature = nil
	_, priv, _ := GenerateKeypair()
	_ = SignBundle(&future, priv)
	if _, _, err := VerifyBundle(&future, priv.Public().(ed25519.PublicKey), time.Now()); err == nil || !strings.Contains(err.Error(), "match") {
		t.Fatalf("VerifyBundle accepted an unknown match mode: %v", err)
	}
	future.Signature = nil
	if _, err := decodeUnsignedDev(&future); err == nil {
		t.Fatal("unsigned dev load accepted an unknown match mode")
	}
}

func TestSegmentRouteMatchingVectors(t *testing.T) {
	seg := func(prefix string, methods ...string) RouteRule {
		return RouteRule{Methods: methods, PathPrefix: prefix, Match: RouteMatchSegment}
	}
	legacy := func(prefix string) RouteRule { return RouteRule{PathPrefix: prefix} }
	cases := []struct {
		rule   RouteRule
		method string
		raw    string // raw request path, canonicalised like the proxy does
		want   bool
	}{
		{seg("/api/users"), "GET", "/api/users", true},
		{seg("/api/users"), "GET", "/api/users/u_1", true},
		{seg("/api/users/"), "GET", "/api/users/u_1", true},
		{seg("/api/users"), "GET", "/api/usersX", false},
		{seg("/api/users/"), "GET", "/api/usersX", false},
		{seg("/api/users"), "GET", "/api/usersettings/1", false},
		{seg("/api/users"), "GET", "/api/user", false},
		{seg("/api/users"), "GET", "/apiX/users/u_1", false},
		{seg("/api/users"), "GET", "/API/Users/u_1", true},            // case-folded
		{seg("/api/users"), "GET", "/api/%55sers/u_1", true},          // %55 = 'U'
		{seg("/api/users"), "GET", "//api//users/u_1", true},          // duplicate slashes
		{seg("/api/users"), "GET", "/api/x/../users/u_1", true},       // dot segments
		{seg("/api/users"), "GET", "/api/%252e%252e/api/users", true}, // double-encoded ..
		{seg("/api/users"), "GET", "/api/users;jsessionid=1/u_1", true},
		{seg("/api/users"), "GET", "/api;x/users/u_1", true},
		{seg("/api/users/u_2"), "GET", "/api/users/u_2;x", true},
		{seg("/api/users/u_2"), "GET", "/api/users/u_1", false},
		{seg("/.git"), "GET", "/.GIT/config", true},
		{seg("/"), "GET", "/anything", true},
		{seg(""), "GET", "/anything", true},
		{seg("/api/users", "GET"), "POST", "/api/users/u_1", false},
		{seg("/api/users", "get"), "GET", "/api/users/u_1", true},

		// Legacy prefix is unchanged (byte prefix, case-sensitive, trailing slash stripped).
		{legacy("/api/users/"), "GET", "/api/usersX", true},
		{legacy("/api/users"), "GET", "/API/users/u_1", false},
		{legacy("/api/users"), "GET", "/api/users/u_1", true},
	}
	for _, c := range cases {
		u, err := url.Parse("http://h" + c.raw)
		if err != nil {
			t.Fatalf("parse %q: %v", c.raw, err)
		}
		if got := c.rule.Matches(c.method, CanonicalPath(u.Path)); got != c.want {
			t.Errorf("%+v %s %s: got %v want %v", c.rule, c.method, c.raw, got, c.want)
		}
	}
}
