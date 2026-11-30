package seal

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// demoIDORWasm returns the prebuilt cross-tenant IDOR guard shipped with `murk-seal demo`
// (on_response: block 404 unless resp JSON workspaceId == verified JWT claim ws_id), so
// proxy-level tests do not need rustc.
func demoIDORWasm(t testing.TB) []byte {
	t.Helper()
	b, err := ReadBundleFile(filepath.Join("cmd", "murk-seal", "demo_idor.mseal"))
	if err != nil {
		t.Fatalf("read demo bundle: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(b.WasmB64)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestBypassPolicyRules(t *testing.T) {
	secret := []byte("bypass-secret-for-tests")
	now := time.Unix(1_800_000_000, 0).UTC()
	strict := BypassPolicy{Secret: secret}
	legacy := BypassPolicy{Secret: secret, AllowLegacy: true}
	aud := BypassPolicy{Secret: secret, Audience: "app-42"}

	type tc struct {
		name   string
		pol    BypassPolicy
		token  string
		reject string
	}
	valid := SignBypassTokenWithExpiry(secret, "run:r1", now.Add(15*time.Minute))
	cases := []tc{
		{"valid 15m", strict, valid, ""},
		{"exp exactly now+24h", strict, SignBypassTokenWithExpiry(secret, "run:r1", now.Add(24*time.Hour)), ""},
		{"exp == now (last valid second)", strict, SignBypassTokenWithExpiry(secret, "run:r1", now), ""},
		{"missing exp rejected", strict, SignBypassToken(secret, "run:r1"), BypassRejectInvalid},
		{"exp > now+24h rejected", strict, SignBypassTokenWithExpiry(secret, "run:r1", now.Add(24*time.Hour+time.Second)), BypassRejectInvalid},
		{"expired", strict, SignBypassTokenWithExpiry(secret, "run:r1", now.Add(-time.Second)), BypassRejectExpired},
		{"forged mac", strict, valid[:len(valid)-4] + "0000", BypassRejectInvalid},
		{"tampered exp", strict, strings.Replace(valid, "exp=", "exp=9", 1), BypassRejectInvalid},
		{"malformed exp", strict, SignBypassToken(secret, "run:r1:exp=soon"), BypassRejectInvalid},
		{"signed exp", strict, SignBypassToken(secret, "run:r1:exp=+1800000100"), BypassRejectInvalid},
		{"duplicate exp", strict, SignBypassToken(secret, "run:r1:exp=1800000100:exp=1800000200"), BypassRejectInvalid},
		{"no mac", strict, "run:r1", BypassRejectInvalid},
		{"empty", strict, ":", BypassRejectInvalid},
		{"unconfigured", BypassPolicy{}, valid, BypassRejectUnconfigured},
		{"wrong secret", BypassPolicy{Secret: []byte("other")}, valid, BypassRejectInvalid},

		{"legacy: no exp accepted", legacy, SignBypassToken(secret, "run:r1"), ""},
		{"legacy: 30d exp accepted", legacy, SignBypassTokenWithExpiry(secret, "run:r1", now.Add(30*24*time.Hour)), ""},
		{"legacy: expired still rejected", legacy, SignBypassTokenWithExpiry(secret, "run:r1", now.Add(-time.Minute)), BypassRejectExpired},

		{"aud: matching", aud, SignBypassTokenWithExpiry(secret, "run:r1:aud=app-42", now.Add(time.Hour)), ""},
		{"aud: missing", aud, valid, BypassRejectInvalid},
		{"aud: wrong", aud, SignBypassTokenWithExpiry(secret, "run:r1:aud=app-7", now.Add(time.Hour)), BypassRejectInvalid},
		{"aud: duplicated", aud, SignBypassTokenWithExpiry(secret, "run:r1:aud=app-42:aud=app-7", now.Add(time.Hour)), BypassRejectInvalid},
		{"aud on token, proxy has none", strict, SignBypassTokenWithExpiry(secret, "run:r1:aud=app-42", now.Add(time.Hour)), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, reject := c.pol.Verify(c.token, now)
			if reject != c.reject {
				t.Fatalf("reject=%q want %q (token %q)", reject, c.reject, c.token)
			}
		})
	}

	// The package-level helpers use the strict v0.2 default.
	if _, ok := VerifyBypassTokenAt(secret, SignBypassToken(secret, "run:r1"), now); ok {
		t.Fatal("VerifyBypassTokenAt accepted a token without exp")
	}
	if scope, ok := VerifyBypassTokenAt(secret, valid, now); !ok || scope != "run:r1:exp=1800000900" {
		t.Fatalf("VerifyBypassTokenAt valid: ok=%v scope=%q", ok, scope)
	}
	if _, ok := VerifyBypassToken(secret, SignBypassTokenWithExpiry(secret, "run:r1", time.Now().Add(time.Minute))); !ok {
		t.Fatal("VerifyBypassToken rejected a fresh token")
	}
}

// TestBypassTokenGoldenVector pins the token wire format so the control plane's HMAC minting
// (Node) and this verifier cannot drift apart silently.
func TestBypassTokenGoldenVector(t *testing.T) {
	exp := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	got := SignBypassTokenWithExpiry([]byte("golden-secret"), "run:run-1:aud=app-1", exp)
	const want = "run:run-1:aud=app-1:exp=1796558400:"
	if !strings.HasPrefix(got, want) || len(got) != len(want)+64 {
		t.Fatalf("token format drifted: %q", got)
	}
	if got != goldenBypassToken {
		t.Fatalf("golden HMAC drifted:\n got %s\nwant %s", got, goldenBypassToken)
	}
}

const goldenBypassToken = "run:run-1:aud=app-1:exp=1796558400:4f1a897dfab7820ef49d0a0db7e5621557031507aec47a55fb3cc8ea4b304a7d"

// newIDORProxy returns a proxy enforcing the demo IDOR guard on GET /api/invoices/ in front
// of an in-memory upstream, plus a recorder of the requests the upstream received.
func newIDORProxy(t *testing.T, cfg ProxyConfig) (*Proxy, *[]*http.Request, []byte) {
	t.Helper()
	ctx := context.Background()
	jwtSecret := []byte("idor-jwt-secret")
	var seen []*http.Request
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Clone(context.Background()))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"inv_200","workspaceId":"ws_bob","total":99500}`)
	})
	opPub, opPriv, _ := GenerateKeypair()
	cfg.Upstream, _ = url.Parse("http://target.internal")
	cfg.OperatorPubKey = opPub
	cfg.JWTSecret = jwtSecret
	cfg.Transport = handlerRoundTripper{h: upstream}
	p, err := NewProxy(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close(context.Background()) })
	b, _, err := BuildBundle(Manifest{
		ID: "seal-idor", FindingID: "F-IDOR", Mode: "enforce", Tier: 2,
		Routes: []RouteRule{{Methods: []string{"GET"}, PathPrefix: "/api/invoices/"}},
	}, demoIDORWasm(t), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignBundle(b, opPriv); err != nil {
		t.Fatal(err)
	}
	if err := p.LoadBundle(ctx, b); err != nil {
		t.Fatal(err)
	}
	return p, &seen, jwtSecret
}

func TestProxyBypassSignals(t *testing.T) {
	secret := []byte("retest-secret")
	p, seen, jwtSecret := newIDORProxy(t, ProxyConfig{BypassSecret: secret})
	alice := makeHS256JWT(jwtSecret, map[string]any{"ws_id": "ws_alice"})

	do := func(token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://proxy.internal/api/invoices/inv_200", nil)
		r.Header.Set("Authorization", "Bearer "+alice)
		if token != "" {
			r.Header.Set(BypassHeader, token)
		}
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		return w
	}

	// No token: sealed, marker present, no bypass/version headers.
	w := do("")
	if w.Code != 404 || w.Header().Get(HeaderSeal) != "seal-idor" || w.Header().Get(HeaderVersion) != "" ||
		w.Header().Get(HeaderBypassRejected) != "" || w.Header().Get(HeaderBypassed) != "" {
		t.Fatalf("unbypassed: code=%d hdr=%v", w.Code, w.Header())
	}

	// Valid token: passes through, Bypassed + Version present, token never forwarded upstream.
	n := len(*seen)
	w = do(SignBypassTokenWithExpiry(secret, "run:r1", time.Now().Add(10*time.Minute)))
	if w.Code != 200 || w.Header().Get(HeaderBypassed) != "1" || w.Header().Get(HeaderVersion) != Version ||
		w.Header().Get(HeaderSeal) != "" || w.Header().Get(HeaderBypassRejected) != "" {
		t.Fatalf("valid bypass: code=%d hdr=%v", w.Code, w.Header())
	}
	if len(*seen) != n+1 || (*seen)[n].Header.Get(BypassHeader) != "" {
		t.Fatalf("bypass token leaked upstream or request not forwarded")
	}

	// Rejected tokens: reason header, request still sealed (fail-closed), no version header.
	for name, tc := range map[string]struct{ tok, reason string }{
		"expired": {SignBypassTokenWithExpiry(secret, "run:r1", time.Now().Add(-time.Minute)), BypassRejectExpired},
		"no exp":  {SignBypassToken(secret, "run:r1"), BypassRejectInvalid},
		"too far": {SignBypassTokenWithExpiry(secret, "run:r1", time.Now().Add(48*time.Hour)), BypassRejectInvalid},
		"forged":  {"run:r1:exp=9999999999:deadbeef", BypassRejectInvalid},
	} {
		w := do(tc.tok)
		if w.Code != 404 || w.Header().Get(HeaderBypassRejected) != tc.reason || w.Header().Get(HeaderSeal) != "seal-idor" ||
			w.Header().Get(HeaderBypassed) != "" || w.Header().Get(HeaderVersion) != "" {
			t.Fatalf("%s: code=%d hdr=%v", name, w.Code, w.Header())
		}
	}
	if st := p.Stats(); st.Bypassed != 1 || st.BypassRejects != 4 {
		t.Fatalf("stats: bypassed=%d rejects=%d", st.Bypassed, st.BypassRejects)
	}

	// Rejected token on an unguarded route: reason header still reported.
	r := httptest.NewRequest("GET", "http://proxy.internal/healthz", nil)
	r.Header.Set(BypassHeader, "garbage")
	w = httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != 200 || w.Header().Get(HeaderBypassRejected) != BypassRejectInvalid {
		t.Fatalf("unguarded reject: code=%d hdr=%v", w.Code, w.Header())
	}

	// Proxy without a secret: "unconfigured".
	p2, _, _ := newIDORProxy(t, ProxyConfig{})
	r = httptest.NewRequest("GET", "http://proxy.internal/api/invoices/inv_200", nil)
	r.Header.Set(BypassHeader, SignBypassTokenWithExpiry(secret, "run:r1", time.Now().Add(time.Minute)))
	w = httptest.NewRecorder()
	p2.ServeHTTP(w, r)
	if w.Code != 404 || w.Header().Get(HeaderBypassRejected) != BypassRejectUnconfigured {
		t.Fatalf("unconfigured: code=%d hdr=%v", w.Code, w.Header())
	}
}

func TestProxyBypassAudienceAndLegacy(t *testing.T) {
	secret := []byte("retest-secret")
	exp := time.Now().Add(30 * time.Minute)

	pa, _, _ := newIDORProxy(t, ProxyConfig{BypassSecret: secret, BypassAudience: "app-42"})
	pl, _, _ := newIDORProxy(t, ProxyConfig{BypassSecret: secret, BypassAllowLegacy: true})
	check := func(p *Proxy, tok string, wantCode int, wantReject string) {
		t.Helper()
		r := httptest.NewRequest("GET", "http://proxy.internal/api/invoices/inv_200", nil)
		r.Header.Set(BypassHeader, tok)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if w.Code != wantCode || w.Header().Get(HeaderBypassRejected) != wantReject {
			t.Fatalf("tok %q: code=%d reject=%q want %d %q", tok, w.Code, w.Header().Get(HeaderBypassRejected), wantCode, wantReject)
		}
	}
	check(pa, SignBypassTokenWithExpiry(secret, "run:r1:aud=app-42", exp), 200, "")
	check(pa, SignBypassTokenWithExpiry(secret, "run:r1:aud=app-1", exp), 404, BypassRejectInvalid)
	check(pa, SignBypassTokenWithExpiry(secret, "run:r1", exp), 404, BypassRejectInvalid)
	check(pl, SignBypassToken(secret, "retest-run-legacy"), 200, "")
	check(pl, SignBypassTokenWithExpiry(secret, "run:r1", time.Now().Add(-time.Minute)), 404, BypassRejectExpired)
}

// TestBypassRejectLedgerPolicy: junk tokens (anyone can send them on any route) never cause a
// ledger write; an expired, once-valid token does.
func TestBypassRejectLedgerPolicy(t *testing.T) {
	secret := []byte("retest-secret")
	_, rtPriv, _ := GenerateKeypair()
	ledgerPath := filepath.Join(t.TempDir(), "l.jsonl")
	ledger, err := OpenLedger(ledgerPath, rtPriv)
	if err != nil {
		t.Fatal(err)
	}
	p, _, _ := newIDORProxy(t, ProxyConfig{BypassSecret: secret, Ledger: ledger})
	send := func(tok string) {
		r := httptest.NewRequest("GET", "http://proxy.internal/anything", nil)
		r.Header.Set(BypassHeader, tok)
		p.ServeHTTP(httptest.NewRecorder(), r)
	}
	for i := 0; i < 20; i++ {
		send("junk:deadbeef")
	}
	send(SignBypassToken(secret, "run:no-exp"))
	send(SignBypassTokenWithExpiry(secret, "run:r1", time.Now().Add(-time.Minute)))
	evs := ledgerEvents(t, ledgerPath)
	if n := countEvents(evs, "bypass_reject", ""); n != 1 {
		t.Fatalf("want exactly 1 bypass_reject ledger entry (the expired token), got %d", n)
	}
	if st := p.Stats(); st.BypassRejects != 22 {
		t.Fatalf("all rejects must be counted: %d", st.BypassRejects)
	}
}
