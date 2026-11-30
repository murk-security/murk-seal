package seal

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func makeHS256JWT(secret []byte, claims map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	cb, _ := json.Marshal(claims)
	pay := base64.RawURLEncoding.EncodeToString(cb)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(hdr + "." + pay))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return hdr + "." + pay + "." + sig
}

// handlerRoundTripper dispatches *http.Request directly into an http.Handler without TCP sockets,
// so hermetic `go test ./...` runs identically in network-isolated sandboxes and CI.
type handlerRoundTripper struct{ h http.Handler }

func (rt handlerRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

// Vulnerable multi-tenant target app with 4 real AppSec bugs (raw HandlerFunc so even
// messy paths like /api//invoices/inv_200 and /api/x/../invoices/inv_200 serve the leak!).
func newVulnerableTargetHandler() (http.Handler, *atomic.Int32) {
	invoices := map[string]map[string]any{
		"inv_100": {"id": "inv_100", "workspaceId": "ws_alice", "total": 4200},
		"inv_200": {"id": "inv_200", "workspaceId": "ws_bob", "total": 99500},
	}
	var redeemCount atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := CanonicalPath(r.URL.Path)
		switch {
		case strings.HasPrefix(clean, "/api/invoices/"):
			id := strings.TrimPrefix(clean, "/api/invoices/")
			inv, ok := invoices[id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			// BUG 1: Missing workspaceId ownership check!
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(inv)
		case clean == "/api/profile":
			// BUG 2: Mass assignment — echoes & persists whatever role/isAdmin client sent.
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(body)
		case clean == "/api/webhooks":
			// BUG 3: SSRF — blindly accepts any URL including IMDS / loopback.
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"fetched": body["url"]})
		case clean == "/api/coupons/redeem":
			// BUG 4: Non-atomic check-then-act allows concurrent double-spend.
			time.Sleep(25 * time.Millisecond)
			n := redeemCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"redeemed": n})
		default:
			http.NotFound(w, r)
		}
	})
	return h, &redeemCount
}

func newInMemoryOCIHandler() http.Handler {
	var mu sync.Mutex
	blobs := map[string][]byte{}
	manifests := map[string][]byte{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/blobs/uploads/"):
			w.Header().Set("Location", r.URL.Path+"u1")
			w.WriteHeader(http.StatusAccepted)
		case r.Method == "PUT" && strings.Contains(r.URL.Path, "/blobs/uploads/"):
			b, _ := io.ReadAll(r.Body)
			d := r.URL.Query().Get("digest")
			blobs[d] = b
			w.Header().Set("Docker-Content-Digest", d)
			w.WriteHeader(http.StatusCreated)
		case r.Method == "GET" && strings.Contains(r.URL.Path, "/blobs/"):
			d := r.URL.Path[strings.Index(r.URL.Path, "/blobs/")+len("/blobs/"):]
			b, ok := blobs[d]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(b)
		case r.Method == "PUT" && strings.Contains(r.URL.Path, "/manifests/"):
			b, _ := io.ReadAll(r.Body)
			manifests[r.URL.Path] = b
			w.Header().Set("Docker-Content-Digest", "sha256:"+sha256Hex(b))
			w.WriteHeader(http.StatusCreated)
		case r.Method == "GET" && strings.Contains(r.URL.Path, "/manifests/"):
			b, ok := manifests[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", OCIManifestMediaType)
			_, _ = w.Write(b)
		default:
			http.NotFound(w, r)
		}
	})
}

func runEndToEndSuite(t *testing.T, liveTCP bool) {
	ctx := context.Background()
	jwtSecret := []byte("super-secret-app-jwt-key")
	bypassSecret := []byte("murk-retest-hmac-secret")

	targetH, redeemCount := newVulnerableTargetHandler()
	ociH := newInMemoryOCIHandler()

	var upURL *url.URL
	var proxyBaseURL string
	var proxyClient *http.Client
	var ociBaseURL string
	var ociClient *http.Client
	var proxyTransport http.RoundTripper

	opPub, opPriv, _ := GenerateKeypair()
	rtPub, rtPriv, _ := GenerateKeypair()
	ledgerPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	ledger, err := OpenLedger(ledgerPath, rtPriv)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	if liveTCP {
		ts := httptest.NewServer(targetH)
		defer ts.Close()
		upURL, _ = url.Parse(ts.URL)
		ociSrv := httptest.NewServer(ociH)
		defer ociSrv.Close()
		ociBaseURL = ociSrv.URL
		ociClient = http.DefaultClient
	} else {
		upURL, _ = url.Parse("http://target.internal")
		proxyTransport = handlerRoundTripper{h: targetH}
		ociBaseURL = "http://registry.internal"
		ociClient = &http.Client{Transport: handlerRoundTripper{h: ociH}}
	}

	proxy, err := NewProxy(ctx, ProxyConfig{
		Upstream:       upURL,
		OperatorPubKey: opPub,
		JWTSecret:      jwtSecret,
		BypassSecret:   bypassSecret,
		Ledger:         ledger,
		Transport:      proxyTransport,
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	defer proxy.Close(ctx)

	if liveTCP {
		ps := httptest.NewServer(proxy)
		defer ps.Close()
		proxyBaseURL = ps.URL
		proxyClient = http.DefaultClient
		// Probe TCP loopback (skip gracefully if running inside a no-loopback sandbox).
		if r, err := proxyClient.Get(proxyBaseURL + "/healthz"); err != nil {
			if strings.Contains(err.Error(), "operation not permitted") {
				t.Skipf("loopback TCP blocked by sandbox: %v", err)
			}
		} else {
			r.Body.Close()
		}
	} else {
		proxyBaseURL = "http://proxy.internal"
		proxyClient = &http.Client{Transport: handlerRoundTripper{h: proxy}}
	}

	aliceJWT := makeHS256JWT(jwtSecret, map[string]any{"sub": "u_alice", "ws_id": "ws_alice"})

	// ── Step A: Prove IDOR exploit SUCCEEDS unsealed through the proxy ──
	req, _ := http.NewRequest("GET", proxyBaseURL+"/api/invoices/inv_200", nil)
	req.Header.Set("Authorization", "Bearer "+aliceJWT)
	resp, err := proxyClient.Do(req)
	if err != nil {
		t.Fatalf("unsealed IDOR request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "ws_bob") {
		t.Fatalf("unsealed IDOR should leak Bob's invoice (200), got %d %s", resp.StatusCode, body)
	}

	// ── Step B: Compile + Sign 4 real Rust->Wasm guards ──
	buildSigned := func(id, finding, mode, src string, routes []RouteRule) *Bundle {
		raw, err := CompileRust(src)
		if err != nil {
			t.Fatalf("CompileRust(%s): %v", id, err)
		}
		b, _, err := BuildBundle(Manifest{
			ID: id, FindingID: finding, Title: id, Tier: 2, Mode: mode, Routes: routes,
		}, raw, src, &ProofReceipt{ExploitBlocked: true})
		if err != nil {
			t.Fatalf("BuildBundle(%s): %v", id, err)
		}
		if err := SignBundle(b, opPriv); err != nil {
			t.Fatalf("SignBundle(%s): %v", id, err)
		}
		return b
	}

	idorSrc := `
#[no_mangle]
pub extern "C" fn on_response() -> i32 {
    let mut caller = [0u8; 64];
    let mut owner = [0u8; 64];
    let Some(r) = field(FIELD_RESP_JSON, b"workspaceId", &mut owner) else { return 0; };
    let Some(c) = field(FIELD_JWT_CLAIM, b"ws_id", &mut caller) else {
        return block(404, b"unauthenticated");
    };
    if !bytes_eq(c, r) { return block(404, b"cross-tenant blocked"); }
    0
}`
	massAssignSrc := `
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    strip_key(PHASE_REQ, b"role");
    strip_key(PHASE_REQ, b"isAdmin");
    0
}`
	ssrfSrc := `
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    let mut u = [0u8; 512];
    if let Some(val) = field(FIELD_REQ_JSON, b"url", &mut u) {
        if (url_risk(val) & URL_ANY_SSRF) != 0 {
            return block(403, b"ssrf target blocked");
        }
    }
    0
}`
	raceSrc := `
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    let mut sub = [0u8; 64];
    if let Some(u) = field(FIELD_JWT_CLAIM, b"sub", &mut sub) {
        if !acquire_lease(u, 2000) {
            return block(409, b"concurrent redemption blocked");
        }
    }
    0
}`

	// ── Step C: Shadow Mode on IDOR -> detects attack internally, NEVER leaks X-Murk-Seal-Shadow by default ──
	idorShadow := buildSigned("seal-idor", "F-IDOR", "shadow", idorSrc, []RouteRule{{Methods: []string{"GET"}, PathPrefix: "/api/invoices/"}})
	if err := proxy.LoadBundle(ctx, idorShadow); err != nil {
		t.Fatalf("LoadBundle shadow: %v", err)
	}
	req2, _ := http.NewRequest("GET", proxyBaseURL+"/api/invoices/inv_200", nil)
	req2.Header.Set("Authorization", "Bearer "+aliceJWT)
	resp2, _ := proxyClient.Do(req2)
	resp2.Body.Close()
	if resp2.StatusCode != 200 || resp2.Header.Get("X-Murk-Seal-Shadow") != "" || proxy.Stats().ShadowHits != 1 {
		t.Fatalf("shadow mode must pass 200 without leaking shadow header and record hit: st=%d hdr=%q hits=%d",
			resp2.StatusCode, resp2.Header.Get("X-Murk-Seal-Shadow"), proxy.Stats().ShadowHits)
	}

	// ── Step D: Push IDOR Enforce Bundle to OCI Registry, Pull it back, & Enforce! ──
	idorEnforce := buildSigned("seal-idor", "F-IDOR", "enforce", idorSrc, []RouteRule{{Methods: []string{"GET"}, PathPrefix: "/api/invoices/"}})
	digest, err := OCIPushWithClient(ctx, ociClient, ociBaseURL, "acme/murk-seals", "F-IDOR", "tok123", idorEnforce)
	if err != nil || !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("OCIPush failed: digest=%q err=%v", digest, err)
	}
	pulled, err := OCIPullWithClient(ctx, ociClient, ociBaseURL, "acme/murk-seals", "F-IDOR", "tok123")
	if err != nil {
		t.Fatalf("OCIPull failed: %v", err)
	}
	if err := proxy.LoadBundle(ctx, pulled); err != nil {
		t.Fatalf("LoadBundle pulled enforce: %v", err)
	}

	// 1a. Cross-tenant IDOR (including path-normalization bypasses!) MUST be blocked 404 with ZERO leaked bytes.
	for _, p := range []string{"/api/invoices/inv_200", "/api//invoices/inv_200", "/api/x/../invoices/inv_200", "/api/%252e%252e/api/invoices/inv_200"} {
		r, _ := http.NewRequest("GET", proxyBaseURL+p, nil)
		r.Header.Set("Authorization", "Bearer "+aliceJWT)
		res, err := proxyClient.Do(r)
		if err != nil {
			t.Fatalf("req %s: %v", p, err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 404 || strings.Contains(string(b), "ws_bob") || strings.Contains(string(b), "99500") {
			t.Fatalf("path %s bypassed IDOR seal! status=%d body=%s", p, res.StatusCode, b)
		}
	}
	// 1b. Controlled negative: Alice reads her OWN invoice -> 200 untouched!
	rOwn, _ := http.NewRequest("GET", proxyBaseURL+"/api/invoices/inv_100", nil)
	rOwn.Header.Set("Authorization", "Bearer "+aliceJWT)
	resOwn, _ := proxyClient.Do(rOwn)
	bOwn, _ := io.ReadAll(resOwn.Body)
	resOwn.Body.Close()
	if resOwn.StatusCode != 200 || !strings.Contains(string(bOwn), "ws_alice") {
		t.Fatalf("controlled negative failed! status=%d body=%s", resOwn.StatusCode, bOwn)
	}

	// 2. Mass assignment seal: strips role & isAdmin, preserves display name.
	_ = proxy.LoadBundle(ctx, buildSigned("seal-ma", "F-MA", "enforce", massAssignSrc, []RouteRule{{Methods: []string{"PATCH"}, PathPrefix: "/api/profile"}}))
	rMA, _ := http.NewRequest("PATCH", proxyBaseURL+"/api/profile", strings.NewReader(`{"name":"alice","role":"superadmin","isAdmin":true}`))
	resMA, _ := proxyClient.Do(rMA)
	bMA, _ := io.ReadAll(resMA.Body)
	resMA.Body.Close()
	if resMA.StatusCode != 200 || strings.Contains(string(bMA), "superadmin") || !strings.Contains(string(bMA), "alice") {
		t.Fatalf("mass assignment seal failed: status=%d body=%s", resMA.StatusCode, bMA)
	}

	// 3. SSRF seal: blocks IMDS, hex IP, IPv6-mapped IMDS; allows public webhook URL.
	_ = proxy.LoadBundle(ctx, buildSigned("seal-ssrf", "F-SSRF", "enforce", ssrfSrc, []RouteRule{{Methods: []string{"POST"}, PathPrefix: "/api/webhooks"}}))
	for _, bad := range []string{"http://169.254.169.254/latest/meta-data/", "http://[::ffff:169.254.169.254]/", "http://0x7f000001/admin"} {
		res, _ := proxyClient.Post(proxyBaseURL+"/api/webhooks", "application/json", strings.NewReader(`{"url":"`+bad+`"}`))
		res.Body.Close()
		if res.StatusCode != 403 {
			t.Fatalf("SSRF %s not blocked: status=%d", bad, res.StatusCode)
		}
	}
	resPub, _ := proxyClient.Post(proxyBaseURL+"/api/webhooks", "application/json", strings.NewReader(`{"url":"https://hooks.example.com/ok"}`))
	resPub.Body.Close()
	if resPub.StatusCode != 200 {
		t.Fatalf("legitimate webhook URL blocked: status=%d", resPub.StatusCode)
	}

	// 4. Race-condition seal: fire 5 concurrent coupon redemptions -> ONLY 1 succeeds, 4 get 409!
	_ = proxy.LoadBundle(ctx, buildSigned("seal-race", "F-RACE", "enforce", raceSrc, []RouteRule{{Methods: []string{"POST"}, PathPrefix: "/api/coupons/redeem"}}))
	var wg sync.WaitGroup
	var ok200, blocked409 atomic.Int32
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest("POST", proxyBaseURL+"/api/coupons/redeem", nil)
			req.Header.Set("Authorization", "Bearer "+aliceJWT)
			res, err := proxyClient.Do(req)
			if err == nil {
				res.Body.Close()
				if res.StatusCode == 200 {
					ok200.Add(1)
				} else if res.StatusCode == 409 {
					blocked409.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if ok200.Load() != 1 || blocked409.Load() != 4 || redeemCount.Load() != 1 {
		t.Fatalf("race seal failed: 200=%d 409=%d upstream_redeems=%d", ok200.Load(), blocked409.Load(), redeemCount.Load())
	}

	// ── Step E: Authenticated murk_retest Bypass Header ──
	rForge, _ := http.NewRequest("GET", proxyBaseURL+"/api/invoices/inv_200", nil)
	rForge.Header.Set("Authorization", "Bearer "+aliceJWT)
	rForge.Header.Set(BypassHeader, "run-1:deadbeef")
	resForge, _ := proxyClient.Do(rForge)
	resForge.Body.Close()
	if resForge.StatusCode != 404 {
		t.Fatalf("forged bypass header succeeded! status=%d", resForge.StatusCode)
	}
	rValid, _ := http.NewRequest("GET", proxyBaseURL+"/api/invoices/inv_200", nil)
	rValid.Header.Set("Authorization", "Bearer "+aliceJWT)
	rValid.Header.Set(BypassHeader, SignBypassTokenWithExpiry(bypassSecret, "retest-run-42", time.Now().Add(10*time.Minute)))
	resValid, _ := proxyClient.Do(rValid)
	resValid.Body.Close()
	if resValid.StatusCode != 200 || resValid.Header.Get("X-Murk-Seal-Bypassed") != "1" {
		t.Fatalf("valid HMAC bypass failed: status=%d hdr=%q", resValid.StatusCode, resValid.Header.Get("X-Murk-Seal-Bypassed"))
	}

	// ── Step F: Signed Retirement Order unloads seal cleanly + Audit Ledger verifies offline! ──
	ord := &RetirementOrder{SealID: "seal-idor", FindingID: "F-IDOR", VerifiedCommit: "3e7d0c4"}
	_ = SignRetirement(ord, opPriv)
	if err := proxy.Retire(ctx, ord); err != nil {
		t.Fatalf("Retire: %v", err)
	}
	rAfter, _ := http.NewRequest("GET", proxyBaseURL+"/api/invoices/inv_200", nil)
	rAfter.Header.Set("Authorization", "Bearer "+aliceJWT)
	resAfter, _ := proxyClient.Do(rAfter)
	resAfter.Body.Close()
	if resAfter.StatusCode != 200 {
		t.Fatalf("retired seal still active! status=%d", resAfter.StatusCode)
	}

	entries, err := VerifyLedger(ledgerPath, rtPub)
	if err != nil || entries < 10 {
		t.Fatalf("VerifyLedger failed: entries=%d err=%v", entries, err)
	}
	st := proxy.Stats()
	t.Logf("E2E (liveTCP=%v) PASS: reqs=%d shadow=%d blocked=%d mutated=%d bypassed=%d peak_fuel=%d ledger_entries=%d",
		liveTCP, st.Requests, st.ShadowHits, st.EnforceBlocks, st.Mutations, st.Bypassed, st.PeakFuel, entries)
}

func TestHermeticProxyAllFourVulnsOCIAndLifecycle(t *testing.T) {
	runEndToEndSuite(t, false)
}

func TestLiveTCPProxyAllFourVulnsOCIAndLifecycle(t *testing.T) {
	runEndToEndSuite(t, true)
}
