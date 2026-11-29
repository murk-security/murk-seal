package seal

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func signJWTCustom(t *testing.T, alg string, claims map[string]any, key any) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"` + alg + `","typ":"JWT"}`))
	cb, _ := json.Marshal(claims)
	pay := base64.RawURLEncoding.EncodeToString(cb)
	msg := []byte(hdr + "." + pay)
	var sig []byte
	switch alg {
	case "none":
		sig = nil
	case "RS256":
		sum := sha256.Sum256(msg)
		s, err := rsa.SignPKCS1v15(rand.Reader, key.(*rsa.PrivateKey), crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = s
	case "ES256":
		sum := sha256.Sum256(msg)
		r, s, err := ecdsa.Sign(rand.Reader, key.(*ecdsa.PrivateKey), sum[:])
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		r.FillBytes(buf[:32])
		s.FillBytes(buf[32:])
		sig = buf
	case "EdDSA":
		sig = ed25519.Sign(key.(ed25519.PrivateKey), msg)
	}
	return hdr + "." + pay + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestJWTMatrixRS256ES256EdDSAExpiryAndKeyConfusion(t *testing.T) {
	now := time.Now()
	validClaims := map[string]any{"sub": "u1", "ws_id": "ws_a", "exp": float64(now.Add(time.Hour).Unix())}
	expiredClaims := map[string]any{"sub": "u1", "ws_id": "ws_a", "exp": float64(now.Add(-2 * time.Minute).Unix())}
	futureNbf := map[string]any{"sub": "u1", "ws_id": "ws_a", "nbf": float64(now.Add(5 * time.Minute).Unix())}

	// RS256 via PEM round-trip
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&rsaPriv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	parsedPub, err := ParseJWTPublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParseJWTPublicKeyPEM RSA: %v", err)
	}
	jvRSA := JWTVerifier{PublicKey: parsedPub}
	tokRSA := signJWTCustom(t, "RS256", validClaims, rsaPriv)
	if c, ok := jvRSA.Verify(tokRSA, now); !ok || c["ws_id"] != "ws_a" {
		t.Fatalf("valid RS256 failed: ok=%v claims=%v", ok, c)
	}
	if _, ok := jvRSA.Verify(signJWTCustom(t, "RS256", expiredClaims, rsaPriv), now); ok {
		t.Fatal("expired RS256 unexpectedly verified")
	}
	if _, ok := jvRSA.Verify(signJWTCustom(t, "RS256", futureNbf, rsaPriv), now); ok {
		t.Fatal("future-nbf RS256 unexpectedly verified")
	}
	if _, ok := jvRSA.Verify(signJWTCustom(t, "none", validClaims, nil), now); ok {
		t.Fatal("alg:none unexpectedly verified")
	}
	// Classic RSA->HS256 key confusion attack MUST fail.
	confused := makeHS256JWT(pubPEM, validClaims)
	if _, ok := jvRSA.Verify(confused, now); ok {
		t.Fatal("RSA->HS256 key confusion attack succeeded!")
	}

	// ES256
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jvEC := JWTVerifier{PublicKey: &ecPriv.PublicKey}
	if c, ok := jvEC.Verify(signJWTCustom(t, "ES256", validClaims, ecPriv), now); !ok || c["ws_id"] != "ws_a" {
		t.Fatal("valid ES256 failed")
	}

	// EdDSA
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	jvEd := JWTVerifier{PublicKey: edPub}
	if c, ok := jvEd.Verify(signJWTCustom(t, "EdDSA", validClaims, edPriv), now); !ok || c["ws_id"] != "ws_a" {
		t.Fatal("valid EdDSA failed")
	}
	// Expired HS256 rejected
	if _, ok := (JWTVerifier{HS256Secret: []byte("sec")}).Verify(makeHS256JWT([]byte("sec"), expiredClaims), now); ok {
		t.Fatal("expired HS256 unexpectedly verified")
	}
}

func TestGzipOversizedAndUnsupportedEncodingFailClosed(t *testing.T) {
	ctx := context.Background()
	jwtSecret := []byte("sec-gzip")
	opPub, opPriv, _ := GenerateKeypair()

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/invoices/gzip-bob":
			// Hostile/misconfigured upstream ignores Accept-Encoding: identity and forces gzip!
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			_, _ = gw.Write([]byte(`{"id":"inv_2","workspaceId":"ws_bob","secret":"top"}`))
			_ = gw.Close()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(buf.Bytes())
		case "/api/invoices/gzip-alice":
			var buf bytes.Buffer
			gw := gzip.NewWriter(&buf)
			_, _ = gw.Write([]byte(`{"id":"inv_1","workspaceId":"ws_alice","ok":true}`))
			_ = gw.Close()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(buf.Bytes())
		case "/api/invoices/brotli":
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write([]byte("compressed-brotli-payload-ws_bob"))
		case "/api/invoices/oversized":
			// Response padding attack trying to exceed MaxBodyBytes (4096 here) to break JSON inspection.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"workspaceId":"ws_bob","pad":"` + strings.Repeat("A", 8192) + `"}`))
		}
	})

	lim := DefaultLimits()
	lim.MaxBodyBytes = 4096
	upURL, _ := url.Parse("http://target.internal")
	proxy, err := NewProxy(ctx, ProxyConfig{
		Upstream:       upURL,
		OperatorPubKey: opPub,
		JWTSecret:      jwtSecret,
		Limits:         lim,
		Transport:      handlerRoundTripper{h: upstream},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close(ctx)

	idorSrc := `
#[no_mangle]
pub extern "C" fn on_response() -> i32 {
    let mut c = [0u8; 64];
    let mut r = [0u8; 64];
    let Some(rv) = field(FIELD_RESP_JSON, b"workspaceId", &mut r) else { return 0; };
    let Some(cv) = field(FIELD_JWT_CLAIM, b"ws_id", &mut c) else { return block(404, b"noauth"); };
    if !bytes_eq(cv, rv) { return block(404, b"idor blocked"); }
    0
}`
	raw, err := CompileRust(idorSrc)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := BuildBundle(Manifest{
		ID: "seal-gzip", FindingID: "F-GZIP", Mode: "enforce", Tier: 2,
		Routes: []RouteRule{{Methods: []string{"GET"}, PathPrefix: "/api/invoices/"}},
		Limits: lim,
	}, raw, idorSrc, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = SignBundle(b, opPriv)
	if err := proxy.LoadBundle(ctx, b); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Transport: handlerRoundTripper{h: proxy}}
	aliceJWT := makeHS256JWT(jwtSecret, map[string]any{"ws_id": "ws_alice"})

	// 1. Gzipped Bob invoice MUST be decompressed, inspected, and blocked 404!
	req, _ := http.NewRequest("GET", "http://proxy.internal/api/invoices/gzip-bob", nil)
	req.Header.Set("Authorization", "Bearer "+aliceJWT)
	resp, _ := client.Do(req)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 404 || strings.Contains(string(body), "ws_bob") {
		t.Fatalf("gzip bypass succeeded! status=%d body=%s", resp.StatusCode, body)
	}

	// 2. Gzipped Alice invoice MUST pass cleanly (200, readable uncompressed JSON)!
	req2, _ := http.NewRequest("GET", "http://proxy.internal/api/invoices/gzip-alice", nil)
	req2.Header.Set("Authorization", "Bearer "+aliceJWT)
	resp2, _ := client.Do(req2)
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != 200 || !strings.Contains(string(body2), "ws_alice") {
		t.Fatalf("legit gzip response failed: status=%d body=%s", resp2.StatusCode, body2)
	}

	// 3. Unsupported Content-Encoding: br MUST fail closed (502, zero leaked bytes).
	req3, _ := http.NewRequest("GET", "http://proxy.internal/api/invoices/brotli", nil)
	req3.Header.Set("Authorization", "Bearer "+aliceJWT)
	resp3, _ := client.Do(req3)
	body3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if resp3.StatusCode != 502 || strings.Contains(string(body3), "ws_bob") {
		t.Fatalf("brotli bypass succeeded! status=%d body=%s", resp3.StatusCode, body3)
	}

	// 4. Oversized padded response MUST fail closed (502, zero leaked bytes).
	req4, _ := http.NewRequest("GET", "http://proxy.internal/api/invoices/oversized", nil)
	req4.Header.Set("Authorization", "Bearer "+aliceJWT)
	resp4, _ := client.Do(req4)
	body4, _ := io.ReadAll(resp4.Body)
	resp4.Body.Close()
	if resp4.StatusCode != 502 || strings.Contains(string(body4), "ws_bob") {
		t.Fatalf("oversized padding bypass succeeded! status=%d body=%s", resp4.StatusCode, body4)
	}
}

func TestVerifierFuzzAndHostileInputs(t *testing.T) {
	hostile := [][]byte{
		{},
		[]byte("\x00asm\x01\x00\x00\x00"),
		// Huge section size claiming 0x7fffffff bytes
		[]byte("\x00asm\x01\x00\x00\x00\x01\xff\xff\xff\xff\x07\x00"),
		// Unknown section ID 99
		[]byte("\x00asm\x01\x00\x00\x00\x63\x01\x00"),
		// Start section (8)
		[]byte("\x00asm\x01\x00\x00\x00\x08\x01\x00"),
		// Duplicate memory section
		[]byte("\x00asm\x01\x00\x00\x00\x05\x04\x01\x01\x01\x04\x05\x04\x01\x01\x01\x04"),
		// Out-of-order sections (Export 7 before Type 1)
		[]byte("\x00asm\x01\x00\x00\x00\x07\x01\x00\x01\x01\x00"),
		// br_table with 0xffffffff label count inside Code section (DoS probe)
		[]byte("\x00asm\x01\x00\x00\x00\x01\x05\x01\x60\x00\x01\x7f\x03\x02\x01\x00\x05\x04\x01\x01\x01\x04\x07\x0e\x01\x0aon_request\x00\x00\x0a\x0a\x01\x08\x00\x0e\xff\xff\xff\xff\x07\x0b"),
		// memory.grow (0x40) opcode probe
		[]byte("\x00asm\x01\x00\x00\x00\x01\x05\x01\x60\x00\x01\x7f\x03\x02\x01\x00\x05\x04\x01\x01\x01\x04\x07\x0e\x01\x0aon_request\x00\x00\x0a\x08\x01\x06\x00\x41\x01\x40\x00\x0b"),
	}
	for i, h := range hostile {
		if _, _, err := VerifyAndMeter(h, DefaultLimits()); err == nil {
			t.Fatalf("hostile input #%d unexpectedly passed VerifyAndMeter", i)
		}
	}

	// Mutate a real compiled guard + pure random inputs across 1500 iterations: must never panic or hang.
	validRaw, err := CompileRust(`#[no_mangle] pub extern "C" fn on_request() -> i32 { 0 }`)
	if err != nil {
		t.Fatal(err)
	}
	rng := mrand.New(mrand.NewPCG(42, 99))
	start := time.Now()
	for i := 0; i < 1500; i++ {
		var cand []byte
		if i%2 == 0 {
			cand = append([]byte(nil), validRaw...)
			pos := rng.IntN(len(cand))
			cand[pos] ^= byte(rng.IntN(255) + 1)
			if rng.IntN(4) == 0 && len(cand) > 10 {
				cand = cand[:rng.IntN(len(cand))]
			}
		} else {
			n := rng.IntN(128) + 8
			cand = make([]byte, n)
			copy(cand, "\x00asm\x01\x00\x00\x00")
			for j := 8; j < n; j++ {
				cand[j] = byte(rng.IntN(256))
			}
		}
		_, _, _ = VerifyAndMeter(cand, DefaultLimits())
	}
	t.Logf("1500 hostile/fuzzed wasm verifications completed cleanly in %v", time.Since(start))
}

func TestArrayIDORResponsePIIScrubFormSSRFAndOCIBearerChallenge(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	// 1. List-endpoint array IDOR ([*].workspaceId) + Response PII scrubbing (passwordHash)
	guardSrc := `
#[no_mangle]
pub extern "C" fn on_response() -> i32 {
    strip_key(PHASE_RESP, b"passwordHash");
    strip_key(PHASE_RESP, b"[*].passwordHash");
    let mut caller = [0u8; 64];
    let mut owners = [0u8; 512];
    let Some(raw) = field(FIELD_RESP_JSON, b"[*].workspaceId", &mut owners) else { return 0; };
    let Some(c) = field(FIELD_JWT_CLAIM, b"ws_id", &mut caller) else { return block(404, b"unauth"); };
    let mut start = 0;
    let mut i = 0;
    while i <= raw.len() {
        if i == raw.len() || raw[i] == b'\n' {
            if i > start && !bytes_eq(c, &raw[start..i]) {
                return block(404, b"array cross-tenant leak blocked");
            }
            start = i + 1;
        }
        i += 1;
    }
    0
}
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    let mut u = [0u8; 512];
    if let Some(val) = field(FIELD_REQ_FORM, b"callback", &mut u) {
        if (url_risk(val) & URL_ANY_SSRF) != 0 {
            return block(403, b"form ssrf blocked");
        }
    }
    0
}`
	raw, err := CompileRust(guardSrc)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	cs, err := eng.Compile(ctx, raw, DefaultLimits())
	if err != nil {
		t.Fatalf("eng.Compile: %v", err)
	}
	defer cs.Close(ctx)

	// Array with 1 leaked foreign item -> blocked 404!
	ecMix := &ExecContext{
		JWTClaims:  map[string]any{"ws_id": "ws_a"},
		RespStatus: 200,
		RespBody:   []byte(`[{"id":1,"workspaceId":"ws_a"},{"id":2,"workspaceId":"ws_b","passwordHash":"$2a$..."}]`),
	}
	if _, err := cs.Eval(ctx, HookResponse, ecMix); err != nil || !ecMix.Denied || ecMix.DenyStatus != 404 {
		t.Fatalf("array IDOR leak not blocked: err=%v denied=%v", err, ecMix.Denied)
	}
	// Array with all own items + passwordHash -> allowed AND passwordHash scrubbed!
	ecOwn := &ExecContext{
		JWTClaims:  map[string]any{"ws_id": "ws_a"},
		RespStatus: 200,
		RespBody:   []byte(`[{"id":1,"workspaceId":"ws_a","passwordHash":"secret1"},{"id":2,"workspaceId":"ws_a","passwordHash":"secret2"}]`),
	}
	if _, err := cs.Eval(ctx, HookResponse, ecOwn); err != nil || ecOwn.Denied {
		t.Fatalf("own array blocked unexpectedly: err=%v denied=%v", err, ecOwn.Denied)
	}
	if strings.Contains(string(ecOwn.RespBody), "secret") || !ecOwn.RespBodyMutated {
		t.Fatalf("passwordHash not scrubbed from response array: %s", ecOwn.RespBody)
	}
	// Form-urlencoded SSRF blocked!
	ecForm := &ExecContext{Method: "POST", ReqBody: []byte("callback=http%3A%2F%2F169.254.169.254%2Flatest")}
	if _, err := cs.Eval(ctx, HookRequest, ecForm); err != nil || !ecForm.Denied || ecForm.DenyStatus != 403 {
		t.Fatalf("form SSRF not blocked: err=%v denied=%v", err, ecForm.Denied)
	}

	// 2. OCI 401 WWW-Authenticate Bearer token-exchange challenge test!
	baseOCI := newInMemoryOCIHandler()
	authOCI := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "exchanged-tok"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer exchanged-tok" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="http://reg.internal/token",service="reg",scope="repository:acme/s:pull,push"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		baseOCI.ServeHTTP(w, r)
	})
	cli := &http.Client{Transport: handlerRoundTripper{h: authOCI}}
	b, _, _ := BuildBundle(Manifest{ID: "seal-oci-auth", FindingID: "F-OCI", Mode: "shadow"}, raw, guardSrc, nil)
	if _, err := OCIPushWithClient(ctx, cli, "http://reg.internal", "acme/s", "v1", "init-tok", b); err != nil {
		t.Fatalf("OCI bearer challenge push failed: %v", err)
	}
	pulled, err := OCIPullWithClient(ctx, cli, "http://reg.internal", "acme/s", "v1", "init-tok")
	if err != nil || pulled.Manifest.ID != "seal-oci-auth" {
		t.Fatalf("OCI bearer challenge pull failed: err=%v pulled=%v", err, pulled)
	}
}

func TestConcurrentMultiTenantStressAndHotReloadAntiResurrection(t *testing.T) {
	ctx := context.Background()
	jwtSecret := []byte("stress-jwt-secret")
	opPub, opPriv, _ := GenerateKeypair()

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(CanonicalPath(r.URL.Path), "/api/invoices/")
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":%q,"workspaceId":%q}`, id, "ws_"+id)
	})

	upURL, _ := url.Parse("http://target.internal")
	proxy, err := NewProxy(ctx, ProxyConfig{
		Upstream:       upURL,
		OperatorPubKey: opPub,
		JWTSecret:      jwtSecret,
		Transport:      handlerRoundTripper{h: upstream},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close(ctx)

	idorSrc := `
#[no_mangle]
pub extern "C" fn on_response() -> i32 {
    let mut c = [0u8; 64];
    let mut r = [0u8; 64];
    let Some(rv) = field(FIELD_RESP_JSON, b"workspaceId", &mut r) else { return 0; };
    let Some(cv) = field(FIELD_JWT_CLAIM, b"ws_id", &mut c) else { return block(404, b"unauth"); };
    if !bytes_eq(cv, rv) { return block(404, b"denied"); }
    0
}`
	raw, _ := CompileRust(idorSrc)
	makeBundle := func(id string) *Bundle {
		b, _, _ := BuildBundle(Manifest{
			ID: id, FindingID: id, Mode: "enforce", Tier: 2,
			Routes: []RouteRule{{Methods: []string{"GET"}, PathPrefix: "/api/invoices/"}},
		}, raw, idorSrc, nil)
		_ = SignBundle(b, opPriv)
		return b
	}
	if err := proxy.LoadBundle(ctx, makeBundle("seal-idor-stress")); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Transport: handlerRoundTripper{h: proxy}}
	var wg sync.WaitGroup
	var leaks, ownFails atomic.Int32
	doneReload := make(chan struct{})

	// Concurrent hot-reload goroutine continuously swapping the compiled seal under load!
	go func() {
		defer close(doneReload)
		for i := 0; i < 8; i++ {
			_ = proxy.LoadBundle(ctx, makeBundle("seal-idor-stress"))
			time.Sleep(5 * time.Millisecond)
		}
	}()

	// 200 concurrent requests across 10 tenants (100 own-tenant, 100 cross-tenant).
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tenant := i % 10
			target := tenant
			if i%2 == 1 {
				target = (tenant + 1) % 10 // cross-tenant attack!
			}
			tok := makeHS256JWT(jwtSecret, map[string]any{"ws_id": fmt.Sprintf("ws_%d", tenant)})
			req, _ := http.NewRequest("GET", fmt.Sprintf("http://proxy.internal/api/invoices/%d", target), nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := client.Do(req)
			if err != nil {
				ownFails.Add(1)
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if target != tenant {
				if resp.StatusCode != 404 || strings.Contains(string(body), fmt.Sprintf("ws_%d", target)) {
					leaks.Add(1)
				}
			} else {
				if resp.StatusCode != 200 || !strings.Contains(string(body), fmt.Sprintf("ws_%d", tenant)) {
					ownFails.Add(1)
				}
			}
		}(i)
	}
	wg.Wait()
	<-doneReload

	if leaks.Load() != 0 || ownFails.Load() != 0 {
		t.Fatalf("concurrency stress failed: leaks=%d ownFails=%d", leaks.Load(), ownFails.Load())
	}

	// Anti-resurrection: once retired, reloading the same seal ID MUST be refused.
	ord := &RetirementOrder{SealID: "seal-idor-stress", FindingID: "seal-idor-stress"}
	_ = SignRetirement(ord, opPriv)
	if err := proxy.Retire(ctx, ord); err != nil {
		t.Fatal(err)
	}
	if err := proxy.LoadBundle(ctx, makeBundle("seal-idor-stress")); err == nil || !strings.Contains(err.Error(), "already retired") {
		t.Fatalf("retired seal was resurrected! err=%v", err)
	}
	t.Logf("200-way concurrent multi-tenant + hot-reload stress: 0 leaks, 0 own-tenant fails, anti-resurrection verified!")
}

func TestJSON64BitPreservationAndDuplicateKeys(t *testing.T) {
	// 1. 64-bit Snowflake ID (> 2^53 = 9007199254740992) must NOT be corrupted by float64!
	in := []byte(`{"id":9007199254740993,"name":"alice","role":"admin"}`)
	out, changed := StripJSONKey(in, "role")
	if !changed || strings.Contains(string(out), "admin") || !strings.Contains(string(out), "9007199254740993") {
		t.Fatalf("64-bit Snowflake ID corrupted or role not stripped: %s", out)
	}
	if v, ok := QueryJSON(in, "id"); !ok || v != "9007199254740993" {
		t.Fatalf("QueryJSON corrupted 64-bit ID: ok=%v got=%q", ok, v)
	}

	// 2. Duplicate JSON keys: QueryJSON returns ALL values so first-key-wins vs last-key-wins smuggling fails!
	dupSSRF := []byte(`{"url":"http://169.254.169.254/latest/meta-data/","url":"https://hooks.stripe.com/ok"}`)
	vals, ok := QueryJSON(dupSSRF, "url")
	if !ok || !strings.Contains(vals, "169.254.169.254") || !strings.Contains(vals, "stripe.com") {
		t.Fatalf("duplicate key values not preserved: ok=%v vals=%q", ok, vals)
	}
	// Passing the combined duplicate-key string into ClassifyURL MUST trigger URLInvalid (inside URL_ANY_SSRF)!
	if ClassifyURL(vals) == 0 {
		t.Fatalf("duplicate-key SSRF payload escaped ClassifyURL: %q", vals)
	}

	dupIDOR := []byte(`{"workspaceId":"ws_bob","workspaceId":"ws_alice"}`)
	if v, ok := QueryJSON(dupIDOR, "workspaceId"); !ok || v == "ws_alice" {
		t.Fatalf("duplicate-key IDOR collapsed to ws_alice: ok=%v v=%q", ok, v)
	}

	// Duplicate keys stripped completely by StripJSONKey while preserving 64-bit IDs.
	dupMA := []byte(`{"id":9007199254740995,"role":"admin","role":"user"}`)
	cleaned, ch := StripJSONKey(dupMA, "role")
	if !ch || strings.Contains(string(cleaned), "role") || !strings.Contains(string(cleaned), "9007199254740995") {
		t.Fatalf("duplicate key strip failed: %s", cleaned)
	}
}

func TestCompileRejectsHostFileAndEnvReads(t *testing.T) {
	badSources := []string{
		`#[no_mangle] pub extern "C" fn on_request() -> i32 { let _ = include_bytes!("/etc/passwd"); 0 }`,
		`#[no_mangle] pub extern "C" fn on_request() -> i32 { let _ = include_str!("/etc/hosts"); 0 }`,
		`#[no_mangle] pub extern "C" fn on_request() -> i32 { let _ = env!("PATH"); 0 }`,
		`#[no_mangle] pub extern "C" fn on_request() -> i32 { let _ = option_env!("HOME"); 0 }`,
		`#[path = "/etc/passwd"] mod x; #[no_mangle] pub extern "C" fn on_request() -> i32 { 0 }`,
	}
	for i, src := range badSources {
		if _, err := CompileRust(src); err == nil || !strings.Contains(err.Error(), "forbidden compile-time") {
			t.Fatalf("hostile compile source #%d unexpectedly accepted: err=%v", i, err)
		}
	}
}

func TestShadowModeNoLeakNo413AndRespMutateLogged(t *testing.T) {
	ctx := context.Background()
	opPub, opPriv, _ := GenerateKeypair()
	rtPub, rtPriv, _ := GenerateKeypair()
	lpath := t.TempDir() + "/shadow.jsonl"
	ledger, err := OpenLedger(lpath, rtPriv)
	if err != nil {
		t.Fatal(err)
	}

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/upload":
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w, "received=%d", len(b))
		case "/api/users/me":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"email":"a@b.co","passwordHash":"secret123"}`))
		}
	})

	lim := DefaultLimits()
	lim.MaxBodyBytes = 1024
	upURL, _ := url.Parse("http://target.internal")
	proxy, err := NewProxy(ctx, ProxyConfig{
		Upstream:       upURL,
		OperatorPubKey: opPub,
		Ledger:         ledger,
		Limits:         lim,
		Transport:      handlerRoundTripper{h: upstream},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close(ctx)

	// Load two SHADOW seals: request guard on /api/upload and response-mutating PII guard on /api/users/me.
	reqSrc := `#[no_mangle] pub extern "C" fn on_request() -> i32 { strip_key(PHASE_REQ, b"role"); 0 }`
	reqRaw, _ := CompileRust(reqSrc)
	bReq, _, _ := BuildBundle(Manifest{
		ID: "seal-shadow-up", FindingID: "F-UP", Mode: "shadow", Tier: 1,
		Routes: []RouteRule{{Methods: []string{"POST"}, PathPrefix: "/api/upload"}}, Limits: lim,
	}, reqRaw, reqSrc, nil)
	_ = SignBundle(bReq, opPriv)
	_ = proxy.LoadBundle(ctx, bReq)

	piiSrc := `#[no_mangle] pub extern "C" fn on_response() -> i32 { strip_key(PHASE_RESP, b"passwordHash"); 0 }`
	piiRaw, _ := CompileRust(piiSrc)
	bPii, _, _ := BuildBundle(Manifest{
		ID: "seal-shadow-pii", FindingID: "F-PII", Mode: "shadow", Tier: 2,
		Routes: []RouteRule{{Methods: []string{"GET"}, PathPrefix: "/api/users/"}}, Limits: lim,
	}, piiRaw, piiSrc, nil)
	_ = SignBundle(bPii, opPriv)
	_ = proxy.LoadBundle(ctx, bPii)

	client := &http.Client{Transport: handlerRoundTripper{h: proxy}}

	// 1. Oversized (> 1024B) request body on shadow-only route MUST NOT return 413 — full body arrives upstream!
	bigPayload := strings.Repeat("Z", 3000)
	respBig, err := client.Post("http://proxy.internal/api/upload", "text/plain", strings.NewReader(bigPayload))
	if err != nil {
		t.Fatal(err)
	}
	bodyBig, _ := io.ReadAll(respBig.Body)
	respBig.Body.Close()
	if respBig.StatusCode != 200 || string(bodyBig) != "received=3000" {
		t.Fatalf("shadow mode broke oversized upload: st=%d body=%q", respBig.StatusCode, bodyBig)
	}

	// 2. Response mutation in shadow mode: original response passed untouched, NO X-Murk-Seal-Shadow header leaked, AND logged to ledger!
	respPii, err := client.Get("http://proxy.internal/api/users/me")
	if err != nil {
		t.Fatal(err)
	}
	bodyPii, _ := io.ReadAll(respPii.Body)
	respPii.Body.Close()
	if respPii.StatusCode != 200 || !strings.Contains(string(bodyPii), "secret123") {
		t.Fatalf("shadow response altered body: st=%d body=%s", respPii.StatusCode, bodyPii)
	}
	if respPii.Header.Get("X-Murk-Seal-Shadow") != "" {
		t.Fatalf("shadow header leaked to external client: %q", respPii.Header.Get("X-Murk-Seal-Shadow"))
	}
	if proxy.Stats().ShadowHits != 1 {
		t.Fatalf("expected 1 shadow hit, got %d", proxy.Stats().ShadowHits)
	}
	n, err := VerifyLedger(lpath, rtPub)
	if err != nil || n < 4 { // 2 loads + 1 shadow_skip + 1 shadow_hit (resp-mutate)
		t.Fatalf("ledger verification failed or missing resp-mutate shadow_hit: n=%d err=%v", n, err)
	}
}

func TestJWKSRotationCustomCookiesAndExpandedSSRF(t *testing.T) {
	// 1. Expanded SSRF classification: CGNAT/Alibaba IMDS, Oracle, NAT64, 0.0.0.0/8.
	ssrfMore := []string{
		"http://100.100.100.200/latest/meta-data/", // Alibaba Cloud IMDS (CGNAT 100.64.0.0/10)
		"http://100.64.0.1/internal",               // Tailscale / CGNAT
		"http://[64:ff9b::169.254.169.254]/",       // NAT64 wrapping AWS/Oracle IMDS
		"http://[64:ff9b::127.0.0.1]/admin",        // NAT64 wrapping loopback
		"http://[fd00:ec2::254]/latest/meta-data/", // AWS IPv6 IMDS
		"http://0.1.2.3/",                          // RFC 1122 0.0.0.0/8
		"http://metadata.oraclecloud.com/opc/v2/",
		"http://metadata.tencentyun.com/latest/",
	}
	for _, u := range ssrfMore {
		if ClassifyURL(u) == 0 {
			t.Errorf("ClassifyURL(%q) = 0, expected SSRF flag", u)
		}
	}

	// 2. Live JWKS key rotation (RS256 kid-1 -> rotates to EdDSA kid-2) + custom cookie "__session" (Clerk style).
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	var rotated atomic.Bool

	jwksHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keys := []map[string]string{{
			"kty": "RSA", "kid": "k1", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(rsaPriv.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPriv.E)).Bytes()),
		}}
		if rotated.Load() {
			keys = append(keys, map[string]string{
				"kty": "OKP", "crv": "Ed25519", "kid": "k2", "use": "sig",
				"x": base64.RawURLEncoding.EncodeToString(edPub),
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	})

	jwks := NewJWKSCache("http://jwks.internal/.well-known/jwks.json", &http.Client{Transport: handlerRoundTripper{h: jwksHandler}})
	jwks.minRefreshWait = 0 // allow immediate rotation refresh in test

	signWithKid := func(alg, kid string, claims map[string]any, key any) string {
		hdr := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"alg":%q,"kid":%q,"typ":"JWT"}`, alg, kid)))
		cb, _ := json.Marshal(claims)
		pay := base64.RawURLEncoding.EncodeToString(cb)
		msg := []byte(hdr + "." + pay)
		var sig []byte
		if alg == "RS256" {
			sum := sha256.Sum256(msg)
			sig, _ = rsa.SignPKCS1v15(rand.Reader, key.(*rsa.PrivateKey), crypto.SHA256, sum[:])
		} else {
			sig = ed25519.Sign(key.(ed25519.PrivateKey), msg)
		}
		return hdr + "." + pay + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	ctx := context.Background()
	opPub, opPriv, _ := GenerateKeypair()
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"inv_1","workspaceId":"ws_alice"}`))
	})
	upURL, _ := url.Parse("http://target.internal")
	proxy, err := NewProxy(ctx, ProxyConfig{
		Upstream:       upURL,
		OperatorPubKey: opPub,
		JWTKeyFunc:     jwks.Resolve,
		JWTCookieNames: []string{"__session"},
		Transport:      handlerRoundTripper{h: upstream},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close(ctx)

	idorSrc := `#[no_mangle] pub extern "C" fn on_response() -> i32 {
		let mut c = [0u8; 64]; let mut r = [0u8; 64];
		let Some(rv) = field(FIELD_RESP_JSON, b"workspaceId", &mut r) else { return 0; };
		let Some(cv) = field(FIELD_JWT_CLAIM, b"ws_id", &mut c) else { return block(404, b"unauth"); };
		if !bytes_eq(cv, rv) { return block(404, b"denied"); }
		0
	}`
	raw, _ := CompileRust(idorSrc)
	b, _, _ := BuildBundle(Manifest{
		ID: "seal-jwks", FindingID: "F-JWKS", Mode: "enforce", Tier: 2,
		Routes: []RouteRule{{Methods: []string{"GET"}, PathPrefix: "/api/"}},
	}, raw, idorSrc, nil)
	_ = SignBundle(b, opPriv)
	_ = proxy.LoadBundle(ctx, b)

	cli := &http.Client{Transport: handlerRoundTripper{h: proxy}}
	exp := float64(time.Now().Add(time.Hour).Unix())

	// Token signed by RS256 k1 inside Clerk's __session cookie -> verified & allowed!
	tok1 := signWithKid("RS256", "k1", map[string]any{"ws_id": "ws_alice", "exp": exp}, rsaPriv)
	r1, _ := http.NewRequest("GET", "http://proxy.internal/api/inv", nil)
	r1.AddCookie(&http.Cookie{Name: "__session", Value: tok1})
	res1, _ := cli.Do(r1)
	res1.Body.Close()
	if res1.StatusCode != 200 {
		t.Fatalf("JWKS k1 via __session cookie failed: %d", res1.StatusCode)
	}

	// Rotate JWKS to add EdDSA k2 -> unknown kid triggers automatic refresh & succeeds!
	rotated.Store(true)
	tok2 := signWithKid("EdDSA", "k2", map[string]any{"ws_id": "ws_alice", "exp": exp}, edPriv)
	r2, _ := http.NewRequest("GET", "http://proxy.internal/api/inv", nil)
	r2.Header.Set("Authorization", "Bearer "+tok2)
	res2, _ := cli.Do(r2)
	res2.Body.Close()
	if res2.StatusCode != 200 {
		t.Fatalf("JWKS rotated k2 EdDSA failed: %d", res2.StatusCode)
	}

	// Wrong tenant signed by valid k2 -> blocked 404!
	tokBob := signWithKid("EdDSA", "k2", map[string]any{"ws_id": "ws_bob", "exp": exp}, edPriv)
	r3, _ := http.NewRequest("GET", "http://proxy.internal/api/inv", nil)
	r3.Header.Set("Authorization", "Bearer "+tokBob)
	res3, _ := cli.Do(r3)
	res3.Body.Close()
	if res3.StatusCode != 404 {
		t.Fatalf("JWKS cross-tenant was not blocked: %d", res3.StatusCode)
	}
}

func TestUnguardedSSEStreamingPassthrough(t *testing.T) {
	ctx := context.Background()
	opPub, _, _ := GenerateKeypair()

	// Upstream streams 3 SSE events separated by delays; ReverseProxy FlushInterval=-1 must flush live!
	sseUpstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl, _ := w.(http.Flusher)
		for i := 1; i <= 3; i++ {
			_, _ = fmt.Fprintf(w, "data: event-%d\n\n", i)
			if fl != nil {
				fl.Flush()
			}
		}
	})
	upURL, _ := url.Parse("http://target.internal")
	proxy, err := NewProxy(ctx, ProxyConfig{
		Upstream:       upURL,
		OperatorPubKey: opPub,
		Transport:      handlerRoundTripper{h: sseUpstream},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close(ctx)

	cli := &http.Client{Transport: handlerRoundTripper{h: proxy}}
	resp, err := cli.Get("http://proxy.internal/events")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" || !strings.Contains(string(body), "data: event-3") {
		t.Fatalf("SSE passthrough failed: st=%d ct=%q body=%q", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
}

func TestLiveTCPUpgradeWebSocketAndIncrementalSSE(t *testing.T) {
	ctx := context.Background()
	opPub, _, _ := GenerateKeypair()

	// Real TCP upstream supporting HTTP 101 Switching Protocols (WebSocket-style bidirectional pipe) and live SSE.
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", 500)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = rw.Flush()
			line, err := rw.ReadString('\n')
			if err == nil {
				_, _ = rw.WriteString("echo:" + line)
				_ = rw.Flush()
			}
			return
		}
		if r.URL.Path == "/sse" {
			w.Header().Set("Content-Type", "text/event-stream")
			fl := w.(http.Flusher)
			_, _ = w.Write([]byte("data: first\n\n"))
			fl.Flush()
			time.Sleep(150 * time.Millisecond)
			_, _ = w.Write([]byte("data: second\n\n"))
			fl.Flush()
			return
		}
		w.WriteHeader(200)
	}))
	defer upSrv.Close()

	upURL, _ := url.Parse(upSrv.URL)
	proxy, err := NewProxy(ctx, ProxyConfig{Upstream: upURL, OperatorPubKey: opPub})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close(ctx)
	proxySrv := httptest.NewServer(proxy)
	defer proxySrv.Close()

	// 1. Live WebSocket-style 101 Switching Protocols bidirectional echo through ReverseProxy!
	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(proxySrv.URL, "http://"), 2*time.Second)
	if err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("loopback TCP blocked by sandbox: %v", err)
		}
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte("GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"))
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected HTTP 101 Switching Protocols, got %q err=%v", statusLine, err)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("reading 101 headers: %v", err)
		}
		if l == "\r\n" {
			break
		}
	}
	_, _ = conn.Write([]byte("ping-over-upgraded-socket\n"))
	reply, err := br.ReadString('\n')
	if err != nil || reply != "echo:ping-over-upgraded-socket\n" {
		t.Fatalf("upgraded bidirectional echo failed: got %q err=%v", reply, err)
	}

	// 2. Live SSE chunk #1 arrives immediately BEFORE the 150ms sleep for chunk #2!
	t0 := time.Now()
	resp, err := http.Get(proxySrv.URL + "/sse")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sseReader := bufio.NewReader(resp.Body)
	firstLine, err := sseReader.ReadString('\n')
	firstLatency := time.Since(t0)
	if err != nil || firstLine != "data: first\n" {
		t.Fatalf("SSE first chunk failed: %q err=%v", firstLine, err)
	}
	if firstLatency >= 120*time.Millisecond {
		t.Fatalf("SSE first chunk was buffered instead of flushed immediately (%v)", firstLatency)
	}
	t.Logf("Live 101 Upgrade echo PASS + SSE chunk #1 flushed in %v (before 150ms chunk #2)!", firstLatency)
}

