package seal

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLiveEngineExecutesGuardsAndTrapsInfiniteLoops(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close(ctx)

	// 1. Live Cross-Tenant IDOR Guard (blocks mismatched workspaceId, allows matching).
	idorSrc := `
#[no_mangle]
pub extern "C" fn on_response() -> i32 {
    let mut caller = [0u8; 64];
    let mut owner = [0u8; 128];
    let Some(r) = field(FIELD_RESP_JSON, b"workspaceId", &mut owner) else { return 0; };
    let Some(c) = field(FIELD_JWT_CLAIM, b"ws_id", &mut caller) else {
        return block(404, b"missing tenant claim");
    };
    if !bytes_eq(c, r) {
        return block(404, b"cross-tenant invoice blocked");
    }
    0
}
`
	raw, err := CompileRust(idorSrc)
	if err != nil {
		t.Fatalf("compile IDOR: %v", err)
	}
	cs, err := eng.Compile(ctx, raw, DefaultLimits())
	if err != nil {
		t.Fatalf("eng.Compile IDOR: %v", err)
	}
	defer cs.Close(ctx)

	// Cross-tenant attack -> denied 404.
	atk := &ExecContext{
		Method: "GET", RawPath: "/api/invoices/inv_99", NormPath: "/api/invoices/inv_99",
		JWTClaims: map[string]any{"ws_id": "ws_attacker"},
		RespStatus: 200, RespBody: []byte(`{"id":"inv_99","workspaceId":"ws_victim","amount":9900}`),
	}
	res, err := cs.Eval(ctx, HookResponse, atk)
	if err != nil {
		t.Fatalf("Eval attack: %v", err)
	}
	if !atk.Denied || atk.DenyStatus != 404 {
		t.Fatalf("expected 404 deny, got denied=%v status=%d", atk.Denied, atk.DenyStatus)
	}
	t.Logf("IDOR attack blocked in %v, fuel=%d/%d", res.Duration, res.FuelUsed, DefaultLimits().MaxFuel)

	// Controlled negative: victim reading own invoice -> allowed untouched.
	okCtx := &ExecContext{
		Method: "GET", RawPath: "/api/invoices/inv_99", NormPath: "/api/invoices/inv_99",
		JWTClaims: map[string]any{"ws_id": "ws_victim"},
		RespStatus: 200, RespBody: []byte(`{"id":"inv_99","workspaceId":"ws_victim","amount":9900}`),
	}
	res2, err := cs.Eval(ctx, HookResponse, okCtx)
	if err != nil || okCtx.Denied {
		t.Fatalf("legitimate request should pass: err=%v denied=%v", err, okCtx.Denied)
	}
	t.Logf("IDOR legitimate allowed in %v, fuel=%d", res2.Duration, res2.FuelUsed)

	// 2. Infinite loop guard MUST trap deterministically on fuel exhaustion in < 5ms!
	loopSrc := `
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    let mut x: i32 = 1;
    loop {
        x = x.wrapping_add(1);
        core::hint::black_box(x);
    }
}
`
	loopRaw, err := CompileRust(loopSrc)
	if err != nil {
		t.Fatalf("compile loop: %v", err)
	}
	loopLim := DefaultLimits()
	loopLim.MaxFuel = 2000
	loopCS, err := eng.Compile(ctx, loopRaw, loopLim)
	if err != nil {
		t.Fatalf("eng.Compile loop: %v", err)
	}
	defer loopCS.Close(ctx)
	lres, lerr := loopCS.Eval(ctx, HookRequest, &ExecContext{Method: "GET", RawPath: "/", NormPath: "/"})
	if lerr == nil || !lres.FuelExhausted {
		t.Fatalf("expected fuel exhaustion trap, got err=%v exhausted=%v", lerr, lres.FuelExhausted)
	}
	t.Logf("Infinite loop trapped deterministically in %v (fuel=%d)", lres.Duration, lres.FuelUsed)

	// 3. Infinite recursion guard MUST also trap on fuel exhaustion!
	recSrc := `
#[inline(never)]
fn spin(n: i32) -> i32 {
    core::hint::black_box(n);
    spin(n.wrapping_add(1))
}
#[no_mangle]
pub extern "C" fn on_request() -> i32 { spin(1) }
`
	recRaw, err := CompileRust(recSrc)
	if err != nil {
		t.Fatalf("compile rec: %v", err)
	}
	recCS, err := eng.Compile(ctx, recRaw, loopLim)
	if err != nil {
		t.Fatalf("eng.Compile rec: %v", err)
	}
	defer recCS.Close(ctx)
	rres, rerr := recCS.Eval(ctx, HookRequest, &ExecContext{Method: "GET", RawPath: "/", NormPath: "/"})
	if rerr == nil || !rres.FuelExhausted {
		t.Fatalf("expected recursion fuel exhaustion trap, got err=%v exhausted=%v", rerr, rres.FuelExhausted)
	}
	t.Logf("Infinite recursion trapped deterministically in %v (fuel=%d)", rres.Duration, rres.FuelUsed)
}

func TestBundleSigningAndLedgerTamperDetection(t *testing.T) {
	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	otherPub, _, _ := GenerateKeypair()

	raw, err := CompileRust(`#[no_mangle] pub extern "C" fn on_request() -> i32 { 0 }`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	b, _, err := BuildBundle(Manifest{
		ID: "seal-F-1", FindingID: "F-1", Title: "test", Tier: 1, Mode: "enforce",
		Routes: []RouteRule{{Methods: []string{"GET"}, PathPrefix: "/api/"}},
	}, raw, `#[no_mangle] pub extern "C" fn on_request() -> i32 { 0 }`, &ProofReceipt{ExploitBlocked: true})
	if err != nil {
		t.Fatalf("BuildBundle: %v", err)
	}

	// Unsigned bundle must fail.
	if _, _, err := VerifyBundle(b, pub, time.Now()); err == nil {
		t.Fatal("unsigned bundle unexpectedly verified")
	}

	// Sign with customer key -> verifies cleanly.
	if err := SignBundle(b, priv); err != nil {
		t.Fatalf("SignBundle: %v", err)
	}
	if _, _, err := VerifyBundle(b, pub, time.Now()); err != nil {
		t.Fatalf("signed bundle failed verification: %v", err)
	}

	// Wrong public key -> must fail.
	if _, _, err := VerifyBundle(b, otherPub, time.Now()); err == nil {
		t.Fatal("wrong public key unexpectedly verified bundle")
	}

	// Expired bundle -> must fail.
	if _, _, err := VerifyBundle(b, pub, b.Manifest.ExpiresAt.Add(time.Second)); err == nil {
		t.Fatal("expired bundle unexpectedly verified")
	}

	// Tampered mode (shadow -> enforce without re-signing) -> must fail.
	b.Manifest.Mode = "shadow"
	if _, _, err := VerifyBundle(b, pub, time.Now()); err == nil {
		t.Fatal("tampered mode unexpectedly verified")
	}
	b.Manifest.Mode = "enforce"

	// Signed retirement order.
	ord := &RetirementOrder{SealID: "seal-F-1", FindingID: "F-1", VerifiedCommit: "3e7d0c4"}
	if err := SignRetirement(ord, priv); err != nil {
		t.Fatalf("SignRetirement: %v", err)
	}
	if err := VerifyRetirement(ord, pub); err != nil {
		t.Fatalf("VerifyRetirement: %v", err)
	}
	ord.SealID = "seal-F-2"
	if err := VerifyRetirement(ord, pub); err == nil {
		t.Fatal("tampered retirement unexpectedly verified")
	}

	// Tamper-evident hash-chained ledger.
	lpath := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := OpenLedger(lpath, priv)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	_, _ = l.Append("load", "seal-F-1", "F-1", b.Manifest.WasmSHA256, "enforce")
	_, _ = l.Append("enforce_block", "seal-F-1", "F-1", b.Manifest.WasmSHA256, "404 cross-tenant")
	_, _ = l.Append("retire", "seal-F-1", "F-1", b.Manifest.WasmSHA256, "commit 3e7d0c4")

	n, err := VerifyLedger(lpath, pub)
	if err != nil || n != 3 {
		t.Fatalf("VerifyLedger valid: n=%d err=%v", n, err)
	}

	// Tamper one character in entry 2 -> VerifyLedger MUST catch it!
	data, _ := os.ReadFile(lpath)
	tampered := strings.Replace(string(data), "404 cross-tenant", "200 ok-tampered!", 1)
	_ = os.WriteFile(lpath, []byte(tampered), 0o600)
	if _, err := VerifyLedger(lpath, pub); err == nil {
		t.Fatal("tampered ledger unexpectedly passed verification")
	}
}

func TestMassAssignmentAndLeaseRaceInEngine(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close(ctx)

	guard := `
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    strip_key(PHASE_REQ, b"role");
    strip_key(PHASE_REQ, b"isAdmin");
    let mut sub = [0u8; 64];
    if let Some(u) = field(FIELD_JWT_CLAIM, b"sub", &mut sub) {
        if !acquire_lease(u, 500) {
            return block(409, b"concurrent mutation blocked");
        }
    }
    0
}
`
	raw, err := CompileRust(guard)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	cs, err := eng.Compile(ctx, raw, DefaultLimits())
	if err != nil {
		t.Fatalf("eng.Compile: %v", err)
	}
	defer cs.Close(ctx)

	ec1 := &ExecContext{
		Method: "PATCH", RawPath: "/api/profile", NormPath: "/api/profile",
		ReqHeaders: http.Header{"Content-Type": {"application/json"}},
		ReqBody:    []byte(`{"name":"alice","role":"admin","isAdmin":true}`),
		JWTClaims:  map[string]any{"sub": "user_42"},
	}
	if _, err := cs.Eval(ctx, HookRequest, ec1); err != nil || ec1.Denied {
		t.Fatalf("first request should succeed with stripped body: err=%v denied=%v", err, ec1.Denied)
	}
	if !ec1.ReqBodyMutated || strings.Contains(string(ec1.ReqBody), "admin") || !strings.Contains(string(ec1.ReqBody), "alice") {
		t.Fatalf("expected role/isAdmin stripped and name preserved, got %s", ec1.ReqBody)
	}

	// Second concurrent request by same user within 500ms lease -> 409!
	ec2 := &ExecContext{
		Method: "PATCH", RawPath: "/api/profile", NormPath: "/api/profile",
		JWTClaims: map[string]any{"sub": "user_42"},
	}
	if _, err := cs.Eval(ctx, HookRequest, ec2); err != nil {
		t.Fatalf("second eval err: %v", err)
	}
	if !ec2.Denied || ec2.DenyStatus != 409 {
		t.Fatalf("expected 409 race block, got denied=%v status=%d", ec2.Denied, ec2.DenyStatus)
	}
}

func BenchmarkIDORGuardEval(b *testing.B) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		b.Fatal(err)
	}
	defer eng.Close(ctx)
	raw, err := CompileRust(`
#[no_mangle]
pub extern "C" fn on_response() -> i32 {
    let mut caller = [0u8; 64];
    let mut owner = [0u8; 64];
    let Some(r) = field(FIELD_RESP_JSON, b"workspaceId", &mut owner) else { return 0; };
    let Some(c) = field(FIELD_JWT_CLAIM, b"ws_id", &mut caller) else { return block(404, b"no"); };
    if !bytes_eq(c, r) { return block(404, b"denied"); }
    0
}`)
	if err != nil {
		b.Fatal(err)
	}
	cs, err := eng.Compile(ctx, raw, DefaultLimits())
	if err != nil {
		b.Fatal(err)
	}
	defer cs.Close(ctx)
	body := []byte(`{"id":"inv_100","workspaceId":"ws_alice","total":4200}`)
	claims := map[string]any{"ws_id": "ws_alice"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ec := &ExecContext{Method: "GET", RawPath: "/api/invoices/inv_100", NormPath: "/api/invoices/inv_100",
			JWTClaims: claims, RespStatus: 200, RespBody: body}
		if _, err := cs.Eval(ctx, HookResponse, ec); err != nil || ec.Denied {
			b.Fatalf("unexpected err=%v denied=%v", err, ec.Denied)
		}
	}
}

