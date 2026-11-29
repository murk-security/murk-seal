package seal

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tetratelabs/wazero"
)

func TestLiveRustCompileAndVerify(t *testing.T) {
	// 1. Real cross-tenant IDOR response guard compiled from Rust -> Wasm -> verified -> metered -> wazero validated.
	idorGuard := `
#[no_mangle]
pub extern "C" fn on_response() -> i32 {
    let mut caller = [0u8; 64];
    let mut owner = [0u8; 128];
    let Some(r) = field(FIELD_RESP_JSON, b"workspaceId", &mut owner) else { return 0; };
    let Some(c) = field(FIELD_JWT_CLAIM, b"ws_id", &mut caller) else {
        return block(404, b"unauthenticated invoice access");
    };
    if !bytes_eq(c, r) {
        return block(404, b"cross-tenant invoice blocked");
    }
    0
}
`
	raw, err := CompileRust(idorGuard)
	if err != nil {
		t.Fatalf("CompileRust failed: %v", err)
	}
	metered, rep, err := VerifyAndMeter(raw, DefaultLimits())
	if err != nil {
		t.Fatalf("VerifyAndMeter failed: %v", err)
	}
	t.Logf("IDOR guard: raw=%dB metered=%dB funcs=%d mem=[%d..%d]p imports=%v hooks=%v fuel_checks=%d",
		rep.RawBytes, rep.MeteredBytes, rep.Funcs, rep.MemMinPages, rep.MemMaxPages, rep.Imports, rep.Hooks, rep.FuelChecks)
	if rep.FuelChecks < 2 {
		t.Fatalf("expected >=2 fuel checks injected, got %d", rep.FuelChecks)
	}
	if len(rep.Hooks) != 1 || rep.Hooks[0] != HookResponse {
		t.Fatalf("unexpected hooks: %v", rep.Hooks)
	}
	// Prove wazero's full Wasm validator + compiler accepts our bytecode-rewritten module!
	ctx := context.Background()
	rt := wazero.NewRuntime(ctx)
	defer rt.Close(ctx)
	if _, err := rt.CompileModule(ctx, metered); err != nil {
		t.Fatalf("wazero rejected metered wasm: %v", err)
	}
}

func TestVerifyRejectsAdversarialModules(t *testing.T) {
	// 1. Forbidden WASI import must be hard-rejected.
	wasiSrc := `#![no_std]
#[panic_handler] fn p(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
#[link(wasm_import_module = "wasi_snapshot_preview1")]
extern "C" { fn fd_write(a: i32, b: i32, c: i32, d: i32) -> i32; }
#[no_mangle] pub extern "C" fn on_request() -> i32 { unsafe { fd_write(1, 0, 0, 0) } }`
	wasiRaw, err := CompileRust(wasiSrc)
	if err != nil {
		t.Fatalf("compile wasi probe: %v", err)
	}
	if _, _, err := VerifyAndMeter(wasiRaw, DefaultLimits()); err == nil || !strings.Contains(err.Error(), "forbidden import module") {
		t.Fatalf("expected forbidden import module error, got: %v", err)
	}

	// 2. Wrong signature on allowed import name must be rejected.
	badSigSrc := `#![no_std]
#[panic_handler] fn p(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
#[link(wasm_import_module = "murk_seal")]
extern "C" { fn deny(a: i32); }
#[no_mangle] pub extern "C" fn on_request() -> i32 { unsafe { deny(1); } 1 }`
	badSigRaw, err := CompileRust(badSigSrc)
	if err != nil {
		t.Fatalf("compile badsig probe: %v", err)
	}
	if _, _, err := VerifyAndMeter(badSigRaw, DefaultLimits()); err == nil || !strings.Contains(err.Error(), "signature mismatch") {
		t.Fatalf("expected signature mismatch error, got: %v", err)
	}

	// 3. Unbounded memory (compiled without --max-memory) must be rejected.
	dir := t.TempDir()
	src := filepath.Join(dir, "nomax.rs")
	out := filepath.Join(dir, "nomax.wasm")
	_ = os.WriteFile(src, []byte(`#![no_std]
#[panic_handler] fn p(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
#[no_mangle] pub extern "C" fn on_request() -> i32 { 0 }`), 0o600)
	if b, err := exec.Command("rustc", "--target=wasm32-unknown-unknown", "--crate-type=cdylib", "-C", "opt-level=z", "-o", out, src).CombinedOutput(); err != nil {
		t.Fatalf("rustc nomax: %v %s", err, b)
	}
	nomaxRaw, _ := os.ReadFile(out)
	if _, _, err := VerifyAndMeter(nomaxRaw, DefaultLimits()); err == nil || !strings.Contains(err.Error(), "explicit maximum") {
		t.Fatalf("expected explicit maximum memory error, got: %v", err)
	}

	// 4. Module without on_request / on_response export must be rejected.
	noHookSrc := `#![no_std]
#[panic_handler] fn p(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }
#[no_mangle] pub extern "C" fn helper() -> i32 { 42 }`
	noHookRaw, err := CompileRust(noHookSrc)
	if err != nil {
		t.Fatalf("compile nohook: %v", err)
	}
	if _, _, err := VerifyAndMeter(noHookRaw, DefaultLimits()); err == nil || !strings.Contains(err.Error(), "must export") {
		t.Fatalf("expected missing hook error, got: %v", err)
	}
}

func TestCanonicalPathAndURLClassifier(t *testing.T) {
	cases := map[string]string{
		"/api/invoices/123":             "/api/invoices/123",
		"/api/%2e%2e/admin":             "/admin",
		"/api/%252e%252e/admin":         "/admin",
		"/api//invoices///123":          "/api/invoices/123",
		"/api\\..\\secret":              "/secret",
	}
	for in, want := range cases {
		if got := CanonicalPath(in); got != want {
			t.Errorf("CanonicalPath(%q) = %q, want %q", in, got, want)
		}
	}

	ssrfBad := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://[::ffff:169.254.169.254]/latest/meta-data/",
		"http://127.0.0.1:8080/admin",
		"http://127.1/admin",
		"http://0x7f000001/",
		"http://2130706433/",
		"http://0177.0.0.1/",
		"http://10.0.0.5/internal",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://169.254.169.254.nip.io/latest/meta-data/",
		"http://127.0.0.1.sslip.io/admin",
		"http://sub.localtest.me/",
		"file:///etc/passwd",
		"https://good.com@127.0.0.1/",
	}
	for _, u := range ssrfBad {
		if ClassifyURL(u) == 0 {
			t.Errorf("ClassifyURL(%q) = 0, expected SSRF risk bitmask", u)
		}
	}
	for _, u := range []string{"https://hooks.stripe.com/v1/events", "http://example.com/callback"} {
		if m := ClassifyURL(u); m != 0 {
			t.Errorf("ClassifyURL(%q) = %d, expected 0 (safe public URL)", u, m)
		}
	}
}
