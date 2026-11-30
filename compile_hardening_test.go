package seal

import (
	"strings"
	"testing"
	"time"
)

func TestCheckGuardSourceSafe(t *testing.T) {
	valid := `#[no_mangle]
pub extern "C" fn on_response() -> i32 {
    let mut kb = [0u8; 64];
    if field(FIELD_JWT_CLAIM, b"ws_id", &mut kb).is_none() {
        return block(403, b"missing claim");
    }
    0
}`
	if err := checkGuardSourceSafe(valid); err != nil {
		t.Fatalf("expected valid guard to pass, got: %v", err)
	}

	cases := []struct {
		name string
		src  string
	}{
		{"include_bytes", `const X: &[u8] = include_bytes!("/etc/passwd");`},
		{"include_str", `const X: &str = include_str!("/etc/hosts");`},
		{"include", `include!("/tmp/evil.rs");`},
		{"env", `const X: &str = env!("AWS_SECRET_ACCESS_KEY");`},
		{"option_env", `const X: Option<&str> = option_env!("SECRET");`},
		{"asm", `fn f() { unsafe { core::arch::asm!("nop"); } }`},
		{"global_asm", `core::arch::global_asm!(".ascii \"hi\"");`},
		{"link_section", `#[link_section = ".init"] static X: u8 = 1;`},
		{"export_name", `#[export_name = "on_request"] pub extern "C" fn f() -> i32 { 0 }`},
		{"path_attr", `#[path = "/etc/passwd"] mod m;`},
		{"extern_crate", `extern crate std;`},
		{"oversized_bytes", strings.Repeat("a", MaxGuardSourceBytes+1)},
		{"too_many_lines", strings.Repeat("\n", MaxGuardSourceLines+1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkGuardSourceSafe(tc.src); err == nil {
				t.Fatalf("expected %s to be rejected, but passed", tc.name)
			}
		})
	}
	if err := checkSandboxedExports(valid); err != nil {
		t.Fatalf("expected valid sandboxed guard to pass, got: %v", err)
	}
	for _, bad := range []string{
		`#[no_mangle] pub extern "C" fn evil_init() -> i32 { 0 }`,
		`#[no_mangle] pub static FOO: u32 = 1;`,
	} {
		if err := checkSandboxedExports(bad); err == nil {
			t.Fatalf("expected sandboxed export %q to be rejected", bad)
		}
	}
}

func TestStateStoreReset(t *testing.T) {
	s := NewStateStore(16)
	now := time.Now()
	s.Put("ns", "k1", time.Minute, now)
	if !s.Has("ns", "k1", now) {
		t.Fatalf("expected k1 present")
	}
	if !s.AcquireLease("l1", time.Second, now) {
		t.Fatalf("expected l1 acquired")
	}
	s.Reset()
	if s.Has("ns", "k1", now) {
		t.Fatalf("expected k1 cleared after Reset")
	}
	if !s.AcquireLease("l1", time.Second, now) {
		t.Fatalf("expected l1 re-acquirable after Reset")
	}
}
