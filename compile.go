package seal

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

//go:embed sdk/seal_sdk.rs
var sdkSource string

const (
	MaxGuardSourceBytes = 8 * 1024
	MaxGuardSourceLines = 120
	DefaultSandboxImage = "ghcr.io/murk-security/murk-seal-rustc:1.83"
)

// Reject compile-time host file/env read macros, inline assembly, linker tricks, and external crate hooks
// before invoking rustc. This is defense-in-depth alongside CompileRustSandboxed.
var forbiddenCompileMacros = regexp.MustCompile(
	`(?i)\b(?:include_bytes|include_str|include|env|option_env|asm|global_asm|naked_asm)\s*!|` +
		`#\s*\[\s*(?:path|link_section|export_name|global_allocator|proc_macro|proc_macro_derive|proc_macro_attribute|used)\b|` +
		`\bextern\s+crate\b`,
)

var noMangleAttrRe = regexp.MustCompile(`#\s*\[\s*no_mangle\s*\]\s*(?:pub\s+)?(?:unsafe\s+)?extern\s+"C"\s+fn\s+([A-Za-z0-9_]+)`)

func checkGuardSourceSafe(guardSrc string) error {
	if len(guardSrc) > MaxGuardSourceBytes {
		return fmt.Errorf("guard source exceeds max size (%d > %d bytes)", len(guardSrc), MaxGuardSourceBytes)
	}
	if lines := strings.Count(guardSrc, "\n") + 1; lines > MaxGuardSourceLines {
		return fmt.Errorf("guard source exceeds max lines (%d > %d lines)", lines, MaxGuardSourceLines)
	}
	if m := forbiddenCompileMacros.FindString(guardSrc); m != "" {
		return fmt.Errorf("forbidden compile-time construct %q in guard source (compile-time file/env reads, inline asm, and linker attributes are disallowed)", strings.TrimSpace(m))
	}
	return nil
}

func checkSandboxedExports(guardSrc string) error {
	noMangleCount := len(regexp.MustCompile(`#\s*\[\s*no_mangle\s*\]`).FindAllStringIndex(guardSrc, -1))
	matches := noMangleAttrRe.FindAllStringSubmatch(guardSrc, -1)
	if len(matches) != noMangleCount {
		return fmt.Errorf("forbidden #[no_mangle] attribute: only pub extern \"C\" fn on_request and on_response may be exported")
	}
	for _, m := range matches {
		if m[1] != HookRequest && m[1] != HookResponse {
			return fmt.Errorf("forbidden exported symbol %q (only %s and %s allowed)", m[1], HookRequest, HookResponse)
		}
	}
	return nil
}

func minimalRustcEnv() []string {
	var env []string
	for _, k := range []string{"PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME", "TMPDIR"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	env = append(env, "RUSTC_BOOTSTRAP=0")
	return env
}

func minimalDockerEnv() []string {
	var env []string
	for _, k := range []string{"PATH", "HOME", "DOCKER_HOST", "DOCKER_CONFIG"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// CompileRust compiles a Murk Seal guard snippet (using helpers from sdk/seal_sdk.rs)
// directly to a bounded wasm32-unknown-unknown binary using rustc with zero crates.
// Runs rustc with a minimal scrubbed environment and rejects compile-time file/env read macros.
func CompileRust(guardSrc string) ([]byte, error) {
	if err := checkGuardSourceSafe(guardSrc); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "murk-seal-build-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	src := guardSrc
	if !strings.Contains(guardSrc, "#![no_std]") {
		src = "#![no_std]\n" + sdkSource + "\n// --- guard ---\n" + guardSrc + "\n"
	}
	srcPath := filepath.Join(dir, "guard.rs")
	outPath := filepath.Join(dir, "guard.wasm")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(
		ctx,
		"rustc",
		"--edition=2021",
		"--target=wasm32-unknown-unknown",
		"--crate-type=cdylib",
		"-C", "opt-level=z",
		"-C", "panic=abort",
		"-C", "strip=symbols",
		"-C", "lto=fat",
		"-C", "link-arg=-zstack-size=32768",
		"-C", "link-arg=--initial-memory=65536",
		"-C", "link-arg=--max-memory=262144",
		"-o", outPath,
		srcPath,
	)
	cmd.Env = minimalRustcEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("rustc compile failed: %w\n%s", err, strings.TrimSpace(string(out)))
	}
	return os.ReadFile(outPath)
}

// CompileRustSandboxed compiles untrusted guard source inside an isolated, network-less,
// non-root, read-only container with strict timeout/CPU/memory/PID/fsize caps.
func CompileRustSandboxed(guardSrc, dockerImage string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return CompileRustSandboxedContext(ctx, guardSrc, dockerImage)
}

// CompileRustSandboxedContext compiles untrusted guard source inside an isolated container
// bound to ctx (defaulting to a 20s deadline if ctx has none).
func CompileRustSandboxedContext(ctx context.Context, guardSrc, dockerImage string) ([]byte, error) {
	if err := checkGuardSourceSafe(guardSrc); err != nil {
		return nil, err
	}
	if err := checkSandboxedExports(guardSrc); err != nil {
		return nil, err
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
	}
	if dockerImage == "" {
		if envImg := strings.TrimSpace(os.Getenv("MURK_SEAL_SANDBOX_IMAGE")); envImg != "" {
			dockerImage = envImg
		} else {
			dockerImage = DefaultSandboxImage
		}
	}
	dir, err := os.MkdirTemp("", "murk-seal-sandbox-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	// Allow container non-root UID 65534:65534 to write /work/guard.wasm inside the ephemeral temp dir.
	_ = os.Chmod(dir, 0o777)

	src := guardSrc
	if !strings.Contains(guardSrc, "#![no_std]") {
		src = "#![no_std]\n" + sdkSource + "\n// --- guard ---\n" + guardSrc + "\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "guard.rs"), []byte(src), 0o644); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(
		ctx,
		"docker", "run", "--rm",
		"--network=none",
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--user=65534:65534",
		"--pids-limit=64",
		"--memory=512m",
		"--cpus=1",
		"--ulimit", "fsize=10485760",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
		"-e", "HOME=/tmp",
		"-e", "RUSTC_BOOTSTRAP=0",
		"-v", dir+":/work:rw",
		dockerImage,
		"rustc", "--edition=2021", "--target=wasm32-unknown-unknown", "--crate-type=cdylib",
		"-C", "opt-level=z", "-C", "panic=abort", "-C", "strip=symbols", "-C", "lto=fat",
		"-C", "link-arg=-zstack-size=32768", "-C", "link-arg=--initial-memory=65536", "-C", "link-arg=--max-memory=262144",
		"-o", "/work/guard.wasm", "/work/guard.rs",
	)
	cmd.Env = minimalDockerEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("sandboxed rustc failed: %w\n%s", err, strings.TrimSpace(string(out)))
	}
	return os.ReadFile(filepath.Join(dir, "guard.wasm"))
}
