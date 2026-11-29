package seal

import (
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

//go:embed sdk/seal_sdk.rs
var sdkSource string

// Reject compile-time host file/env read macros and external crate hooks before invoking rustc.
// NOTE: This is defense-in-depth for trusted/local builds. If compiling UNTRUSTED user guard
// sources in a multi-tenant service or playground, always use CompileRustSandboxed (isolated
// --network=none --read-only container with empty env and CPU/memory/PID caps).
var forbiddenCompileMacros = regexp.MustCompile(
	`(?i)\b(?:include_bytes|include_str|include|env|option_env)\s*!|#\s*\[\s*path\b|\bextern\s+crate\b`,
)

func checkGuardSourceSafe(guardSrc string) error {
	if m := forbiddenCompileMacros.FindString(guardSrc); m != "" {
		return fmt.Errorf("forbidden compile-time construct %q in guard source (compile-time file/env reads are disallowed)", strings.TrimSpace(m))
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
	cmd := exec.Command(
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
// read-only container with empty env and strict CPU/memory/PID caps (for hosted compilers/playgrounds).
func CompileRustSandboxed(guardSrc, dockerImage string) ([]byte, error) {
	if err := checkGuardSourceSafe(guardSrc); err != nil {
		return nil, err
	}
	if dockerImage == "" {
		dockerImage = "rust:1.83-slim"
	}
	dir, err := os.MkdirTemp("", "murk-seal-sandbox-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	src := guardSrc
	if !strings.Contains(guardSrc, "#![no_std]") {
		src = "#![no_std]\n" + sdkSource + "\n// --- guard ---\n" + guardSrc + "\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "guard.rs"), []byte(src), 0o644); err != nil {
		return nil, err
	}
	cmd := exec.Command(
		"docker", "run", "--rm",
		"--network=none",
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--pids-limit=64",
		"--memory=512m",
		"--cpus=1",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
		"-v", dir+":/work:rw",
		dockerImage,
		"rustc", "--edition=2021", "--target=wasm32-unknown-unknown", "--crate-type=cdylib",
		"-C", "opt-level=z", "-C", "panic=abort", "-C", "strip=symbols", "-C", "lto=fat",
		"-C", "link-arg=-zstack-size=32768", "-C", "link-arg=--initial-memory=65536", "-C", "link-arg=--max-memory=262144",
		"-o", "/work/guard.wasm", "/work/guard.rs",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("sandboxed rustc failed: %w\n%s", err, strings.TrimSpace(string(out)))
	}
	return os.ReadFile(filepath.Join(dir, "guard.wasm"))
}
