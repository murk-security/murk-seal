# Security Policy

## Trust Model

Murk Seal is designed around a **zero-trust runtime boundary**:

1. **Operator-held signing authority:** Production proxies refuse unsigned `.mseal` bundles and unsigned retirement orders unless explicitly started with `--allow-unsigned` (for local development only). Even if an upstream CI pipeline or synthesis service is compromised, unauthorized Wasm modules cannot load without the operator's Ed25519 private key.
2. **Deterministic static Wasm verification:** Every `.mseal` binary is statically verified on load—*even after signature verification*—enforcing strict import allowlists (zero WASI/filesystem/socket imports), bounded linear memory (`<= 4` pages / 256 KiB), no `start` section, no `memory.grow`, no SIMD/atomics, and injected `__murk_fuel` instruction metering.
3. **Fail-closed inspection:** On routes guarded by `enforce` response hooks, compressed responses (`gzip`) are transparently decompressed under strict byte limits, unsupported encodings (`br`/`zstd`) and oversized responses fail closed (`502`), JSON parsing preserves 64-bit integer precision (`UseNumber`) and surfaces duplicate JSON keys to defeat parser differentials, and JWT verification strictly binds `alg` to the configured key type (static key or rotating OIDC JWKS) while enforcing `exp`/`nbf`.
4. **Tamper-evident runtime ledger:** Loads, shadow hits (including mutations and shadow skips), blocks, fuel traps, bypasses, and retirements append to a hash-chained, Ed25519-signed JSONL ledger verifiable offline via `murk-seal audit`.
5. **Compiler trust boundary (hosted / multi-tenant builds):** `CompileRust` scrubs `rustc`'s environment and rejects compile-time file/env macros (`include_bytes!`, `include_str!`, `env!`, `option_env!`, `#[path]`), which is appropriate for trusted local/operator builds. **Never run `CompileRust` unsandboxed on untrusted user-supplied Rust source** (e.g., a public playground)—always isolate `rustc` inside a `--network=none --read-only --cap-drop=ALL` container with empty env and CPU/memory/PID caps (see `CompileRustSandboxed` in `compile.go`).

6. **Retest bypass tokens:** `X-Murk-Seal-Bypass` tokens are HMAC-SHA256 capabilities that must carry an expiry no more than 24 hours ahead (and, with `--bypass-audience`, a matching audience). A refused token is reported in `X-Murk-Seal-Bypass-Rejected` and the request is sealed as usual; the token is never forwarded upstream. Prefer `--bypass-secret-file` over `--bypass-secret` (argv is visible in `ps`).
7. **Prebuilt templates:** template bundles are produced without a compiler by patching a bounded, magic-tagged parameter region; the static verifier re-runs on the result and malformed parameters make the guard deny every request. Template Wasm is reproducible with the pinned toolchain (`murk-seal template rebuild`) and re-derivable offline (`murk-seal template verify`).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities in `murk-seal` (verifier bypasses, Wasm sandbox escapes, JWT/URL/path parsing differentials, or signature/ledger flaws).

Email **security@murk.sh** with a minimal reproduction (including any triggering `.wasm`, HTTP payload, or bundle). We aim to acknowledge reports within 24 hours and coordinate fixes and disclosure promptly.
