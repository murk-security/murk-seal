<p align="center">
  <a href="https://murk.sh">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.png" />
      <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.png" />
      <img alt="murk seal" src="assets/banner-dark.png" width="100%" />
    </picture>
  </a>
</p>

<h3 align="center">Surgical, sub-kilobyte WebAssembly hotfixes for live web apps and APIs.</h3>

<p align="center">
  <strong><code>murk-seal</code></strong> closes the gap between finding a critical application vulnerability and shipping the permanent code fix. Instead of blunt WAF regexes or rushed Friday-afternoon redeploys, it compiles a readable ~15-line guard scoped to a single route into a <strong>&lt;1 KB fuel-metered WebAssembly sandbox</strong> (no WASI, no I/O, bounded RAM), requires <strong>your team's Ed25519 signature</strong> to activate, enforces it in <strong>~31 µs with zero app restarts</strong>, and retires cleanly with a tamper-evident audit ledger once your pull request merges.
</p>

<p align="center">
  <a href="https://github.com/murk-security/murk-seal/actions/workflows/ci.yml"><img src="https://github.com/murk-security/murk-seal/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/murk-security/murk-seal/releases"><img src="https://img.shields.io/github/v/release/murk-security/murk-seal?label=release&color=04CE80" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache-2.0 License" /></a>
  <img src="https://img.shields.io/badge/runtime-Go%20%2B%20wazero-00ADD8.svg" alt="Go + wazero" />
  <img src="https://img.shields.io/badge/overhead-~31%20%C2%B5s%2Freq-04CE80.svg" alt="~31 microseconds per request" />
</p>

<p align="center">
  <img src="assets/demo.gif" alt="murk-seal demo — live cross-tenant IDOR exploit blocked in microseconds, bypassed via HMAC for retest, retired, and verified via Ed25519 audit ledger" width="760" />
</p>

## Try It in 10 Seconds (Zero Prerequisites)

`murk-seal demo` embeds a precompiled, 775-byte `.mseal` guard inside the single static binary—**no Rust, Go, or setup required**. It spins up an in-process vulnerable gzipped invoice API and live proxy, proves a cross-tenant IDOR (`200 LEAKED`), signs & enforces the guard (`404 BLOCKED · 442 fuel`), passes legitimate owner traffic (`200 OK`), verifies the HMAC retest bypass, retires the seal, and audits the Ed25519 hash-chained ledger:

```sh
# Docker (multi-arch distroless image — runs `murk-seal demo` by default)
docker run --rm ghcr.io/murk-security/murk-seal:latest
```

```sh
# Or grab a prebuilt static binary (macOS / Linux, amd64 / arm64)
VERSION=0.1.0
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
curl -fsSL "https://github.com/murk-security/murk-seal/releases/download/v${VERSION}/murk-seal_${VERSION}_${OS}_${ARCH}.tar.gz" \
  | tar -xz murk-seal
./murk-seal demo
```

```sh
# Or install directly with Go 1.25+
go install github.com/murk-security/murk-seal/cmd/murk-seal@latest
murk-seal demo
```

---

## The Problem It Solves

Right now, when a serious application bug is found in production—say, any logged-in user can view another customer's invoices at `/api/invoices/{id}`—you still have an uncomfortable gap:

- **The real fix takes time to ship.** Even if a pull request is open in two minutes, production might be in a Friday deploy freeze, waiting on code review, blocked by a database migration, or stuck in a slow CI/QA pipeline. Sometimes the bug lives in a legacy or third-party service you can't easily redeploy at all.
- **Traditional WAFs don't really help here.** A WAF like Cloudflare or AWS WAF looks for generic attack patterns (like SQL keywords). It has no idea which customer owns invoice `#4821`, or which JSON fields are safe to edit—and if you try writing custom WAF rules in a panic, you either miss easy workarounds or accidentally break real customers.
- **Workarounds pile up forever.** Teams that do slap on emergency firewall rules rarely remember to delete them months later, leaving brittle rules scattered everywhere.

So teams end up stuck choosing between leaving a proven hole open in production or rushing an untested emergency deploy.

`murk-seal` gives you a third option: bring the **statically verified bytecode** model (like Linux eBPF / [Shirudo](https://openai.com/index/introducing-shirudo/) at the OS layer) up to Layer-7 HTTP and business logic—using **fuel-metered WebAssembly** as AppSec's verifier:

| | Traditional WAF | Kernel eBPF / Shirudo | **`murk-seal` (L7 Wasm)** |
|---|---|---|---|
| **Target bugs** | Generic regex signatures (SQLi/XSS) | OS, kernel & runtime CVEs | **App CVEs & business logic** (IDOR, SSRF, mass assignment, PII leaks, auth bypass, races) |
| **Enforcement** | Global heuristic rules | Signed eBPF bytecode in Linux kernel | **~1 KB fuel-metered Wasm** scoped strictly to one route |
| **Verification** | Manual tuning / false positives | eBPF verifier + TPM + exploit repro | **Static Wasm verifier** (no WASI, `<=256 KiB` RAM) + bypass retests + controlled negatives |
| **Lifecycle** | Brittle rules pile up forever | Signed load & unload | **Shadow → Enforce → HMAC retest bypass → Signed `RetirementOrder` + audit ledger** |
| **Trust root** | Vendor control plane | Kernel / TPM key | **Your team's Ed25519 key** (unsigned bundles rejected fail-closed) |

---

## What Seals Actually Stop

Unlike global regex rules, a Seal understands verified session claims, canonicalized paths, JSON payloads, URL destinations, and per-user concurrency—scoped strictly to the affected route:

- **Cross-tenant data leaks (IDOR):** Checks that the data leaving `/api/invoices/{id}` actually belongs to the logged-in user/workspace—even though the app code hasn't been patched yet.
- **Privilege escalation / mass assignment:** Strips forbidden fields like `"role": "admin"` or `"plan": "enterprise"` out of `PATCH /api/profile` requests while letting normal profile edits (`name`, `avatar`) go right through.
- **SSRF (internal network attacks):** Inspects URL fields like `webhook_url` and blocks internal/cloud-metadata addresses (`169.254.169.254`, private IPs, IPv6-mapped IPv4, NAT64, CGNAT/Alibaba, `nip.io`) before the request ever hits your app.
- **Race conditions (double-spend / coupon reuse):** Temporarily locks duplicate requests from the same user to the same checkout/redeem route so concurrent bursts can't exploit a timing bug.
- **Urgent framework & Layer-7 CVEs:** Drop a 10-line guard in minutes to block exploits like Next.js `CVE-2025-29927` (`x-middleware-subrequest`) or Confluence `CVE-2023-22515` (`/setup/` & `bootstrapStatusProvider`) while you schedule the upgrade.

---

## Readable Guards → Sub-Kilobyte Sandboxed Wasm

Every guard compiles against the embedded `#![no_std]` zero-crate SDK ([`sdk/seal_sdk.rs`](sdk/seal_sdk.rs)) so engineers can audit the entire patch in 30 seconds before signing it:

**Next.js Middleware Auth Bypass (`CVE-2025-29927`, 10 lines → 563 B Wasm):**
```rust
#[no_mangle]
pub extern "C" fn on_request() -> i32 {
    let mut hdr = [0u8; 64];
    if field(FIELD_REQ_HEADER, b"x-middleware-subrequest", &mut hdr).is_some() {
        return block(403, b"CVE-2025-29927: untrusted x-middleware-subrequest blocked");
    }
    0
}
```

**Cross-Tenant Invoice IDOR (17 lines → 775 B Wasm):**
```rust
#[no_mangle]
pub extern "C" fn on_response() -> i32 {
    let mut caller = [0u8; 64];
    let mut owner = [0u8; 64];
    let Some(r) = field(FIELD_RESP_JSON, b"workspaceId", &mut owner) else { return 0; };
    let Some(c) = field(FIELD_JWT_CLAIM, b"ws_id", &mut caller) else {
        return block(404, b"unauthenticated");
    };
    if !bytes_eq(c, r) {
        return block(404, b"cross-tenant invoice blocked");
    }
    0
}
```

**Why the Host / Wasm split matters:**
- **The trusted Go host** eliminates parser differentials once: iterative `CanonicalPath` normalization (`//`, `/../`, `%252e%252e`), precision-preserving (`UseNumber`) JSON parsing & key stripping (protecting 64-bit Snowflake IDs and defeating Unicode escapes + duplicate-key smuggling), transparent `gzip` decompression + fail-closed handling on unsupported encodings, `HS256`/`RS256`/`ES256`/`EdDSA` JWT verification via static keys or rotating OIDC JWKS (`--jwt-jwks`, `--jwt-cookies`, `--trusted-claim-header`), and canonical SSRF URL classification.
- **The static Wasm verifier (`verify.go`)** proves safety *even after Ed25519 signature checks*: rejects all WASI/filesystem/socket imports, caps linear memory (`<= 256 KiB`), forbids `start`, `memory.grow`, SIMD, and atomics, and injects a deterministic `__murk_fuel` counter at every function entry, loop, and call. Each HTTP request executes inside a fresh, disposable `wazero` instance.

---

## Included Examples

All 8 guards compile to ~0.3–1.5 KB of pure Wasm and are built, verified, and tested in CI:

| Example | Tier | What it mitigates |
|---|---|---|
| [`examples/cve-2025-29927-nextjs.rs`](examples/cve-2025-29927-nextjs.rs) | 1 | **CVE-2025-29927** (CVSS 9.1): Next.js middleware auth bypass via untrusted `x-middleware-subrequest` |
| [`examples/cve-2023-22515-confluence.rs`](examples/cve-2023-22515-confluence.rs) | 1 | **CVE-2023-22515** (CVSS 10.0): Confluence unauthenticated admin creation via `/setup/` & `bootstrapStatusProvider` |
| [`examples/idor-invoice.rs`](examples/idor-invoice.rs) | 2 | Cross-tenant invoice read (`workspaceId` vs. verified JWT `ws_id`) |
| [`examples/idor-array-list.rs`](examples/idor-array-list.rs) | 2 | Cross-tenant leak inside JSON array responses (`[*].workspaceId`) |
| [`examples/ssrf-webhook.rs`](examples/ssrf-webhook.rs) | 1 | SSRF including IMDS, IPv6-mapped IPv4, NAT64, CGNAT/Alibaba, hex/octal IPs, `userinfo@`, and `nip.io`/`sslip.io` |
| [`examples/mass-assignment.rs`](examples/mass-assignment.rs) | 1 | Strips `role`, `isAdmin`, `workspaceId` from `PATCH` JSON bodies in-flight |
| [`examples/pii-scrub.rs`](examples/pii-scrub.rs) | 2 | Scrubs leaked `passwordHash` / `apiKey` fields from JSON responses |
| [`examples/race-coupon.rs`](examples/race-coupon.rs) | 2 | Atomic per-user lease blocking concurrent TOCTOU / double-spend bursts (`409`) |

---

## Author, Sign, Run & Retire Your Own Seal

Production hosts only need the static `murk-seal` binary (or Docker image). Authoring and compiling new `.rs` guards on a build machine additionally uses `rustup target add wasm32-unknown-unknown`:

```sh
# 1. Generate your operator signing key and runtime audit-ledger key
murk-seal keygen --out operator
murk-seal keygen --out runtime

# 2. Compile Rust -> Wasm, statically verify, and package an unsigned shadow .mseal
murk-seal build \
  --src examples/cve-2025-29927-nextjs.rs \
  --finding CVE-2025-29927 \
  --title "Block spoofed Next.js x-middleware-subrequest" \
  --tier 1 \
  --route / \
  --out ./seals/nextjs.mseal

# 3. Inspect, sign with YOUR operator key, and promote shadow -> enforce
murk-seal sign --key operator.key --mode enforce ./seals/nextjs.mseal
murk-seal verify --pubkey operator.pub ./seals/nextjs.mseal

# 4. Run the proxy in front of your app (SIGHUP hot-reloads ./seals with zero downtime)
murk-seal proxy \
  --upstream http://127.0.0.1:3000 \
  --listen 127.0.0.1:8080 \
  --admin-listen 127.0.0.1:8081 \
  --bundle ./seals \
  --pubkey operator.pub \
  --jwt-jwks https://your-idp.example.com/.well-known/jwks.json \
  --bypass-secret "$RETEST_HMAC_SECRET" \
  --ledger ./audit.jsonl \
  --ledger-key runtime.key
```

### OCI Distribution, Retirement & Offline Audit
```sh
# Push / pull signed .mseal bundles via any OCI registry (GHCR, Docker registry:2, Harbor)
murk-seal push --registry https://ghcr.io --repo acme/murk-seals --tag CVE-2025-29927 ./seals/nextjs.mseal
murk-seal pull --registry https://ghcr.io --repo acme/murk-seals --ref CVE-2025-29927 --out ./seals/nextjs.mseal

# Retire once the permanent fix ships & verify the tamper-evident ledger offline
murk-seal retire --id seal-CVE-2025-29927 --finding CVE-2025-29927 --commit 3e7d0c4 \
  --key operator.key --out ./seals/seal-CVE-2025-29927.retire.json
kill -HUP <proxy-pid>

murk-seal audit --pubkey runtime.pub ./audit.jsonl
```

---

## Adapters & Contributing

The core Wasm ABI and `.mseal` bundle format are runtime-agnostic. Today `murk-seal` ships as a standalone Go + `wazero` sidecar proxy. Upvote (👍) or claim an adapter issue to help shape what ships next:

- [#1 — Adapter: Caddy HTTP handler module (`caddy-murk-seal`)](https://github.com/murk-security/murk-seal/issues/1)
- [#2 — Adapter: Envoy `ext_proc` / `proxy-wasm` filter](https://github.com/murk-security/murk-seal/issues/2)
- [#3 — Adapter: `@murk-sh/seal` TypeScript runtime & Cloudflare Workers](https://github.com/murk-security/murk-seal/issues/3)
- [#4 — Adapter: Go `net/http` in-process middleware (`seal.Middleware`)](https://github.com/murk-security/murk-seal/issues/4) (`good first issue`)

---

## Benchmarks, Security & Limitations

**Measured on Apple M1 Max (`Go 1.26`, `wazero`):**
- Full IDOR response check (fresh Wasm instance + fuel setup + JSON `workspaceId` vs. JWT claim + teardown): **`~31 µs/op` (`0.031 ms`)**
- Infinite loop / recursion fuel trap: **`~0.17–0.22 ms`** deterministic abort
- 1,500 hostile/fuzzed Wasm binaries verified cleanly in **`11.5 ms`**
- 200-way concurrent multi-tenant + hot-reload `-race` stress test: **0 leaks, 0 data races**
- Unguarded routes stream transparently through `httputil.ReverseProxy` (`FlushInterval: -1`, no whole-request timeout): live HTTP `101` WebSocket echo & `1.26 ms` SSE flush

**Limitations by design** (`murk-seal` is a temporary emergency splint, not a replacement for fixing code):
1. **Non-HTTP flaws:** Cannot mitigate data-at-rest storage flaws, leaked Git secrets, or offline background jobs.
2. **Write-side blind IDORs:** Opaque-ID mutations (e.g., `DELETE /api/invoices/9921`) where ownership lives only in a database require either a session-minted allowlist (`allowlist_put`/`allowlist_has`) or an in-process middleware hook.
3. **Auth visibility:** Tenant guards require verifiable JWTs (`--jwt-secret`, `--jwt-pubkey`, rotating `--jwt-jwks`, `--jwt-cookies`) or trusted gateway headers (`--trusted-claim-header ws_id=X-Auth-Workspace`).
4. **Buffered body cap:** Actively body-guarded routes buffer up to `MaxBodyBytes` (default `1 MiB`) and fail closed in `enforce` mode; shadow-only routes stream oversized bodies intact without returning `413` and suppress debug headers unless `--emit-shadow-header` is set.
5. **Distributed race locks:** The built-in `StateStore` serializes TOCTOU races per replica; multi-region locks require shared state (e.g., Cloudflare Durable Objects or Envoy `shared_data`).

```sh
# Develop & test from source (Go 1.25+, Rust wasm32-unknown-unknown for compile tests)
go vet ./...
go test -v -race ./...
go test -bench=BenchmarkIDORGuardEval -benchmem ./...
```

---

## How `murk-seal` Works With [Murk](https://murk.sh)

`murk-seal` is Apache-2.0 open source and runs completely standalone inside your infrastructure—your Ed25519 signing keys never leave your control.

It is also the open-source enforcement layer behind **[Murk](https://murk.sh)**, our autonomous AI pentesting platform. When Murk discovers and proves a live vulnerability against your app, it doesn't just file a ticket—alongside the permanent code-fix PR, Murk synthesizes a surgical `.mseal` guard, points a fresh AI attacker at its own Seal to hunt for URL/header/JSON bypasses, replays normal user traffic to verify zero regressions, and presents the readable guard + proof scorecard for your team to sign. Once your fix PR deploys, Murk retests the underlying app through the authenticated `X-Murk-Seal-Bypass` header and retires the Seal automatically—closing the full **Scan → Prove → Seal → Fix → Auto-Unseal** loop.

Learn more at **[murk.sh](https://murk.sh)**.

---

## License & Security

Apache License 2.0 — see [`LICENSE`](LICENSE). Security policy and hosted compiler sandboxing rules live in [`SECURITY.md`](SECURITY.md).
