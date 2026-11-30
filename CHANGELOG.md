# Changelog

## v0.2.0

v0.2 makes seals safe to combine with automated retests, adds guards that need no compiler,
and adds a proof that runs through the real proxy code path. The bundle format is unchanged
(`murk.seal/v1`): v0.1 bundles load and behave exactly as before.

### Added

- **Retest signals.** Response headers that let a retest tell a seal decision, a bypass and the
  app's own response apart:

  | Header | Value | When |
  |---|---|---|
  | `X-Murk-Seal` | seal id, or `*` | on **every** response a seal causes to be denied. `*` marks proxy-level fail-closed paths not attributable to one seal: the 413 for an oversized request body under an enforcing request hook, and the 502s for an undecodable gzip body, an unsupported `Content-Encoding` or an oversized response under an enforcing response hook (v0.1 sent no marker on these). |
  | `X-Murk-Seal-Mutated` | comma-separated sorted seal ids | an **enforcing** seal changed the request or response (body rewrite, or a `set_header` that changed a value). Never sent for shadow seals. |
  | `X-Murk-Seal-Bypassed` | `1` | a bypass token was honoured (unchanged). |
  | `X-Murk-Seal-Bypass-Rejected` | `expired` \| `invalid` \| `unconfigured` | a bypass token was presented but refused; the request is then sealed as usual. |
  | `X-Murk-Seal-Version` | proxy version, e.g. `0.2.0` | on bypassed responses only, so only the token holder learns it. |

  Enforced rewrites and the fail-closed paths are also written to the ledger
  (`enforce_mutate`, `enforce_block`), as are expired tokens (`bypass_reject`); every rejection
  is counted in `/stats` (`bypass_rejected`).
- **Prebuilt templates** (`murk-seal template list | build | verify | rebuild`): five guards
  (`strip_response_fields`, `strip_request_fields`, `block_ssrf_url`, `block_route`,
  `block_header`) compiled once with a pinned toolchain, embedded in the binary and published
  with their hashes in `templates/manifest.json`. `template build` writes the parameters into a
  reserved 1 KiB region of the template's data section, re-runs the static verifier and writes
  an unsigned shadow bundle whose source is a readable parameter header plus the template
  source. `template verify` re-derives the Wasm offline. No Rust toolchain needed. See
  [`templates/README.md`](templates/README.md).
- **`murk-seal prove`**: replays recorded exploit / variant / route-sibling / benign / scope
  cases through the real `Proxy.ServeHTTP` in-process (stub upstream, no sockets), generates
  bypass variants from each recorded exploit, and exits non-zero unless every case passes.
  Emits a `ProofReceipt` plus a deterministic transcript whose sha256 the receipt carries;
  `--out-bundle` embeds the receipt. Exit status: 0 = every case passed, 3 = the proof ran and
  failed (result JSON on stdout), 1 = unusable input. Case format: `murk.seal.prove/v1` (see
  [`testdata/prove`](testdata/prove)).
- **Segment route matching**: `RouteRule.match: "segment"` is a case-folded prefix on a
  path-segment boundary that ignores `;params`, so `/api/users` covers `/api/users/u_1` and
  `/API/Users/u_1` but not `/api/usersX`. `build --route-match segment`; `template build` uses it
  by default.
- `murk-seal version [--json]` (with a feature list for automated callers) and
  `murk-seal bypass-token` to mint expiring tokens.
- `proxy --bypass-secret-file`, `--bypass-audience`, `--bypass-allow-legacy-tokens`.
- `Proxy.Reload` (report of loaded / unchanged / unloaded / retired / per-file errors) and
  `Proxy.Unload`.
- `build --proof` embeds a `ProofReceipt`; `build --sandbox` compiles in the hardened docker
  sandbox (`Dockerfile.rustc`); `eval` probes accept cookies, response headers, trusted claim
  headers and `reset_state`; `StateStore.Reset`.

### Changed

- **Bypass tokens must expire.** A token's scope must carry exactly one `:exp=<unix seconds>`
  with `now <= exp <= now + 24h`. With `--bypass-audience X` it must also carry `:aud=X`.
  `VerifyBypassToken` / `VerifyBypassTokenAt` use this policy; `BypassPolicy` exposes it.
- **SIGHUP in directory mode unloads** seals whose `.mseal` file is gone (ledger `unload`), and
  one bad file no longer aborts the reload: it is logged and skipped while the rest of the
  directory applies. A file that still exists but stops parsing keeps its loaded version.
  Identical bundles are no longer recompiled or re-logged on every reload.
- Proxy startup still fails if any bundle fails to load, but now reports every failing file.
- `compile.go` hardening: rustc timeout, guard source size/line caps, bans on inline asm and
  linker attributes, `RUSTC_BOOTSTRAP=0`, non-root `--ulimit`ed docker sandbox.

### Migration notes

- **Retest tokens.** Mint tokens with an expiry (`SignBypassTokenWithExpiry`, or
  `murk-seal bypass-token --secret-file s --scope run:<id> --ttl 1h [--aud <app>]`). If you
  cannot update the minting side yet, run the proxy with `--bypass-allow-legacy-tokens`
  (restores v0.1 acceptance of tokens without `exp`; a present `exp` is still enforced).
- **Retest logic** should treat any `X-Murk-Seal` or `X-Murk-Seal-Mutated` header as "a seal
  acted on this request", by presence, never by value or status code.
- **Removing a seal** is now: delete the file and send SIGHUP. Signed retirement orders keep
  working and still prevent the seal from being loaded again.
- **Route matching** is unchanged for existing bundles. Bundles that use `"match": "segment"`
  are rejected by v0.1 proxies (their signature cannot verify there), so they fail closed;
  upgrade the proxy before deploying them. v0.2 rejects unknown match modes.
- Unsigned template bundles loaded by a v0.1 proxy started with `--allow-unsigned` (dev only)
  would ignore `match` and fall back to prefix matching; production proxies verify signatures.
