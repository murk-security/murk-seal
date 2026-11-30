package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	seal "github.com/murk-security/murk-seal"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "build":
		err = cmdBuild(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "sign":
		err = cmdSign(os.Args[2:])
	case "retire":
		err = cmdRetire(os.Args[2:])
	case "proxy":
		err = cmdProxy(os.Args[2:])
	case "push":
		err = cmdPush(os.Args[2:])
	case "pull":
		err = cmdPull(os.Args[2:])
	case "audit":
		err = cmdAudit(os.Args[2:])
	case "eval":
		err = cmdEval(os.Args[2:])
	case "demo":
		err = cmdDemo(os.Args[2:])
	case "prove":
		err = cmdProve(os.Args[2:])
	case "template":
		err = cmdTemplate(os.Args[2:])
	case "bypass-token":
		err = cmdBypassToken(os.Args[2:])
	case "version", "--version", "-v":
		err = cmdVersion(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "murk-seal: %v\n", err)
		var pf *proofFailedError
		if errors.As(err, &pf) {
			os.Exit(exitProofFailed)
		}
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: murk-seal <command> [flags]
  demo     zero-prereq interactive live walkthrough (no rustc/Docker required)
  keygen   generate operator Ed25519 keypair
  build    compile Rust guard -> verify -> package unsigned .mseal
  verify   statically verify Wasm & (optional) operator signature
  sign     sign a .mseal bundle with operator key (optionally promote mode)
  retire   emit a signed retirement order to unload a seal
  proxy    run live reverse proxy enforcing verified .mseal bundles
  eval     replay JSON probe exchanges through a compiled .mseal in wazero
  push     push .mseal bundle to an OCI v1.1 registry
  pull     pull .mseal bundle from an OCI v1.1 registry
  audit    verify hash-chained signed runtime ledger offline
  prove    replay recorded exploit/variant/benign/scope cases through the real proxy path
  template prebuilt guards: list | build (params -> unsigned shadow .mseal) | verify | rebuild
  bypass-token  mint an expiring X-Murk-Seal-Bypass retest token
  version  print the murk-seal version`)
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "murk-operator", "output prefix (writes <out>.pub and <out>.key)")
	_ = fs.Parse(args)
	pub, priv, err := seal.GenerateKeypair()
	if err != nil {
		return err
	}
	if err := seal.SaveKeypair(*out+".pub", *out+".key", pub, priv); err != nil {
		return err
	}
	return printJSON(map[string]string{"key_id": seal.KeyID(pub), "pub": *out + ".pub", "key": *out + ".key"})
}

func cmdBuild(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	srcPath := fs.String("src", "", "Rust guard source path")
	id := fs.String("id", "", "seal ID (default seal-<finding>)")
	finding := fs.String("finding", "", "finding ID")
	title := fs.String("title", "", "human title")
	tier := fs.Int("tier", 1, "seal tier (1=request, 2=response/stateful, 3=in-process)")
	mode := fs.String("mode", "shadow", "mode: shadow|enforce")
	route := fs.String("route", "", "comma-separated routes: METHOD:/prefix (or /prefix)")
	routeMatch := fs.String("route-match", "prefix", "route match mode: prefix (v0.1 byte prefix) | segment (v0.2+, case-folded, segment boundary)")
	ttl := fs.Duration("ttl", 7*24*time.Hour, "expiry TTL")
	maxFuel := fs.Int64("max-fuel", seal.DefaultLimits().MaxFuel, "max Wasm fuel ops")
	sandbox := fs.Bool("sandbox", false, "compile inside isolated --network=none --read-only Docker container")
	sandboxImage := fs.String("sandbox-image", "", "Docker image for --sandbox (default: ghcr.io/murk-security/murk-seal-rustc:1.83)")
	proofPath := fs.String("proof", "", "optional ProofReceipt JSON file to embed in bundle")
	out := fs.String("out", "guard.mseal", "output .mseal file")
	_ = fs.Parse(args)
	if *srcPath == "" {
		return errors.New("--src required")
	}
	requireSandbox := os.Getenv("MURK_SEAL_REQUIRE_SANDBOX") == "1"
	useSandbox := *sandbox || requireSandbox
	routes, err := parseRoutes(*route, *routeMatch)
	if err != nil {
		return err
	}
	srcBytes, err := os.ReadFile(*srcPath)
	if err != nil {
		return err
	}
	var rawWasm []byte
	if useSandbox {
		rawWasm, err = seal.CompileRustSandboxed(string(srcBytes), *sandboxImage)
	} else {
		rawWasm, err = seal.CompileRust(string(srcBytes))
	}
	if err != nil {
		return err
	}
	var proof *seal.ProofReceipt
	if *proofPath != "" {
		rawProof, err := os.ReadFile(*proofPath)
		if err != nil {
			return fmt.Errorf("read --proof: %w", err)
		}
		var pr seal.ProofReceipt
		if err := json.Unmarshal(rawProof, &pr); err != nil {
			return fmt.Errorf("parse --proof: %w", err)
		}
		proof = &pr
	}
	sealID := *id
	if sealID == "" {
		if *finding != "" {
			sealID = "seal-" + *finding
		} else {
			sealID = "seal-local"
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	lim := seal.DefaultLimits()
	lim.MaxFuel = *maxFuel
	b, rep, err := seal.BuildBundle(seal.Manifest{
		ID: sealID, FindingID: *finding, Title: *title, Tier: *tier, Mode: *mode,
		Routes: routes, Limits: lim, CreatedAt: now, ExpiresAt: now.Add(*ttl),
	}, rawWasm, string(srcBytes), proof)
	if err != nil {
		return err
	}
	if err := seal.WriteBundleFile(*out, b); err != nil {
		return err
	}
	return printJSON(map[string]any{"out": *out, "seal_id": sealID, "wasm_sha256": b.Manifest.WasmSHA256, "verify": rep})
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pubkey := fs.String("pubkey", "", "operator .pub path (if set, verifies Ed25519 signature)")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		return errors.New("bundle path required")
	}
	b, err := seal.ReadBundleFile(fs.Arg(0))
	if err != nil {
		return err
	}
	if *pubkey != "" {
		pub, err := seal.LoadPublicKey(*pubkey)
		if err != nil {
			return err
		}
		_, rep, err := seal.VerifyBundle(b, pub, time.Now())
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"ok": true, "signed": true, "seal_id": b.Manifest.ID, "mode": b.Manifest.Mode, "verify": rep})
	}
	// Static Wasm check only (unsigned dev inspection).
	var rawWasm []byte
	if err := json.Unmarshal([]byte(`"`+b.WasmB64+`"`), &rawWasm); err != nil {
		return err
	}
	_, rep, err := seal.VerifyAndMeter(rawWasm, b.Manifest.Limits)
	if err != nil {
		return err
	}
	return printJSON(map[string]any{"ok": true, "signed": b.Signature != nil, "seal_id": b.Manifest.ID, "verify": rep})
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "operator .key path")
	mode := fs.String("mode", "", "optional mode override: shadow|enforce")
	out := fs.String("out", "", "output path (defaults to in-place)")
	_ = fs.Parse(args)
	if *keyPath == "" || fs.NArg() < 1 {
		return errors.New("usage: murk-seal sign --key <op.key> [--mode enforce] <bundle.mseal>")
	}
	priv, err := seal.LoadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	inPath := fs.Arg(0)
	b, err := seal.ReadBundleFile(inPath)
	if err != nil {
		return err
	}
	if *mode != "" {
		if *mode != "shadow" && *mode != "enforce" {
			return fmt.Errorf("invalid mode %q", *mode)
		}
		b.Manifest.Mode = *mode
	}
	if err := seal.SignBundle(b, priv); err != nil {
		return err
	}
	dest := *out
	if dest == "" {
		dest = inPath
	}
	if err := seal.WriteBundleFile(dest, b); err != nil {
		return err
	}
	return printJSON(map[string]any{"signed": dest, "seal_id": b.Manifest.ID, "mode": b.Manifest.Mode, "key_id": b.Signature.KeyID})
}

func cmdRetire(args []string) error {
	fs := flag.NewFlagSet("retire", flag.ExitOnError)
	id := fs.String("id", "", "seal ID to retire")
	finding := fs.String("finding", "", "finding ID")
	commit := fs.String("commit", "", "verified fix git commit")
	receipt := fs.String("receipt-sha", "", "retest receipt sha256")
	keyPath := fs.String("key", "", "operator .key path")
	out := fs.String("out", "", "output .retire.json path")
	_ = fs.Parse(args)
	if *id == "" || *keyPath == "" {
		return errors.New("--id and --key required")
	}
	priv, err := seal.LoadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	ord := &seal.RetirementOrder{SealID: *id, FindingID: *finding, VerifiedCommit: *commit, RetestReceiptSHA256: *receipt}
	if err := seal.SignRetirement(ord, priv); err != nil {
		return err
	}
	dest := *out
	if dest == "" {
		dest = *id + ".retire.json"
	}
	raw, _ := json.MarshalIndent(ord, "", "  ")
	if err := os.WriteFile(dest, append(raw, '\n'), 0o644); err != nil {
		return err
	}
	return printJSON(map[string]any{"retired_order": dest, "seal_id": ord.SealID, "key_id": ord.Signature.KeyID})
}

func cmdProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	upstreamStr := fs.String("upstream", "", "upstream origin URL (e.g. http://127.0.0.1:3000)")
	listen := fs.String("listen", "127.0.0.1:8080", "proxy listen addr")
	adminListen := fs.String("admin-listen", "", "optional separate local admin listen addr (serves /stats)")
	bundlePath := fs.String("bundle", "", ".mseal file or directory")
	pubkeyPath := fs.String("pubkey", "", "operator .pub path")
	allowUnsigned := fs.Bool("allow-unsigned", false, "DEV ONLY: allow unsigned bundles")
	jwtSecret := fs.String("jwt-secret", os.Getenv("MURK_SEAL_JWT_SECRET"), "HS256 JWT verification secret")
	jwtPubPath := fs.String("jwt-pubkey", os.Getenv("MURK_SEAL_JWT_PUBKEY"), "optional PEM public key path for RS256/ES256/EdDSA JWTs")
	jwtJWKS := fs.String("jwt-jwks", os.Getenv("MURK_SEAL_JWT_JWKS"), "optional OIDC JWKS URL for rotating RS256/ES256/EdDSA keys (Auth0/Clerk/Cognito/Supabase)")
	jwtCookies := fs.String("jwt-cookies", os.Getenv("MURK_SEAL_JWT_COOKIES"), "comma-separated JWT cookie names (default: session,token)")
	trustedHdrs := fs.String("trusted-claim-header", os.Getenv("MURK_SEAL_TRUSTED_CLAIM_HEADERS"), "comma-separated claim=Header pairs from trusted upstream gateway (e.g. ws_id=X-Auth-Workspace)")
	emitShadowHdr := fs.Bool("emit-shadow-header", false, "DEV/STAGING ONLY: emit X-Murk-Seal-Shadow response header on shadow hits (off by default)")
	bypassSecret := fs.String("bypass-secret", os.Getenv("MURK_SEAL_BYPASS_SECRET"), "HMAC bypass secret for retests (prefer --bypass-secret-file: argv is visible in ps)")
	bypassSecretFile := fs.String("bypass-secret-file", os.Getenv("MURK_SEAL_BYPASS_SECRET_FILE"), "file holding the HMAC bypass secret (surrounding whitespace trimmed)")
	bypassAudience := fs.String("bypass-audience", os.Getenv("MURK_SEAL_BYPASS_AUDIENCE"), "require bypass tokens to carry aud=<value> in their scope")
	bypassLegacy := fs.Bool("bypass-allow-legacy-tokens", false, "accept v0.1 bypass tokens without :exp= and lift the 24h exp cap (not recommended)")
	ledgerPath := fs.String("ledger", "", "optional audit ledger JSONL path")
	ledgerKeyPath := fs.String("ledger-key", "", "runtime Ed25519 .key for signing audit ledger")
	_ = fs.Parse(args)

	if *upstreamStr == "" || *bundlePath == "" {
		return errors.New("--upstream and --bundle required")
	}
	secret, err := resolveBypassSecret(fs, *bypassSecret, *bypassSecretFile)
	if err != nil {
		return err
	}
	up, err := url.Parse(*upstreamStr)
	if err != nil {
		return err
	}
	cfg := seal.ProxyConfig{
		Upstream:            up,
		AllowUnsignedDev:    *allowUnsigned,
		JWTSecret:           []byte(*jwtSecret),
		JWTCookieNames:      splitCSV(*jwtCookies),
		TrustedClaimHeaders: parseClaimHeaders(*trustedHdrs),
		EmitShadowHeader:    *emitShadowHdr,
		BypassSecret:        secret,
		BypassAudience:      *bypassAudience,
		BypassAllowLegacy:   *bypassLegacy,
	}
	if *jwtJWKS != "" {
		jwks := seal.NewJWKSCache(*jwtJWKS, nil)
		cfg.JWTKeyFunc = jwks.Resolve
	}
	if *pubkeyPath != "" {
		pub, err := seal.LoadPublicKey(*pubkeyPath)
		if err != nil {
			return err
		}
		cfg.OperatorPubKey = pub
	}
	if *jwtPubPath != "" {
		pemBytes, err := os.ReadFile(*jwtPubPath)
		if err != nil {
			return err
		}
		jp, err := seal.ParseJWTPublicKeyPEM(pemBytes)
		if err != nil {
			return err
		}
		cfg.JWTPublicKey = jp
	}
	if *ledgerPath != "" {
		if *ledgerKeyPath == "" {
			return errors.New("--ledger requires --ledger-key")
		}
		lpriv, err := seal.LoadPrivateKey(*ledgerKeyPath)
		if err != nil {
			return err
		}
		l, err := seal.OpenLedger(*ledgerPath, lpriv)
		if err != nil {
			return err
		}
		cfg.Ledger = l
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	p, err := seal.NewProxy(ctx, cfg)
	if err != nil {
		return err
	}
	defer p.Close(context.Background())

	// Startup stays strict (as in v0.1): every failing file is reported and the proxy exits.
	if err := p.LoadPath(ctx, *bundlePath); err != nil {
		return err
	}

	// Reload on SIGHUP (zero-downtime promotion / retirement). In directory mode a reload
	// unloads seals whose .mseal file was removed; a bad file is logged and skipped while the
	// rest of the directory still applies.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				rep, err := p.Reload(ctx, *bundlePath)
				if err != nil {
					fmt.Fprintf(os.Stderr, "murk-seal: reload %s failed: %v (active seals unchanged)\n", *bundlePath, err)
					continue
				}
				logReload(rep, p.Stats().ActiveSeals)
			}
		}
	}()

	if *adminListen != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(p.Stats())
		})
		adminSrv := &http.Server{
			Addr:              *adminListen,
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() { _ = adminSrv.ListenAndServe() }()
		defer adminSrv.Close()
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
	}()
	fmt.Fprintf(os.Stderr, "murk-seal proxy listening on %s -> %s (seals=%v)\n", *listen, *upstreamStr, p.Stats().ActiveSeals)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func cmdPush(args []string) error {
	fs := flag.NewFlagSet("push", flag.ExitOnError)
	reg := fs.String("registry", "", "OCI registry base URL")
	repo := fs.String("repo", "", "repository name")
	tag := fs.String("tag", "latest", "artifact tag")
	tok := fs.String("token", os.Getenv("MURK_OCI_TOKEN"), "bearer token")
	_ = fs.Parse(args)
	if *reg == "" || *repo == "" || fs.NArg() < 1 {
		return errors.New("usage: murk-seal push --registry <url> --repo <r> --tag <t> <bundle.mseal>")
	}
	b, err := seal.ReadBundleFile(fs.Arg(0))
	if err != nil {
		return err
	}
	digest, err := seal.OCIPush(context.Background(), *reg, *repo, *tag, *tok, b)
	if err != nil {
		return err
	}
	return printJSON(map[string]string{"pushed": *repo + ":" + *tag, "digest": digest})
}

func cmdPull(args []string) error {
	fs := flag.NewFlagSet("pull", flag.ExitOnError)
	reg := fs.String("registry", "", "OCI registry base URL")
	repo := fs.String("repo", "", "repository name")
	ref := fs.String("ref", "latest", "tag or digest")
	tok := fs.String("token", os.Getenv("MURK_OCI_TOKEN"), "bearer token")
	out := fs.String("out", "pulled.mseal", "output path")
	_ = fs.Parse(args)
	if *reg == "" || *repo == "" {
		return errors.New("--registry and --repo required")
	}
	b, err := seal.OCIPull(context.Background(), *reg, *repo, *ref, *tok)
	if err != nil {
		return err
	}
	if err := seal.WriteBundleFile(*out, b); err != nil {
		return err
	}
	return printJSON(map[string]string{"pulled": *out, "seal_id": b.Manifest.ID, "wasm_sha256": b.Manifest.WasmSHA256})
}

func cmdAudit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	pubkey := fs.String("pubkey", "", "runtime ledger .pub path")
	_ = fs.Parse(args)
	if *pubkey == "" || fs.NArg() < 1 {
		return errors.New("usage: murk-seal audit --pubkey <runtime.pub> <ledger.jsonl>")
	}
	pub, err := seal.LoadPublicKey(*pubkey)
	if err != nil {
		return err
	}
	n, err := seal.VerifyLedger(fs.Arg(0), pub)
	if err != nil {
		return err
	}
	return printJSON(map[string]any{"ok": true, "entries_verified": n})
}

func cmdEval(args []string) error {
	fs := flag.NewFlagSet("eval", flag.ExitOnError)
	bundlePath := fs.String("bundle", "", ".mseal bundle path")
	jwtSecret := fs.String("jwt-secret", os.Getenv("MURK_SEAL_JWT_SECRET"), "HS256 JWT verification secret")
	_ = fs.Parse(args)
	if *bundlePath == "" {
		return errors.New("--bundle required")
	}
	b, err := seal.ReadBundleFile(*bundlePath)
	if err != nil {
		return err
	}
	var rawWasm []byte
	if err := json.Unmarshal([]byte(`"`+b.WasmB64+`"`), &rawWasm); err != nil {
		return err
	}
	ctx := context.Background()
	stateStore := seal.NewStateStore(1024)
	eng, err := seal.NewEngine(ctx, b.Manifest.Limits, stateStore)
	if err != nil {
		return err
	}
	defer eng.Close(ctx)
	cs, err := eng.Compile(ctx, rawWasm, b.Manifest.Limits)
	if err != nil {
		return err
	}
	defer cs.Close(ctx)

	type probeIn struct {
		Method              string            `json:"method"`
		Path                string            `json:"path"`
		Query               string            `json:"query"`
		Headers             map[string]string `json:"headers"`
		Cookies             map[string]string `json:"cookies"`
		Body                string            `json:"body"`
		RespStatus          int               `json:"resp_status"`
		RespHeaders         map[string]string `json:"resp_headers"`
		RespBody            string            `json:"resp_body"`
		JWTClaims           map[string]any    `json:"jwt_claims"`
		TrustedClaimHeaders map[string]string `json:"trusted_claim_headers"`
		ResetState          bool              `json:"reset_state"`
	}
	var probes []probeIn
	if err := json.NewDecoder(os.Stdin).Decode(&probes); err != nil {
		return err
	}
	type probeOut struct {
		Matched       bool   `json:"matched"`
		Denied        bool   `json:"denied"`
		Status        int    `json:"status"`
		Reason        string `json:"reason,omitempty"`
		ReqBody       string `json:"req_body,omitempty"`
		RespBody      string `json:"resp_body,omitempty"`
		Mutated       bool   `json:"mutated"`
		FuelUsed      int64  `json:"fuel_used"`
		FuelExhausted bool   `json:"fuel_exhausted,omitempty"`
		Error         string `json:"error,omitempty"`
	}
	results := make([]probeOut, 0, len(probes))
	for _, p := range probes {
		if p.ResetState {
			stateStore.Reset()
		}
		method := p.Method
		if method == "" {
			method = "GET"
		}
		norm := seal.CanonicalPath(p.Path)
		matched := len(b.Manifest.Routes) == 0
		for _, rr := range b.Manifest.Routes {
			if rr.Matches(method, norm) {
				matched = true
				break
			}
		}
		if !matched {
			results = append(results, probeOut{Matched: false, Status: p.RespStatus, ReqBody: p.Body, RespBody: p.RespBody})
			continue
		}
		hdrs := http.Header{}
		for k, v := range p.Headers {
			hdrs.Set(k, v)
		}
		respHdrs := http.Header{}
		for k, v := range p.RespHeaders {
			respHdrs.Set(k, v)
		}
		cookies := map[string]string{}
		for k, v := range p.Cookies {
			cookies[k] = v
		}
		if rawCookie := hdrs.Get("Cookie"); rawCookie != "" {
			for _, part := range strings.Split(rawCookie, ";") {
				if eq := strings.IndexByte(part, '='); eq > 0 {
					ck := strings.TrimSpace(part[:eq])
					cv := strings.TrimSpace(part[eq+1:])
					if ck != "" {
						if _, exists := cookies[ck]; !exists {
							cookies[ck] = cv
						}
					}
				}
			}
		}
		claims := p.JWTClaims
		if claims == nil && len(*jwtSecret) > 0 {
			tok := ""
			if auth := hdrs.Get("Authorization"); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
				tok = strings.TrimSpace(auth[7:])
			} else {
				for _, cname := range []string{"session", "token"} {
					if cv, ok := cookies[cname]; ok && cv != "" {
						tok = cv
						break
					}
				}
			}
			if tok != "" {
				if c, ok := seal.VerifyHS256JWT(tok, []byte(*jwtSecret)); ok {
					claims = c
				}
			}
		}
		if len(p.TrustedClaimHeaders) > 0 {
			if claims == nil {
				claims = map[string]any{}
			}
			for claim, hdrName := range p.TrustedClaimHeaders {
				if v := hdrs.Get(hdrName); v != "" {
					claims[claim] = v
				}
			}
		}
		qv, _ := url.ParseQuery(p.Query)
		ec := &seal.ExecContext{
			Method: method, RawPath: p.Path, NormPath: norm, RawQuery: p.Query, Query: qv,
			ReqHeaders: hdrs, ReqBody: []byte(p.Body), Cookies: cookies, JWTClaims: claims,
			RespStatus: p.RespStatus, RespHeaders: respHdrs, RespBody: []byte(p.RespBody),
		}
		out := probeOut{Matched: true, Status: p.RespStatus}
		if cs.HasHook(seal.HookRequest) {
			res, err := cs.Eval(ctx, seal.HookRequest, ec)
			out.FuelUsed += res.FuelUsed
			out.FuelExhausted = out.FuelExhausted || res.FuelExhausted
			if err != nil {
				out.Denied, out.Status, out.Error = true, http.StatusForbidden, err.Error()
			}
		}
		if !ec.Denied && out.Error == "" && cs.HasHook(seal.HookResponse) && p.RespStatus > 0 {
			res, err := cs.Eval(ctx, seal.HookResponse, ec)
			out.FuelUsed += res.FuelUsed
			out.FuelExhausted = out.FuelExhausted || res.FuelExhausted
			if err != nil {
				out.Denied, out.Status, out.Error = true, http.StatusForbidden, err.Error()
			}
		}
		if ec.Denied {
			out.Denied, out.Status, out.Reason = true, ec.DenyStatus, ec.DenyReason
		} else {
			out.ReqBody, out.RespBody = string(ec.ReqBody), string(ec.RespBody)
			out.Mutated = ec.ReqBodyMutated || ec.RespBodyMutated
		}
		results = append(results, out)
	}
	return printJSON(results)
}

func logReload(rep *seal.ReloadReport, active []string) {
	fmt.Fprintf(os.Stderr, "murk-seal: reload: loaded=%v unchanged=%d unloaded=%v retired=%v errors=%d active=%v\n",
		rep.Loaded, len(rep.Unchanged), rep.Unloaded, rep.Retired, len(rep.Errors), active)
	for _, e := range rep.Errors {
		fmt.Fprintf(os.Stderr, "murk-seal: reload: skipped %s: %s\n", e.File, e.Err)
	}
}

// resolveBypassSecret returns the bypass secret from --bypass-secret-file (preferred, so it
// is not visible in ps) or --bypass-secret / $MURK_SEAL_BYPASS_SECRET. Setting both the file
// and an explicit --bypass-secret flag is an error.
func resolveBypassSecret(fs *flag.FlagSet, inline, file string) ([]byte, error) {
	if file == "" {
		return []byte(inline), nil
	}
	explicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "bypass-secret" {
			explicit = true
		}
	})
	if explicit {
		return nil, errors.New("use either --bypass-secret or --bypass-secret-file, not both")
	}
	return readSecretFile(file)
}

func readSecretFile(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("bypass secret file: %w", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "murk-seal: warning: %s is readable by group/others (chmod 600 recommended)\n", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("bypass secret file: %w", err)
	}
	sec := strings.TrimSpace(string(raw))
	if sec == "" {
		return nil, fmt.Errorf("bypass secret file %s is empty", path)
	}
	return []byte(sec), nil
}

func cmdBypassToken(args []string) error {
	fs := flag.NewFlagSet("bypass-token", flag.ExitOnError)
	secretInline := fs.String("secret", os.Getenv("MURK_SEAL_BYPASS_SECRET"), "HMAC bypass secret (prefer --secret-file)")
	secretFile := fs.String("secret-file", "", "file holding the HMAC bypass secret")
	scope := fs.String("scope", "", "token scope, e.g. run:<run-id> (must not contain exp=/aud= components)")
	aud := fs.String("aud", "", "optional audience bound into the scope as aud=<value>")
	ttl := fs.Duration("ttl", time.Hour, "token lifetime (max 24h)")
	_ = fs.Parse(args)
	if strings.TrimSpace(*scope) == "" {
		return errors.New("--scope required")
	}
	for _, part := range strings.Split(*scope, ":") {
		if strings.HasPrefix(part, "exp=") || strings.HasPrefix(part, "aud=") {
			return errors.New("--scope must not contain exp= or aud= components (use --ttl / --aud)")
		}
	}
	if *ttl <= 0 || *ttl > seal.MaxBypassTokenTTL {
		return fmt.Errorf("--ttl must be in (0, %s]", seal.MaxBypassTokenTTL)
	}
	var secret []byte
	if *secretFile != "" {
		s, err := readSecretFile(*secretFile)
		if err != nil {
			return err
		}
		secret = s
	} else {
		secret = []byte(*secretInline)
	}
	if len(secret) == 0 {
		return errors.New("--secret-file (or --secret / $MURK_SEAL_BYPASS_SECRET) required")
	}
	sc := *scope
	if *aud != "" {
		sc += ":aud=" + *aud
	}
	fmt.Println(seal.SignBypassTokenWithExpiry(secret, sc, time.Now().Add(*ttl)))
	return nil
}

func cmdVersion(args []string) error {
	fs := flag.NewFlagSet("version", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "machine-readable output")
	_ = fs.Parse(args)
	if !*asJSON {
		fmt.Printf("murk-seal %s\n", seal.Version)
		return nil
	}
	return printJSON(map[string]any{
		"version":        seal.Version,
		"bundle_version": seal.BundleVersion,
		"features":       seal.Features(),
	})
}

// parseRoutes parses "METHOD:/prefix,/prefix2" with the given match mode ("prefix" maps to
// the legacy empty mode so v0.1-style bundles stay byte-identical).
func parseRoutes(spec, match string) ([]seal.RouteRule, error) {
	switch match {
	case "", "prefix":
		match = seal.RouteMatchPrefix
	case seal.RouteMatchSegment:
	default:
		return nil, fmt.Errorf("unknown route match mode %q (want prefix or segment)", match)
	}
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	var out []seal.RouteRule
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		rr := seal.RouteRule{PathPrefix: part, Match: match}
		if i := strings.IndexByte(part, ':'); i > 0 {
			rr.Methods = []string{strings.ToUpper(strings.TrimSpace(part[:i]))}
			rr.PathPrefix = strings.TrimSpace(part[i+1:])
		}
		if err := rr.Validate(); err != nil {
			return nil, err
		}
		out = append(out, rr)
	}
	return out, nil
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseClaimHeaders(spec string) map[string]string {
	if strings.TrimSpace(spec) == "" {
		return nil
	}
	out := map[string]string{}
	for _, part := range strings.Split(spec, ",") {
		i := strings.IndexByte(part, '=')
		if i <= 0 {
			continue
		}
		k := strings.TrimSpace(part[:i])
		v := strings.TrimSpace(part[i+1:])
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }

func printJSON(v any) error { return writeJSON(os.Stdout, v) }

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
