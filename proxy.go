package seal

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Request header carrying a retest bypass token, and the response headers ("signals") the
// proxy emits so a retest can tell a seal decision, a bypass and a plain upstream response apart.
const (
	BypassHeader         = "X-Murk-Seal-Bypass"          // request: HMAC bypass token (never forwarded upstream)
	HeaderSeal           = "X-Murk-Seal"                 // response: a seal denied this request (<seal id> or "*")
	HeaderMutated        = "X-Murk-Seal-Mutated"         // response: enforcing seal(s) rewrote the request/response (<ids>)
	HeaderBypassed       = "X-Murk-Seal-Bypassed"        // response: "1" when a bypass token was honoured
	HeaderBypassRejected = "X-Murk-Seal-Bypass-Rejected" // response: expired | invalid | unconfigured
	HeaderVersion        = "X-Murk-Seal-Version"         // response: proxy version, on bypassed responses only
	HeaderShadow         = "X-Murk-Seal-Shadow"          // response: opt-in debug header listing shadow hits
)

// ProxyConfig configures the live Murk Seal HTTP reverse proxy.
type ProxyConfig struct {
	Upstream            *url.URL
	OperatorPubKey      ed25519.PublicKey
	AllowUnsignedDev    bool                                   // ONLY for local dev/testing; production MUST verify OperatorPubKey
	JWTSecret           []byte                                 // HS256 secret for verified JWT_CLAIM extraction (fail-closed if empty)
	JWTPublicKey        crypto.PublicKey                       // optional RS256/ES256/EdDSA static public key
	JWTKeyFunc          func(kid string) (crypto.PublicKey, bool) // optional rotating JWKS resolver
	JWTCookieNames      []string                               // cookie names checked for JWTs (default: ["session", "token"])
	TrustedClaimHeaders map[string]string                      // optional claim -> trusted upstream header (e.g. "ws_id": "X-Auth-Workspace")
	BypassSecret        []byte                                 // HMAC key authenticating X-Murk-Seal-Bypass for retesting
	BypassAudience      string                                 // optional: tokens must carry ":aud=<BypassAudience>"
	BypassAllowLegacy   bool                                   // accept v0.1 tokens without ":exp=" (and lift the 24h cap)
	EmitShadowHeader    bool                                   // opt-in debug header X-Murk-Seal-Shadow (OFF by default in prod to avoid leaking unblocked vuln IDs)
	Ledger              *Ledger
	Limits              Limits
	Transport           http.RoundTripper
}

type activeSeal struct {
	bundle   *Bundle
	compiled *CompiledSeal
}

// ProxyStats exposes live counters for shadow telemetry and benchmarks.
type ProxyStats struct {
	Requests      int64    `json:"requests"`
	ShadowHits    int64    `json:"shadow_hits"`
	EnforceBlocks int64    `json:"enforce_blocks"`
	Mutations     int64    `json:"mutations"`
	Bypassed      int64    `json:"bypassed"`
	BypassRejects int64    `json:"bypass_rejected"`
	FuelTraps     int64    `json:"fuel_traps"`
	PeakFuel      int64    `json:"peak_fuel"`
	ActiveSeals   []string `json:"active_seals"`
}

// Proxy intercepts HTTP traffic in front of an origin, executing verified Wasm seals.
// Unguarded routes stream transparently through httputil.ReverseProxy (supporting WebSockets,
// SSE with instant flushing, and arbitrarily large uploads/downloads with no whole-request timeout).
type Proxy struct {
	cfg    ProxyConfig
	client *http.Client
	rp     *httputil.ReverseProxy
	engine *Engine

	mu      sync.RWMutex
	seals   map[string]*activeSeal
	retired map[string]struct{} // prevents stale .mseal files from resurrecting a retired seal on reload

	requests      atomic.Int64
	shadowHits    atomic.Int64
	enforceBlocks atomic.Int64
	mutations     atomic.Int64
	bypassed      atomic.Int64
	bypassRejects atomic.Int64
	fuelTraps     atomic.Int64
	peakFuel      atomic.Int64
}

func NewProxy(ctx context.Context, cfg ProxyConfig) (*Proxy, error) {
	if cfg.Upstream == nil {
		return nil, errors.New("upstream URL required")
	}
	if !cfg.AllowUnsignedDev && len(cfg.OperatorPubKey) != ed25519.PublicKeySize {
		return nil, errors.New("operator public key required (fail-closed; set AllowUnsignedDev only for local dev)")
	}
	cfg.Limits = cfg.Limits.withDefaults()
	if len(cfg.JWTCookieNames) == 0 {
		cfg.JWTCookieNames = []string{"session", "token"}
	}
	eng, err := NewEngine(ctx, cfg.Limits, NewStateStore(10_000))
	if err != nil {
		return nil, err
	}
	tr := cfg.Transport
	if tr == nil {
		// No whole-request client timeout so SSE, WebSockets, and large downloads never get cut off;
		// dial and TLS handshake timeouts still protect against dead upstreams.
		dt := http.DefaultTransport.(*http.Transport).Clone()
		dt.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		dt.TLSHandshakeTimeout = 10 * time.Second
		tr = dt
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // stay transparent on redirects
		},
	}
	up := *cfg.Upstream
	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1, // flush SSE / streaming chunks immediately
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&up)
			pr.Out.Header.Del(BypassHeader) // never leak bypass header upstream
			pr.SetXForwarded()
		},
	}
	return &Proxy{
		cfg:     cfg,
		client:  client,
		rp:      rp,
		engine:  eng,
		seals:   make(map[string]*activeSeal),
		retired: make(map[string]struct{}),
	}, nil
}

func (p *Proxy) Close(ctx context.Context) error {
	p.mu.Lock()
	for id, s := range p.seals {
		_ = s.compiled.Close(ctx)
		delete(p.seals, id)
	}
	p.mu.Unlock()
	return p.engine.Close(ctx)
}

// LoadBundle verifies (signature + TTL + hash + static Wasm verifier) and atomically activates a bundle.
func (p *Proxy) LoadBundle(ctx context.Context, b *Bundle) error {
	if b == nil {
		return errors.New("nil bundle")
	}
	var rawWasm []byte
	var err error
	if p.cfg.AllowUnsignedDev && b.Signature == nil {
		rawWasm, err = decodeUnsignedDev(b)
	} else {
		rawWasm, _, err = VerifyBundle(b, p.cfg.OperatorPubKey, time.Now())
	}
	if err != nil {
		_, _ = p.cfg.Ledger.Append("reject", b.Manifest.ID, b.Manifest.FindingID, b.Manifest.WasmSHA256, err.Error())
		return err
	}
	cs, err := p.engine.Compile(ctx, rawWasm, b.Manifest.Limits)
	if err != nil {
		_, _ = p.cfg.Ledger.Append("reject", b.Manifest.ID, b.Manifest.FindingID, b.Manifest.WasmSHA256, err.Error())
		return err
	}
	p.mu.Lock()
	if _, wasRetired := p.retired[b.Manifest.ID]; wasRetired {
		p.mu.Unlock()
		_ = cs.Close(ctx)
		return fmt.Errorf("seal %s was already retired", b.Manifest.ID)
	}
	old := p.seals[b.Manifest.ID]
	p.seals[b.Manifest.ID] = &activeSeal{bundle: b, compiled: cs}
	p.mu.Unlock()
	if old != nil {
		_ = old.compiled.Close(ctx)
	}
	_, _ = p.cfg.Ledger.Append("load", b.Manifest.ID, b.Manifest.FindingID, b.Manifest.WasmSHA256, "mode="+b.Manifest.Mode)
	return nil
}

func decodeUnsignedDev(b *Bundle) ([]byte, error) {
	if b.Version != BundleVersion {
		return nil, errors.New("unsupported bundle version")
	}
	decoded, err := base64.StdEncoding.DecodeString(b.WasmB64)
	if err != nil {
		return nil, err
	}
	if b.Manifest.WasmSHA256 != "" && sha256Hex(decoded) != b.Manifest.WasmSHA256 {
		return nil, errors.New("wasm_sha256 mismatch")
	}
	return decoded, nil
}

// Retire verifies a signed RetirementOrder and atomically unloads the seal.
func (p *Proxy) Retire(ctx context.Context, ord *RetirementOrder) error {
	if !p.cfg.AllowUnsignedDev || ord.Signature != nil {
		if err := VerifyRetirement(ord, p.cfg.OperatorPubKey); err != nil {
			_, _ = p.cfg.Ledger.Append("reject", ord.SealID, ord.FindingID, "", "retire: "+err.Error())
			return err
		}
	}
	p.mu.Lock()
	p.retired[ord.SealID] = struct{}{}
	old, ok := p.seals[ord.SealID]
	if ok {
		delete(p.seals, ord.SealID)
	}
	p.mu.Unlock()
	if ok {
		_ = old.compiled.Close(ctx)
		_, _ = p.cfg.Ledger.Append("retire", ord.SealID, ord.FindingID, old.bundle.Manifest.WasmSHA256, "commit="+ord.VerifiedCommit)
	}
	return nil
}

// LoadPath loads either a single .mseal file or all *.mseal (and applies *.retire.json) in a directory.
func (p *Proxy) LoadPath(ctx context.Context, path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		b, err := ReadBundleFile(path)
		if err != nil {
			return err
		}
		return p.LoadBundle(ctx, b)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	retired := map[string]*RetirementOrder{}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".retire.json") {
			raw, err := os.ReadFile(filepath.Join(path, e.Name()))
			if err != nil {
				return err
			}
			var ord RetirementOrder
			if err := json.Unmarshal(raw, &ord); err != nil {
				return err
			}
			if err := VerifyRetirement(&ord, p.cfg.OperatorPubKey); err != nil && !p.cfg.AllowUnsignedDev {
				return err
			}
			retired[ord.SealID] = &ord
		}
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".mseal") {
			continue
		}
		b, err := ReadBundleFile(filepath.Join(path, e.Name()))
		if err != nil {
			return err
		}
		if ord, ok := retired[b.Manifest.ID]; ok {
			_ = p.Retire(ctx, ord)
			continue
		}
		if err := p.LoadBundle(ctx, b); err != nil {
			return err
		}
	}
	for _, ord := range retired {
		_ = p.Retire(ctx, ord)
	}
	return nil
}

func (p *Proxy) Stats() ProxyStats {
	p.mu.RLock()
	ids := make([]string, 0, len(p.seals))
	for id := range p.seals {
		ids = append(ids, id)
	}
	p.mu.RUnlock()
	sort.Strings(ids)
	return ProxyStats{
		Requests:      p.requests.Load(),
		ShadowHits:    p.shadowHits.Load(),
		EnforceBlocks: p.enforceBlocks.Load(),
		Mutations:     p.mutations.Load(),
		Bypassed:      p.bypassed.Load(),
		BypassRejects: p.bypassRejects.Load(),
		FuelTraps:     p.fuelTraps.Load(),
		PeakFuel:      p.peakFuel.Load(),
		ActiveSeals:   ids,
	}
}

func (p *Proxy) updatePeakFuel(used int64) {
	for {
		cur := p.peakFuel.Load()
		if used <= cur || p.peakFuel.CompareAndSwap(cur, used) {
			return
		}
	}
}

func (p *Proxy) matchingSeals(method, normPath string, now time.Time) []*activeSeal {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []*activeSeal
	for _, s := range p.seals {
		if !s.bundle.Manifest.ExpiresAt.IsZero() && now.After(s.bundle.Manifest.ExpiresAt) {
			continue
		}
		if len(s.bundle.Manifest.Routes) == 0 {
			out = append(out, s)
			continue
		}
		for _, rr := range s.bundle.Manifest.Routes {
			if rr.Matches(method, normPath) {
				out = append(out, s)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].bundle.Manifest.ID < out[j].bundle.Manifest.ID })
	return out
}

func (p *Proxy) extractVerifiedClaims(r *http.Request, cookies map[string]string) map[string]any {
	var claims map[string]any
	jv := JWTVerifier{
		HS256Secret: p.cfg.JWTSecret,
		PublicKey:   p.cfg.JWTPublicKey,
		KeyFunc:     p.cfg.JWTKeyFunc,
	}
	if jv.Configured() {
		tok := ""
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			tok = strings.TrimSpace(auth[7:])
		} else {
			for _, name := range p.cfg.JWTCookieNames {
				if c, ok := cookies[name]; ok && c != "" {
					tok = c
					break
				}
			}
		}
		if tok != "" {
			if c, ok := jv.Verify(tok, time.Now()); ok {
				claims = c
			}
		}
	}
	if len(p.cfg.TrustedClaimHeaders) > 0 {
		if claims == nil {
			claims = map[string]any{}
		}
		for claim, hdr := range p.cfg.TrustedClaimHeaders {
			if v := r.Header.Get(hdr); v != "" {
				claims[claim] = v
			}
		}
	}
	return claims
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.requests.Add(1)
	now := time.Now()

	// Authenticated bypass for permanent-fix retest verification (fail-closed): a rejected
	// token is reported in X-Murk-Seal-Bypass-Rejected and the request is sealed as usual.
	if tok := r.Header.Get(BypassHeader); tok != "" {
		pol := BypassPolicy{Secret: p.cfg.BypassSecret, Audience: p.cfg.BypassAudience, AllowLegacy: p.cfg.BypassAllowLegacy}
		scope, reject := pol.Verify(tok, now)
		if reject == "" {
			p.bypassed.Add(1)
			_, _ = p.cfg.Ledger.Append("bypass", "*", "", "", "scope="+scope+" path="+r.URL.Path)
			w.Header().Set(HeaderBypassed, "1")
			w.Header().Set(HeaderVersion, Version)
			p.rp.ServeHTTP(w, r)
			return
		}
		p.bypassRejects.Add(1)
		_, _ = p.cfg.Ledger.Append("bypass_reject", "*", "", "", "reason="+reject+" path="+r.URL.Path)
		w.Header().Set(HeaderBypassRejected, reject)
	}

	normPath := CanonicalPath(r.URL.Path)
	matched := p.matchingSeals(r.Method, normPath, now)
	if len(matched) == 0 {
		// Unguarded route: stream transparently via httputil.ReverseProxy (WebSockets, SSE, large downloads).
		p.rp.ServeHTTP(w, r)
		return
	}

	hasEnforceReq := false
	hasEnforceResp := false
	needRespHook := false
	for _, s := range matched {
		if s.compiled.HasHook(HookRequest) && s.bundle.Manifest.Mode == "enforce" {
			hasEnforceReq = true
		}
		if s.compiled.HasHook(HookResponse) {
			needRespHook = true
			if s.bundle.Manifest.Mode == "enforce" {
				hasEnforceResp = true
			}
		}
	}

	maxBody := p.cfg.Limits.MaxBodyBytes
	var reqBody []byte
	if r.Body != nil {
		reqBody, _ = io.ReadAll(io.LimitReader(r.Body, int64(maxBody)+1))
		if len(reqBody) > maxBody {
			if hasEnforceReq {
				_ = r.Body.Close()
				p.enforceBlocks.Add(1)
				_, _ = p.cfg.Ledger.Append("enforce_block", "*", "", "", "oversized req body exceeded seal buffer limit: "+normPath)
				w.Header().Set(HeaderSeal, "*")
				http.Error(w, "request body exceeds seal buffer limit", http.StatusRequestEntityTooLarge)
				return
			}
			// Shadow-only route with oversized request body: stitch stream back together and forward with zero disruption.
			_, _ = p.cfg.Ledger.Append("shadow_skip", "*", "", "", "oversized req body: "+normPath)
			r2 := r.Clone(r.Context())
			r2.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(reqBody), r.Body), r.Body}
			p.rp.ServeHTTP(w, r2)
			return
		}
		_ = r.Body.Close()
	}

	cookies := map[string]string{}
	for _, c := range r.Cookies() {
		cookies[c.Name] = c.Value
	}
	claims := p.extractVerifiedClaims(r, cookies)

	reqHeaders := r.Header.Clone()
	reqHeaders.Del(BypassHeader) // never leak bypass header upstream

	var shadowIDs []string
	// IDs of enforcing seals that rewrote the request or response; reported in
	// X-Murk-Seal-Mutated on whatever response is finally written.
	var mutatedIDs []string
	markMutated := func(s *activeSeal, phase string) {
		id := s.bundle.Manifest.ID
		p.mutations.Add(1)
		_, _ = p.cfg.Ledger.Append("enforce_mutate", id, s.bundle.Manifest.FindingID, s.bundle.Manifest.WasmSHA256,
			fmt.Sprintf("%s %s %s", phase, r.Method, normPath))
		for _, x := range mutatedIDs {
			if x == id {
				return
			}
		}
		mutatedIDs = append(mutatedIDs, id)
		sort.Strings(mutatedIDs)
		w.Header().Set(HeaderMutated, strings.Join(mutatedIDs, ","))
	}

	// ── Request phase ──
	for _, s := range matched {
		if !s.compiled.HasHook(HookRequest) {
			continue
		}
		ec := &ExecContext{
			Method:     r.Method,
			RawPath:    r.URL.Path,
			NormPath:   normPath,
			RawQuery:   r.URL.RawQuery,
			Query:      r.URL.Query(),
			ReqHeaders: reqHeaders.Clone(),
			ReqBody:    append([]byte(nil), reqBody...),
			Cookies:    cookies,
			JWTClaims:  claims,
		}
		res, err := s.compiled.Eval(r.Context(), HookRequest, ec)
		p.updatePeakFuel(res.FuelUsed)
		if err != nil {
			if res.FuelExhausted {
				p.fuelTraps.Add(1)
				_, _ = p.cfg.Ledger.Append("fuel_trap", s.bundle.Manifest.ID, s.bundle.Manifest.FindingID, s.bundle.Manifest.WasmSHA256, err.Error())
			}
			if s.bundle.Manifest.Mode == "enforce" {
				p.enforceBlocks.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set(HeaderSeal, s.bundle.Manifest.ID)
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write(denyJSON("request blocked by security seal"))
				return
			}
			continue
		}
		if ec.Denied {
			if s.bundle.Manifest.Mode == "shadow" {
				p.shadowHits.Add(1)
				shadowIDs = append(shadowIDs, s.bundle.Manifest.ID)
				_, _ = p.cfg.Ledger.Append("shadow_hit", s.bundle.Manifest.ID, s.bundle.Manifest.FindingID, s.bundle.Manifest.WasmSHA256,
					fmt.Sprintf("req %s %s -> %d %s", r.Method, normPath, ec.DenyStatus, ec.DenyReason))
				continue
			}
			p.enforceBlocks.Add(1)
			_, _ = p.cfg.Ledger.Append("enforce_block", s.bundle.Manifest.ID, s.bundle.Manifest.FindingID, s.bundle.Manifest.WasmSHA256,
				fmt.Sprintf("req %s %s -> %d %s", r.Method, normPath, ec.DenyStatus, ec.DenyReason))
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(HeaderSeal, s.bundle.Manifest.ID)
			w.WriteHeader(ec.DenyStatus)
			_, _ = w.Write(denyJSON(ec.DenyReason))
			return
		}
		if s.bundle.Manifest.Mode == "enforce" {
			changed := applyHeaderSets(reqHeaders, ec.SetReqHeaders)
			if ec.ReqBodyMutated && !bytes.Equal(ec.ReqBody, reqBody) {
				reqBody = ec.ReqBody
				changed = true
			}
			if changed {
				markMutated(s, "req")
			}
		} else if ec.ReqBodyMutated {
			p.shadowHits.Add(1)
			shadowIDs = append(shadowIDs, s.bundle.Manifest.ID)
			_, _ = p.cfg.Ledger.Append("shadow_hit", s.bundle.Manifest.ID, s.bundle.Manifest.FindingID, s.bundle.Manifest.WasmSHA256,
				fmt.Sprintf("req-mutate %s %s", r.Method, normPath))
		}
	}

	if !needRespHook {
		if p.cfg.EmitShadowHeader && len(shadowIDs) > 0 {
			w.Header().Set(HeaderShadow, strings.Join(shadowIDs, ","))
		}
		r2 := r.Clone(r.Context())
		r2.Header = reqHeaders
		r2.Body = io.NopCloser(bytes.NewReader(reqBody))
		r2.ContentLength = int64(len(reqBody))
		r2.Header.Del("Content-Length")
		p.rp.ServeHTTP(w, r2)
		return
	}

	// ── Forward to upstream and run Response phase ──
	// Request uncompressed upstream body so response-phase guards inspect real JSON, not gzip bytes.
	upHeaders := reqHeaders.Clone()
	upHeaders.Set("Accept-Encoding", "identity")
	upResp, err := p.doUpstream(r, upHeaders, reqBody)
	if err != nil {
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()

	respHeaders := upResp.Header.Clone()
	ce := strings.ToLower(strings.TrimSpace(respHeaders.Get("Content-Encoding")))
	var respBody []byte
	var oversized bool
	switch ce {
	case "", "identity":
		respBody, _ = io.ReadAll(io.LimitReader(upResp.Body, int64(maxBody)+1))
		oversized = len(respBody) > maxBody
	case "gzip":
		gr, gerr := gzip.NewReader(io.LimitReader(upResp.Body, int64(maxBody)+1))
		if gerr != nil {
			if hasEnforceResp {
				p.enforceBlocks.Add(1)
				_, _ = p.cfg.Ledger.Append("enforce_block", "*", "", "", "upstream gzip decode failed: "+normPath)
				w.Header().Set(HeaderSeal, "*")
				http.Error(w, "upstream gzip decode failed under security seal", http.StatusBadGateway)
				return
			}
		} else {
			respBody, _ = io.ReadAll(io.LimitReader(gr, int64(maxBody)+1))
			_ = gr.Close()
			oversized = len(respBody) > maxBody
			respHeaders.Del("Content-Encoding")
		}
	default:
		// Unsupported compression (e.g. br/zstd) cannot be inspected: fail-closed in enforce mode.
		if hasEnforceResp {
			p.enforceBlocks.Add(1)
			_, _ = p.cfg.Ledger.Append("enforce_block", "*", "", "", "unsupported content-encoding: "+ce)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(HeaderSeal, "*")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(denyJSON("uninspectable response encoding blocked by security seal"))
			return
		}
		respBody, _ = io.ReadAll(io.LimitReader(upResp.Body, int64(maxBody)+1))
	}
	if oversized {
		if hasEnforceResp {
			p.enforceBlocks.Add(1)
			_, _ = p.cfg.Ledger.Append("enforce_block", "*", "", "", "oversized response body exceeded seal buffer limit")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(HeaderSeal, "*")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(denyJSON("oversized response blocked by security seal"))
			return
		}
		// Shadow mode: stream full response without dropping live traffic.
		copyHeaders(w.Header(), respHeaders)
		w.Header().Del("Content-Length")
		w.WriteHeader(upResp.StatusCode)
		_, _ = w.Write(respBody)
		_, _ = io.Copy(w, upResp.Body)
		return
	}

	for _, s := range matched {
		if !s.compiled.HasHook(HookResponse) {
			continue
		}
		ec := &ExecContext{
			Method:      r.Method,
			RawPath:     r.URL.Path,
			NormPath:    normPath,
			RawQuery:    r.URL.RawQuery,
			Query:       r.URL.Query(),
			ReqHeaders:  reqHeaders.Clone(),
			ReqBody:     reqBody,
			Cookies:     cookies,
			JWTClaims:   claims,
			RespStatus:  upResp.StatusCode,
			RespHeaders: respHeaders.Clone(),
			RespBody:    append([]byte(nil), respBody...),
		}
		res, err := s.compiled.Eval(r.Context(), HookResponse, ec)
		p.updatePeakFuel(res.FuelUsed)
		if err != nil {
			if res.FuelExhausted {
				p.fuelTraps.Add(1)
				_, _ = p.cfg.Ledger.Append("fuel_trap", s.bundle.Manifest.ID, s.bundle.Manifest.FindingID, s.bundle.Manifest.WasmSHA256, err.Error())
			}
			if s.bundle.Manifest.Mode == "enforce" {
				p.enforceBlocks.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set(HeaderSeal, s.bundle.Manifest.ID)
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write(denyJSON("response blocked by security seal"))
				return
			}
			continue
		}
		if ec.Denied {
			if s.bundle.Manifest.Mode == "shadow" {
				p.shadowHits.Add(1)
				shadowIDs = append(shadowIDs, s.bundle.Manifest.ID)
				_, _ = p.cfg.Ledger.Append("shadow_hit", s.bundle.Manifest.ID, s.bundle.Manifest.FindingID, s.bundle.Manifest.WasmSHA256,
					fmt.Sprintf("resp %s %s -> %d %s", r.Method, normPath, ec.DenyStatus, ec.DenyReason))
				continue
			}
			p.enforceBlocks.Add(1)
			_, _ = p.cfg.Ledger.Append("enforce_block", s.bundle.Manifest.ID, s.bundle.Manifest.FindingID, s.bundle.Manifest.WasmSHA256,
				fmt.Sprintf("resp %s %s -> %d %s", r.Method, normPath, ec.DenyStatus, ec.DenyReason))
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(HeaderSeal, s.bundle.Manifest.ID)
			w.WriteHeader(ec.DenyStatus)
			_, _ = w.Write(denyJSON(ec.DenyReason))
			return
		}
		if s.bundle.Manifest.Mode == "enforce" {
			changed := applyHeaderSets(respHeaders, ec.SetRespHeaders)
			if ec.RespBodyMutated && !bytes.Equal(ec.RespBody, respBody) {
				respBody = ec.RespBody
				changed = true
			}
			if changed {
				markMutated(s, "resp")
			}
		} else if ec.RespBodyMutated {
			p.shadowHits.Add(1)
			shadowIDs = append(shadowIDs, s.bundle.Manifest.ID)
			_, _ = p.cfg.Ledger.Append("shadow_hit", s.bundle.Manifest.ID, s.bundle.Manifest.FindingID, s.bundle.Manifest.WasmSHA256,
				fmt.Sprintf("resp-mutate %s %s", r.Method, normPath))
		}
	}

	copyHeaders(w.Header(), respHeaders)
	w.Header().Del("Content-Length")
	if p.cfg.EmitShadowHeader && len(shadowIDs) > 0 {
		w.Header().Set(HeaderShadow, strings.Join(shadowIDs, ","))
	}
	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(respBody)
}

func (p *Proxy) doUpstream(r *http.Request, hdrs http.Header, body []byte) (*http.Response, error) {
	target := *p.cfg.Upstream
	target.Path = singleJoin(p.cfg.Upstream.Path, r.URL.Path)
	target.RawPath = ""
	target.RawQuery = r.URL.RawQuery

	var br io.Reader
	if body != nil {
		br = bytes.NewReader(body)
	} else {
		br = r.Body
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), br)
	if err != nil {
		return nil, err
	}
	if hdrs != nil {
		outReq.Header = hdrs.Clone()
	} else {
		outReq.Header = r.Header.Clone()
		outReq.Header.Del(BypassHeader)
	}
	if body != nil {
		outReq.ContentLength = int64(len(body))
		outReq.Header.Del("Content-Length")
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		if prior := outReq.Header.Get("X-Forwarded-For"); prior != "" {
			outReq.Header.Set("X-Forwarded-For", prior+", "+host)
		} else {
			outReq.Header.Set("X-Forwarded-For", host)
		}
	}
	if r.TLS != nil {
		outReq.Header.Set("X-Forwarded-Proto", "https")
	} else if outReq.Header.Get("X-Forwarded-Proto") == "" {
		outReq.Header.Set("X-Forwarded-Proto", "http")
	}
	return p.client.Do(outReq)
}

// applyHeaderSets applies a guard's set_header calls (empty value = delete) and reports
// whether anything actually changed.
func applyHeaderSets(dst http.Header, sets map[string]string) bool {
	changed := false
	for k, v := range sets {
		if v == "" {
			if _, ok := dst[http.CanonicalHeaderKey(k)]; ok {
				dst.Del(k)
				changed = true
			}
			continue
		}
		if vals := dst.Values(k); len(vals) == 1 && vals[0] == v {
			continue
		}
		dst.Set(k, v)
		changed = true
	}
	return changed
}

func copyHeaders(dst, src http.Header) {
	for k, vs := range src {
		if strings.EqualFold(k, "Connection") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

func singleJoin(a, b string) string {
	if a == "" || a == "/" {
		return b
	}
	as := strings.HasSuffix(a, "/")
	bs := strings.HasPrefix(b, "/")
	switch {
	case as && bs:
		return a + b[1:]
	case !as && !bs:
		return a + "/" + b
	default:
		return a + b
	}
}
