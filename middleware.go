package seal

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Execution modes for MiddlewareConfig.Mode and Manifest.Mode.
const (
	ModeEnforce = "enforce"
	ModeShadow  = "shadow"
)

// Action describes the final security verdict of the middleware for one HTTP request.
type Action string

const (
	// ActionAllow indicates the request passed without blocking or mutation
	// (including unguarded routes where no seal matched).
	ActionAllow Action = "allow"
	// ActionBlock indicates an enforcing seal (or fail-closed error/limit) blocked the exchange.
	ActionBlock Action = "block"
	// ActionShadow indicates a shadow-mode seal would have blocked or mutated the exchange;
	// traffic passed untouched.
	ActionShadow Action = "shadow"
	// ActionMutate indicates an enforcing seal modified request/response bodies or headers
	// and allowed the sanitized exchange to proceed.
	ActionMutate Action = "mutate"
	// ActionBypass indicates a valid HMAC X-Murk-Seal-Bypass token authorized bypassing seals.
	ActionBypass Action = "bypass"
	// ActionFailOpen indicates a guard error or fuel trap occurred in enforce mode and the
	// exchange was allowed to proceed because MiddlewareConfig.FailOpen is true.
	ActionFailOpen Action = "fail_open"
)

// Decision carries structured verdict and fuel telemetry for one HTTP exchange.
// It is passed to MiddlewareConfig.OnDecision (for Prometheus, OpenTelemetry, or structured
// logging) and MiddlewareConfig.OnBlock (for custom block response formatting).
type Decision struct {
	Action        Action        // allow | block | shadow | mutate | bypass | fail_open
	Phase         string        // "request" | "response" | "" (unguarded or bypassed)
	Mode          string        // effective mode of the triggering seal ("enforce" | "shadow")
	SealID        string        // ID of the seal that triggered block/shadow/mutate/error
	FindingID     string        // finding ID of the triggering seal
	MatchedSeals  []string      // IDs of all seals whose route rules matched the request
	ShadowHits    []string      // IDs of shadow-mode seals that triggered on the request
	Status        int           // HTTP status code (block status or downstream response status)
	Reason        string        // deny or error reason
	Mutated       bool          // true if an enforcing seal modified body or headers
	BypassScope   string        // authenticated bypass scope when Action == ActionBypass
	FuelUsed      int64         // cumulative Wasm fuel used across all hooks on this request
	FuelExhausted bool          // true if any evaluated guard exhausted its fuel budget
	Duration      time.Duration // cumulative Wasm evaluation time for this request
	Err           error         // non-nil on Wasm trap, fuel exhaustion, or body/encoding error
}

// Guard pairs a seal Manifest (ID, mode, routes, expiry) with a pre-compiled Wasm guard
// produced by Engine.Compile or CompileGuard.
type Guard struct {
	Manifest Manifest
	Compiled *CompiledSeal
}

// CompileGuard verifies a .mseal bundle (Ed25519 signature, TTL, hashes, static Wasm verifier)
// and compiles it on engine into a Guard ready for MiddlewareConfig.Guards.
// Set allowUnsignedDev only for local dev/testing; production MUST supply a valid operatorPubKey.
func CompileGuard(ctx context.Context, engine *Engine, b *Bundle, operatorPubKey ed25519.PublicKey, allowUnsignedDev bool) (Guard, error) {
	if engine == nil {
		return Guard{}, errors.New("engine required")
	}
	if b == nil {
		return Guard{}, errors.New("nil bundle")
	}
	var rawWasm []byte
	var err error
	if allowUnsignedDev && b.Signature == nil {
		rawWasm, err = decodeUnsignedDev(b)
	} else {
		rawWasm, _, err = VerifyBundle(b, operatorPubKey, time.Now())
	}
	if err != nil {
		return Guard{}, err
	}
	cs, err := engine.Compile(ctx, rawWasm, b.Manifest.Limits)
	if err != nil {
		return Guard{}, err
	}
	return Guard{Manifest: b.Manifest, Compiled: cs}, nil
}

// MiddlewareConfig configures the in-process Go net/http middleware.
type MiddlewareConfig struct {
	// Engine is an optional pre-initialized *Engine shared with the middleware.
	// With OpenMiddleware or NewMiddlewareFromDir, if Engine is nil the middleware creates
	// and owns an internal *Engine (released by Close). When supplied by the caller,
	// Close does not close the caller's Engine.
	Engine *Engine

	// Guards is an optional static list of pre-compiled guards for pure, infallible
	// NewMiddleware construction.
	Guards []Guard

	// GuardProvider is an optional callback returning active guards on each request,
	// enabling zero-downtime hot-reload with NewMiddleware.
	GuardProvider func() []Guard

	// OperatorPubKey is the Ed25519 public key used by OpenMiddleware and
	// NewMiddlewareFromDir to verify .mseal bundles and retirement orders.
	OperatorPubKey ed25519.PublicKey

	// AllowUnsignedDev permits unsigned .mseal bundles for local dev/testing ONLY.
	// Production deployments MUST configure OperatorPubKey and leave this false.
	AllowUnsignedDev bool

	// Mode optionally overrides each seal's manifest mode ("enforce" or "shadow").
	// When empty, each seal uses its own Manifest.Mode (defaulting to "enforce" if unset).
	Mode string

	// FailOpen controls behavior on Wasm traps, fuel exhaustion, or uninspectable/oversized
	// payloads in enforce mode. Default is false (fail-closed).
	FailOpen bool

	// MaxBodyBytes bounds request and response body buffering on guarded routes.
	// Defaults to Limits.MaxBodyBytes (or DefaultLimits().MaxBodyBytes = 1 MiB).
	MaxBodyBytes int

	// Limits sets default verifier/sandbox limits when the middleware creates an internal Engine.
	Limits Limits

	// ExtractIdentity extracts trusted, pre-authenticated identity claims (e.g. "sub",
	// "ws_id", "role") from r.Context() populated by upstream application auth middleware.
	// Returned claims are exposed to Wasm guards via FIELD_JWT_CLAIM without re-parsing tokens.
	ExtractIdentity func(ctx context.Context) map[string]any

	// Optional JWT, cookie, and trusted-header claim verification (matching ProxyConfig),
	// used when upstream app middleware has not already populated identity in r.Context().
	JWTSecret           []byte
	JWTPublicKey        crypto.PublicKey
	JWTKeyFunc          func(kid string) (crypto.PublicKey, bool)
	JWTCookieNames      []string
	TrustedClaimHeaders map[string]string

	// BypassSecret is the optional HMAC key authenticating X-Murk-Seal-Bypass for
	// permanent-fix retest verification (fail-closed when empty).
	BypassSecret []byte

	// EmitShadowHeader emits X-Murk-Seal-Shadow on shadow hits (OFF by default to avoid
	// leaking unblocked seal IDs to clients).
	EmitShadowHeader bool

	// Ledger is an optional tamper-evident runtime audit ledger.
	Ledger *Ledger

	// OnBlock optionally customizes the HTTP response written when a request or response
	// is blocked. When nil, the middleware writes JSON {"error": d.Reason} with status
	// d.Status and header X-Murk-Seal: <d.SealID>.
	OnBlock func(w http.ResponseWriter, r *http.Request, d Decision)

	// OnDecision optionally receives structured decision and fuel telemetry after each
	// evaluated request (for Prometheus, OpenTelemetry, or structured logging).
	OnDecision func(r *http.Request, d Decision)
}

// MiddlewareStats exposes live atomic counters for telemetry and operational visibility.
type MiddlewareStats struct {
	Requests      int64    `json:"requests"`
	ShadowHits    int64    `json:"shadow_hits"`
	EnforceBlocks int64    `json:"enforce_blocks"`
	Mutations     int64    `json:"mutations"`
	Bypassed      int64    `json:"bypassed"`
	FuelTraps     int64    `json:"fuel_traps"`
	EvalErrors    int64    `json:"eval_errors"`
	FailOpens     int64    `json:"fail_opens"`
	PeakFuel      int64    `json:"peak_fuel"`
	ActiveSeals   []string `json:"active_seals"`
}

type activeGuard struct {
	manifest Manifest
	compiled *CompiledSeal
	owned    bool
	refs     atomic.Int64
}

func newActiveGuard(m Manifest, cs *CompiledSeal, owned bool) *activeGuard {
	g := &activeGuard{manifest: m, compiled: cs, owned: owned}
	g.refs.Store(1)
	return g
}

func (g *activeGuard) retain() { g.refs.Add(1) }

func (g *activeGuard) release() {
	if g.refs.Add(-1) == 0 && g.owned && g.compiled != nil {
		_ = g.compiled.Close(context.Background())
	}
}

// Middleware runs verified, fuel-metered WebAssembly guards in-process as standard
// Go net/http middleware with zero sidecar hop. It is safe for concurrent use and
// supports atomic hot-reload via LoadBundle, LoadPath, AddGuard, and Retire.
type Middleware struct {
	cfg        MiddlewareConfig
	engine     *Engine
	ownsEngine bool
	maxBody    int

	mu       sync.RWMutex
	seals    map[string]*activeGuard
	retired  map[string]struct{}
	closed   atomic.Bool
	inFlight sync.WaitGroup

	requests      atomic.Int64
	shadowHits    atomic.Int64
	enforceBlocks atomic.Int64
	mutations     atomic.Int64
	bypassed      atomic.Int64
	fuelTraps     atomic.Int64
	evalErrors    atomic.Int64
	failOpens     atomic.Int64
	peakFuel      atomic.Int64
}

// NewMiddleware returns a standard net/http middleware function wrapping an http.Handler
// with in-process murk-seal enforcement. It is pure and infallible — compatible directly
// with net/http, chi, gorilla/mux, echo, and gin.
//
// Pass pre-compiled guards via cfg.Guards (or dynamically via cfg.GuardProvider). For
// one-call loading from a directory of signed .mseal bundles, see NewMiddlewareFromDir
// or OpenMiddleware.
func NewMiddleware(cfg MiddlewareConfig) func(http.Handler) http.Handler {
	m := newMiddlewareState(cfg, cfg.Engine, false)
	return m.Handler
}

// OpenMiddleware initializes a lifecycle-managed Middleware capable of verifying,
// loading, hot-reloading, and retiring .mseal bundles at runtime. Call Close to
// release compiled Wasm modules and any internally created Engine.
func OpenMiddleware(ctx context.Context, cfg MiddlewareConfig) (*Middleware, error) {
	if cfg.Mode != "" && cfg.Mode != ModeShadow && cfg.Mode != ModeEnforce {
		return nil, fmt.Errorf("invalid middleware mode %q (want %q, %q, or empty)", cfg.Mode, ModeShadow, ModeEnforce)
	}
	if !cfg.AllowUnsignedDev && len(cfg.OperatorPubKey) != ed25519.PublicKeySize && len(cfg.Guards) == 0 && cfg.GuardProvider == nil {
		return nil, errors.New("operator public key required (fail-closed; set AllowUnsignedDev only for local dev)")
	}
	lim := cfg.Limits.withDefaults()
	if cfg.MaxBodyBytes > 0 {
		lim.MaxBodyBytes = cfg.MaxBodyBytes
	}
	cfg.Limits = lim

	eng := cfg.Engine
	ownsEngine := false
	if eng == nil {
		var err error
		eng, err = NewEngine(ctx, lim, NewStateStore(10_000))
		if err != nil {
			return nil, err
		}
		ownsEngine = true
	}
	return newMiddlewareState(cfg, eng, ownsEngine), nil
}

// NewMiddlewareFromDir loads a .mseal bundle file or directory (including *.retire.json
// orders) and returns a ready-to-use net/http middleware function.
//
// If cfg.Engine is provided, the caller retains ownership of cfg.Engine and should close
// it on shutdown. If cfg.Engine is nil, an internal *Engine is created and automatically
// closed when ctx is canceled (pass a cancellable ctx or use OpenMiddleware for explicit Close).
func NewMiddlewareFromDir(ctx context.Context, path string, cfg MiddlewareConfig) (func(http.Handler) http.Handler, error) {
	if !cfg.AllowUnsignedDev && len(cfg.OperatorPubKey) != ed25519.PublicKeySize {
		return nil, errors.New("operator public key required (fail-closed; set AllowUnsignedDev only for local dev)")
	}
	m, err := OpenMiddleware(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := m.LoadPath(ctx, path); err != nil {
		_ = m.Close(ctx)
		return nil, err
	}
	if m.ownsEngine && ctx != nil && ctx.Done() != nil {
		go func() {
			<-ctx.Done()
			_ = m.Close(context.Background())
		}()
	}
	return m.Handler, nil
}

func newMiddlewareState(cfg MiddlewareConfig, eng *Engine, ownsEngine bool) *Middleware {
	lim := cfg.Limits.withDefaults()
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = lim.MaxBodyBytes
	}
	cfg.Limits = lim
	if len(cfg.JWTCookieNames) == 0 {
		cfg.JWTCookieNames = []string{"session", "token"}
	}
	cfg.JWTCookieNames = append([]string(nil), cfg.JWTCookieNames...)
	if len(cfg.JWTSecret) > 0 {
		cfg.JWTSecret = append([]byte(nil), cfg.JWTSecret...)
	}
	if len(cfg.BypassSecret) > 0 {
		cfg.BypassSecret = append([]byte(nil), cfg.BypassSecret...)
	}
	if len(cfg.TrustedClaimHeaders) > 0 {
		tch := make(map[string]string, len(cfg.TrustedClaimHeaders))
		for k, v := range cfg.TrustedClaimHeaders {
			tch[k] = v
		}
		cfg.TrustedClaimHeaders = tch
	}

	seals := make(map[string]*activeGuard, len(cfg.Guards))
	for i, g := range cfg.Guards {
		if g.Compiled == nil {
			continue
		}
		mf := normalizeGuardManifest(g.Manifest, i)
		seals[mf.ID] = newActiveGuard(mf, g.Compiled, false)
	}
	cfg.Guards = nil

	return &Middleware{
		cfg:        cfg,
		engine:     eng,
		ownsEngine: ownsEngine,
		maxBody:    maxBody,
		seals:      seals,
		retired:    make(map[string]struct{}),
	}
}

func normalizeGuardManifest(m Manifest, idx int) Manifest {
	if m.ID == "" {
		m.ID = fmt.Sprintf("guard-%d", idx)
	}
	if m.Mode == "" {
		m.Mode = ModeEnforce
	}
	if len(m.Routes) > 0 {
		routes := make([]RouteRule, len(m.Routes))
		for i, rr := range m.Routes {
			routes[i] = RouteRule{
				Methods:    append([]string(nil), rr.Methods...),
				PathPrefix: rr.PathPrefix,
			}
		}
		m.Routes = routes
	}
	return m
}

// Handler wraps next with murk-seal inspection and returns a standard http.Handler.
func (m *Middleware) Handler(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.serveHTTP(w, r, next)
	})
}

// Close waits for in-flight guard evaluations to finish, closes all middleware-owned
// compiled seals, and closes the underlying Engine if it was created by OpenMiddleware.
func (m *Middleware) Close(ctx context.Context) error {
	m.mu.Lock()
	if !m.closed.CompareAndSwap(false, true) {
		m.mu.Unlock()
		return nil
	}
	old := make([]*activeGuard, 0, len(m.seals))
	for id, g := range m.seals {
		old = append(old, g)
		delete(m.seals, id)
	}
	m.mu.Unlock()

	m.inFlight.Wait()
	for _, g := range old {
		g.release()
	}
	if m.ownsEngine && m.engine != nil {
		return m.engine.Close(ctx)
	}
	return nil
}

// LoadBundle verifies (Ed25519 signature + TTL + SHA-256 + static Wasm verifier) and
// atomically activates a .mseal bundle. Calling LoadBundle with an existing ID performs
// a race-free hot-reload.
func (m *Middleware) LoadBundle(ctx context.Context, b *Bundle) error {
	if m.closed.Load() {
		return errors.New("middleware is closed")
	}
	if m.engine == nil {
		return errors.New("middleware has no engine configured")
	}
	if b == nil {
		return errors.New("nil bundle")
	}
	var rawWasm []byte
	var err error
	if m.cfg.AllowUnsignedDev && b.Signature == nil {
		rawWasm, err = decodeUnsignedDev(b)
	} else {
		rawWasm, _, err = VerifyBundle(b, m.cfg.OperatorPubKey, time.Now())
	}
	if err != nil {
		_, _ = m.cfg.Ledger.Append("reject", b.Manifest.ID, b.Manifest.FindingID, b.Manifest.WasmSHA256, err.Error())
		return err
	}
	cs, err := m.engine.Compile(ctx, rawWasm, b.Manifest.Limits)
	if err != nil {
		_, _ = m.cfg.Ledger.Append("reject", b.Manifest.ID, b.Manifest.FindingID, b.Manifest.WasmSHA256, err.Error())
		return err
	}
	mf := normalizeGuardManifest(b.Manifest, 0)
	ag := newActiveGuard(mf, cs, true)

	if err := m.installGuard(ag); err != nil {
		ag.release()
		return err
	}
	_, _ = m.cfg.Ledger.Append("load", mf.ID, mf.FindingID, mf.WasmSHA256, "mode="+mf.Mode)
	return nil
}

// AddGuard atomically activates a pre-compiled Guard (produced by Engine.Compile or
// CompileGuard). The caller retains ownership of g.Compiled; Close will not close it.
func (m *Middleware) AddGuard(g Guard) error {
	if m.closed.Load() {
		return errors.New("middleware is closed")
	}
	if g.Compiled == nil {
		return errors.New("compiled seal required")
	}
	mf := normalizeGuardManifest(g.Manifest, 0)
	ag := newActiveGuard(mf, g.Compiled, false)
	if err := m.installGuard(ag); err != nil {
		ag.release()
		return err
	}
	return nil
}

func (m *Middleware) installGuard(ag *activeGuard) error {
	m.mu.Lock()
	if m.closed.Load() {
		m.mu.Unlock()
		return errors.New("middleware is closed")
	}
	if _, wasRetired := m.retired[ag.manifest.ID]; wasRetired {
		m.mu.Unlock()
		return fmt.Errorf("seal %s was already retired", ag.manifest.ID)
	}
	old := m.seals[ag.manifest.ID]
	m.seals[ag.manifest.ID] = ag
	m.mu.Unlock()
	if old != nil {
		old.release()
	}
	return nil
}

// Retire verifies a signed RetirementOrder, atomically unloads the seal, and permanently
// prevents stale .mseal files from resurrecting it on subsequent reloads.
func (m *Middleware) Retire(ctx context.Context, ord *RetirementOrder) error {
	if ord == nil {
		return errors.New("nil retirement order")
	}
	if !m.cfg.AllowUnsignedDev || ord.Signature != nil {
		if err := VerifyRetirement(ord, m.cfg.OperatorPubKey); err != nil {
			_, _ = m.cfg.Ledger.Append("reject", ord.SealID, ord.FindingID, "", "retire: "+err.Error())
			return err
		}
	}
	m.mu.Lock()
	m.retired[ord.SealID] = struct{}{}
	old, ok := m.seals[ord.SealID]
	if ok {
		delete(m.seals, ord.SealID)
	}
	m.mu.Unlock()

	if ok {
		wasmSHA := old.manifest.WasmSHA256
		old.release()
		_, _ = m.cfg.Ledger.Append("retire", ord.SealID, ord.FindingID, wasmSHA, "commit="+ord.VerifiedCommit)
	}
	return nil
}

// LoadPath loads either a single .mseal file or all *.mseal bundles (applying any
// *.retire.json retirement orders) in a directory.
func (m *Middleware) LoadPath(ctx context.Context, path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		b, err := ReadBundleFile(path)
		if err != nil {
			return err
		}
		return m.LoadBundle(ctx, b)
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
			if err := VerifyRetirement(&ord, m.cfg.OperatorPubKey); err != nil && !m.cfg.AllowUnsignedDev {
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
			if err := m.Retire(ctx, ord); err != nil {
				return err
			}
			continue
		}
		if err := m.LoadBundle(ctx, b); err != nil {
			return err
		}
	}
	for _, ord := range retired {
		if err := m.Retire(ctx, ord); err != nil {
			return err
		}
	}
	return nil
}

// Stats returns a snapshot of the middleware's live counters and active seal IDs.
func (m *Middleware) Stats() MiddlewareStats {
	m.mu.RLock()
	seen := make(map[string]struct{}, len(m.seals))
	for id := range m.seals {
		seen[id] = struct{}{}
	}
	m.mu.RUnlock()

	if m.cfg.GuardProvider != nil {
		for i, g := range m.cfg.GuardProvider() {
			if g.Compiled == nil {
				continue
			}
			seen[normalizeGuardManifest(g.Manifest, i).ID] = struct{}{}
		}
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return MiddlewareStats{
		Requests:      m.requests.Load(),
		ShadowHits:    m.shadowHits.Load(),
		EnforceBlocks: m.enforceBlocks.Load(),
		Mutations:     m.mutations.Load(),
		Bypassed:      m.bypassed.Load(),
		FuelTraps:     m.fuelTraps.Load(),
		EvalErrors:    m.evalErrors.Load(),
		FailOpens:     m.failOpens.Load(),
		PeakFuel:      m.peakFuel.Load(),
		ActiveSeals:   ids,
	}
}

func (m *Middleware) updatePeakFuel(used int64) {
	for {
		cur := m.peakFuel.Load()
		if used <= cur || m.peakFuel.CompareAndSwap(cur, used) {
			return
		}
	}
}

func (m *Middleware) effectiveMode(g *activeGuard) string {
	switch m.cfg.Mode {
	case ModeShadow:
		return ModeShadow
	case ModeEnforce:
		return ModeEnforce
	case "":
		if g.manifest.Mode == ModeShadow {
			return ModeShadow
		}
		return ModeEnforce
	default:
		// Fail-closed if an unrecognized non-empty mode was passed to pure NewMiddleware.
		return ModeEnforce
	}
}

func (m *Middleware) matchingGuards(method, normPath string, now time.Time) []*activeGuard {
	m.mu.RLock()
	var out []*activeGuard
	for _, g := range m.seals {
		if guardMatches(g.manifest, method, normPath, now) {
			g.retain()
			out = append(out, g)
		}
	}
	m.mu.RUnlock()

	if m.cfg.GuardProvider != nil {
		for i, pg := range m.cfg.GuardProvider() {
			if pg.Compiled == nil {
				continue
			}
			mf := normalizeGuardManifest(pg.Manifest, i)
			if guardMatches(mf, method, normPath, now) {
				out = append(out, newActiveGuard(mf, pg.Compiled, false))
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].manifest.ID < out[j].manifest.ID
	})
	return out
}

func guardMatches(mf Manifest, method, normPath string, now time.Time) bool {
	if !mf.ExpiresAt.IsZero() && now.After(mf.ExpiresAt) {
		return false
	}
	if len(mf.Routes) == 0 {
		return true
	}
	for _, rr := range mf.Routes {
		if rr.Matches(method, normPath) {
			return true
		}
	}
	return false
}

func (m *Middleware) extractClaims(r *http.Request, cookies map[string]string) map[string]any {
	var claims map[string]any
	jv := JWTVerifier{
		HS256Secret: m.cfg.JWTSecret,
		PublicKey:   m.cfg.JWTPublicKey,
		KeyFunc:     m.cfg.JWTKeyFunc,
	}
	if jv.Configured() {
		tok := ""
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			tok = strings.TrimSpace(auth[7:])
		} else {
			for _, name := range m.cfg.JWTCookieNames {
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
	if len(m.cfg.TrustedClaimHeaders) > 0 {
		for claim, hdr := range m.cfg.TrustedClaimHeaders {
			if v := r.Header.Get(hdr); v != "" {
				if claims == nil {
					claims = map[string]any{}
				}
				claims[claim] = v
			}
		}
	}
	if m.cfg.ExtractIdentity != nil {
		if ext := m.cfg.ExtractIdentity(r.Context()); len(ext) > 0 {
			if claims == nil {
				claims = make(map[string]any, len(ext))
			}
			for k, v := range ext {
				claims[k] = v
			}
		}
	}
	return claims
}

func (m *Middleware) writeBlock(w http.ResponseWriter, r *http.Request, d Decision) {
	if d.Status < 400 || d.Status > 599 {
		d.Status = http.StatusForbidden
	}
	if m.cfg.OnDecision != nil {
		m.cfg.OnDecision(r, d)
	}
	if m.cfg.OnBlock != nil {
		m.cfg.OnBlock(w, r, d)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if d.SealID != "" {
		w.Header().Set("X-Murk-Seal", d.SealID)
	}
	w.WriteHeader(d.Status)
	_, _ = w.Write(denyJSON(d.Reason))
}

func (m *Middleware) emitDecision(r *http.Request, d Decision) {
	if m.cfg.OnDecision != nil {
		m.cfg.OnDecision(r, d)
	}
}

type evalTrack struct {
	matchedIDs    []string
	shadowIDs     []string
	sealID        string
	findingID     string
	phase         string
	mode          string
	mutated       bool
	failOpened    bool
	fuelUsed      int64
	fuelExhausted bool
	duration      time.Duration
	err           error
}

func (t *evalTrack) recordTrigger(sealID, findingID, phase, mode string) {
	if t.sealID == "" {
		t.sealID = sealID
		t.findingID = findingID
		t.phase = phase
		t.mode = mode
	}
}

func (t *evalTrack) blockDecision(phase, sealID, findingID string, status int, reason string, err error) Decision {
	return Decision{
		Action:        ActionBlock,
		Phase:         phase,
		Mode:          ModeEnforce,
		SealID:        sealID,
		FindingID:     findingID,
		MatchedSeals:  t.matchedIDs,
		ShadowHits:    t.shadowIDs,
		Status:        status,
		Reason:        reason,
		FuelUsed:      t.fuelUsed,
		FuelExhausted: t.fuelExhausted,
		Duration:      t.duration,
		Err:           err,
	}
}

func (t *evalTrack) finalDecision(status int, reason string) Decision {
	act := ActionAllow
	switch {
	case t.failOpened:
		act = ActionFailOpen
	case t.mutated:
		act = ActionMutate
	case len(t.shadowIDs) > 0:
		act = ActionShadow
	}
	return Decision{
		Action:        act,
		Phase:         t.phase,
		Mode:          t.mode,
		SealID:        t.sealID,
		FindingID:     t.findingID,
		MatchedSeals:  t.matchedIDs,
		ShadowHits:    t.shadowIDs,
		Status:        status,
		Reason:        reason,
		Mutated:       t.mutated,
		FuelUsed:      t.fuelUsed,
		FuelExhausted: t.fuelExhausted,
		Duration:      t.duration,
		Err:           t.err,
	}
}

func (m *Middleware) serveHTTP(w http.ResponseWriter, r *http.Request, next http.Handler) {
	m.requests.Add(1)
	now := time.Now()

	// Authenticated HMAC bypass for permanent-fix retest verification (fail-closed).
	if tok := r.Header.Get(BypassHeader); tok != "" {
		if scope, ok := VerifyBypassToken(m.cfg.BypassSecret, tok); ok {
			m.bypassed.Add(1)
			_, _ = m.cfg.Ledger.Append("bypass", "*", "", "", "scope="+scope+" path="+r.URL.Path)
			w.Header().Set("X-Murk-Seal-Bypassed", "1")
			r2 := r.Clone(r.Context())
			r2.Header.Del(BypassHeader)
			next.ServeHTTP(w, r2)
			m.emitDecision(r, Decision{Action: ActionBypass, BypassScope: scope})
			return
		}
	}

	// Acquire RLock while checking closed and registering inFlight so Close()
	// can never race Wait() against Add(1).
	m.mu.RLock()
	if m.closed.Load() {
		m.mu.RUnlock()
		next.ServeHTTP(w, r)
		m.emitDecision(r, Decision{Action: ActionAllow})
		return
	}
	m.inFlight.Add(1)
	m.mu.RUnlock()
	defer m.inFlight.Done()

	normPath := CanonicalPath(r.URL.Path)
	matched := m.matchingGuards(r.Method, normPath, now)
	if len(matched) == 0 {
		// Unguarded route: pass through untouched with zero buffering or wrapper overhead.
		next.ServeHTTP(w, r)
		m.emitDecision(r, Decision{Action: ActionAllow})
		return
	}
	defer func() {
		for _, g := range matched {
			g.release()
		}
	}()

	matchedIDs := make([]string, len(matched))
	var hasEnforceReq, hasEnforceResp, needRespHook bool
	for i, g := range matched {
		matchedIDs[i] = g.manifest.ID
		eff := m.effectiveMode(g)
		if g.compiled.HasHook(HookRequest) && eff == ModeEnforce {
			hasEnforceReq = true
		}
		if g.compiled.HasHook(HookResponse) {
			needRespHook = true
			if eff == ModeEnforce {
				hasEnforceResp = true
			}
		}
	}
	tr := &evalTrack{matchedIDs: matchedIDs}

	// ── Step 1: Bounded request body buffering ──
	reqBody, origBody, hadBody, skipReqHooks, blocked := m.bufferRequestBody(w, r, normPath, hasEnforceReq, tr)
	if blocked {
		return
	}

	cookies := map[string]string{}
	for _, c := range r.Cookies() {
		cookies[c.Name] = c.Value
	}
	claims := m.extractClaims(r, cookies)

	reqHeaders := r.Header.Clone()
	reqHeaders.Del(BypassHeader) // never leak bypass header downstream

	// ── Step 2: Request-phase Wasm guards ──
	var reqMutated bool
	if !skipReqHooks {
		var ok bool
		reqBody, reqMutated, ok = m.evalRequestPhase(w, r, normPath, matched, reqHeaders, reqBody, cookies, claims, tr)
		if !ok {
			return
		}
	}

	// Restore (or rewrite) r.Body faithfully for the downstream handler.
	r2 := r.Clone(r.Context())
	r2.Header = reqHeaders
	if hadBody {
		if skipReqHooks {
			r2.Body = &restoredReadCloser{
				Reader: io.MultiReader(bytes.NewReader(reqBody), origBody),
				Closer: origBody,
			}
		} else {
			finalBody := reqBody
			r2.Body = &restoredReadCloser{
				Reader: bytes.NewReader(finalBody),
				Closer: origBody,
			}
			r2.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(finalBody)), nil
			}
			r2.ContentLength = int64(len(finalBody))
			r2.TransferEncoding = nil
			if reqMutated && r2.Header.Get("Content-Length") != "" {
				r2.Header.Set("Content-Length", strconv.Itoa(len(finalBody)))
			}
		}
	}

	// Fast path: no response-phase guard matches -> stream response directly via Unwrap()-preserving writer.
	if !needRespHook {
		if m.cfg.EmitShadowHeader && len(tr.shadowIDs) > 0 {
			w.Header().Set("X-Murk-Seal-Shadow", strings.Join(tr.shadowIDs, ","))
		}
		pw := &passthroughResponseWriter{w: w}
		next.ServeHTTP(pw, r2)
		m.emitDecision(r, tr.finalDecision(pw.statusCode(), ""))
		return
	}

	// ── Step 3: Capture downstream response in bounded Unwrap()-compatible buffer ──
	r2.Header = reqHeaders.Clone()
	r2.Header.Set("Accept-Encoding", "identity")

	rb := newResponseBuffer(w, m.maxBody, hasEnforceResp && !m.cfg.FailOpen)
	next.ServeHTTP(rb, r2)

	if rb.passthrough {
		if hasEnforceResp && m.cfg.FailOpen {
			m.failOpens.Add(1)
			tr.failOpened = true
			tr.phase = "response"
			tr.mode = ModeEnforce
			_, _ = m.cfg.Ledger.Append("fail_open", "*", "", "", "oversized resp body: "+normPath)
		} else {
			_, _ = m.cfg.Ledger.Append("shadow_skip", "*", "", "", "oversized resp body: "+normPath)
		}
		m.emitDecision(r, tr.finalDecision(rb.statusCode(), "response body exceeded seal buffer limit"))
		return
	}
	if rb.oversized {
		m.enforceBlocks.Add(1)
		_, _ = m.cfg.Ledger.Append("enforce_block", "*", "", "", "oversized response body exceeded seal buffer limit")
		m.writeBlock(w, r, tr.blockDecision("response", "", "", http.StatusBadGateway, "oversized response blocked by security seal", nil))
		return
	}

	// ── Step 4: Decode Content-Encoding and evaluate response-phase Wasm guards ──
	respHeaders := rb.header.Clone()
	respStatus := rb.statusCode()
	respBody, decompressedGzip, uninspectable, ok := m.decodeResponseBody(w, r, respHeaders, rb.body.Bytes(), hasEnforceResp, tr)
	if !ok {
		return
	}

	var respEvalReqBody []byte
	if !skipReqHooks {
		respEvalReqBody = reqBody
	}
	deletedRespHeaders := map[string]struct{}{}
	respMutated := false
	if !uninspectable {
		respBody, respMutated, ok = m.evalResponsePhase(
			w, r, normPath, matched, reqHeaders, respEvalReqBody, cookies, claims,
			respStatus, respHeaders, respBody, deletedRespHeaders, tr,
		)
		if !ok {
			return
		}
	}

	// Flush final allowed (or scrubbed) response to the real ResponseWriter.
	dst := w.Header()
	for k := range deletedRespHeaders {
		dst.Del(k)
	}
	copyResponseHeaders(dst, respHeaders)
	if respMutated || decompressedGzip {
		dst.Del("Content-Length")
	}
	if decompressedGzip {
		dst.Del("Content-Encoding")
	}
	if m.cfg.EmitShadowHeader && len(tr.shadowIDs) > 0 {
		dst.Set("X-Murk-Seal-Shadow", strings.Join(tr.shadowIDs, ","))
	}
	w.WriteHeader(respStatus)
	if len(respBody) > 0 {
		_, _ = w.Write(respBody)
	}
	m.emitDecision(r, tr.finalDecision(respStatus, ""))
}

func (m *Middleware) bufferRequestBody(
	w http.ResponseWriter, r *http.Request, normPath string, hasEnforceReq bool, tr *evalTrack,
) (reqBody []byte, origBody io.ReadCloser, hadBody, skipReqHooks, blocked bool) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil, false, false, false
	}
	hadBody = true
	origBody = r.Body
	var readErr error
	reqBody, readErr = io.ReadAll(io.LimitReader(origBody, int64(m.maxBody)+1))
	if readErr != nil {
		var maxBytesErr *http.MaxBytesError
		status := http.StatusBadRequest
		reason := "failed to read request body under security seal"
		if errors.As(readErr, &maxBytesErr) {
			status = http.StatusRequestEntityTooLarge
			reason = "request body exceeds seal buffer limit"
		}
		if hasEnforceReq && !m.cfg.FailOpen {
			m.enforceBlocks.Add(1)
			m.writeBlock(w, r, tr.blockDecision("request", "", "", status, reason, readErr))
			return nil, origBody, true, true, true
		}
		tr.err = readErr
		if hasEnforceReq && m.cfg.FailOpen {
			m.failOpens.Add(1)
			tr.failOpened = true
			tr.recordTrigger("", "", "request", ModeEnforce)
		}
		return reqBody, origBody, true, true, false
	}
	if len(reqBody) > m.maxBody {
		if hasEnforceReq && !m.cfg.FailOpen {
			m.enforceBlocks.Add(1)
			_, _ = m.cfg.Ledger.Append("enforce_block", "*", "", "", "oversized req body: "+normPath)
			m.writeBlock(w, r, tr.blockDecision("request", "", "", http.StatusRequestEntityTooLarge, "request body exceeds seal buffer limit", nil))
			return nil, origBody, true, true, true
		}
		if hasEnforceReq && m.cfg.FailOpen {
			m.failOpens.Add(1)
			tr.failOpened = true
			tr.recordTrigger("", "", "request", ModeEnforce)
			_, _ = m.cfg.Ledger.Append("fail_open", "*", "", "", "oversized req body: "+normPath)
		} else {
			_, _ = m.cfg.Ledger.Append("shadow_skip", "*", "", "", "oversized req body: "+normPath)
		}
		return reqBody, origBody, true, true, false
	}
	return reqBody, origBody, true, false, false
}

func (m *Middleware) evalRequestPhase(
	w http.ResponseWriter, r *http.Request, normPath string,
	matched []*activeGuard, reqHeaders http.Header, reqBody []byte,
	cookies map[string]string, claims map[string]any, tr *evalTrack,
) ([]byte, bool, bool) {
	reqMutated := false
	for _, g := range matched {
		if !g.compiled.HasHook(HookRequest) {
			continue
		}
		eff := m.effectiveMode(g)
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
		res, err := g.compiled.Eval(r.Context(), HookRequest, ec)
		tr.fuelUsed += res.FuelUsed
		tr.duration += res.Duration
		m.updatePeakFuel(res.FuelUsed)

		if err != nil {
			if !m.handleEvalError(w, r, g, eff, "request", "request blocked by security seal", res, err, tr) {
				return reqBody, reqMutated, false
			}
			continue
		}
		if ec.Denied {
			if eff == ModeShadow {
				m.shadowHits.Add(1)
				tr.shadowIDs = append(tr.shadowIDs, g.manifest.ID)
				tr.recordTrigger(g.manifest.ID, g.manifest.FindingID, "request", ModeShadow)
				_, _ = m.cfg.Ledger.Append("shadow_hit", g.manifest.ID, g.manifest.FindingID, g.manifest.WasmSHA256,
					fmt.Sprintf("req %s %s -> %d %s", r.Method, normPath, ec.DenyStatus, ec.DenyReason))
				continue
			}
			m.enforceBlocks.Add(1)
			_, _ = m.cfg.Ledger.Append("enforce_block", g.manifest.ID, g.manifest.FindingID, g.manifest.WasmSHA256,
				fmt.Sprintf("req %s %s -> %d %s", r.Method, normPath, ec.DenyStatus, ec.DenyReason))
			m.writeBlock(w, r, tr.blockDecision("request", g.manifest.ID, g.manifest.FindingID, ec.DenyStatus, ec.DenyReason, nil))
			return reqBody, reqMutated, false
		}

		mutatedHere := ec.ReqBodyMutated || len(ec.SetReqHeaders) > 0
		if eff == ModeEnforce {
			if ec.ReqBodyMutated {
				reqBody = ec.ReqBody
				reqMutated = true
			}
			for k, v := range ec.SetReqHeaders {
				if v == "" {
					reqHeaders.Del(k)
				} else {
					reqHeaders.Set(k, v)
				}
			}
			if mutatedHere {
				tr.mutated = true
				m.mutations.Add(1)
				tr.recordTrigger(g.manifest.ID, g.manifest.FindingID, "request", ModeEnforce)
			}
		} else if mutatedHere {
			m.shadowHits.Add(1)
			tr.shadowIDs = append(tr.shadowIDs, g.manifest.ID)
			tr.recordTrigger(g.manifest.ID, g.manifest.FindingID, "request", ModeShadow)
			_, _ = m.cfg.Ledger.Append("shadow_hit", g.manifest.ID, g.manifest.FindingID, g.manifest.WasmSHA256,
				fmt.Sprintf("req-mutate %s %s", r.Method, normPath))
		}
	}
	return reqBody, reqMutated, true
}

func (m *Middleware) decodeResponseBody(
	w http.ResponseWriter, r *http.Request, respHeaders http.Header, rawRespBody []byte,
	hasEnforceResp bool, tr *evalTrack,
) (respBody []byte, decompressedGzip, uninspectable, ok bool) {
	ce := strings.ToLower(strings.TrimSpace(respHeaders.Get("Content-Encoding")))
	switch ce {
	case "", "identity":
		return rawRespBody, false, false, true
	case "gzip":
		gr, gerr := gzip.NewReader(bytes.NewReader(rawRespBody))
		if gerr == nil {
			dec, derr := io.ReadAll(io.LimitReader(gr, int64(m.maxBody)+1))
			_ = gr.Close()
			if derr == nil && len(dec) <= m.maxBody {
				respHeaders.Del("Content-Encoding")
				return dec, true, false, true
			}
			gerr = derr
		}
		reason := "response gzip decode failed under security seal"
		if gerr == nil {
			reason = "oversized response blocked by security seal"
		}
		if hasEnforceResp && !m.cfg.FailOpen {
			m.enforceBlocks.Add(1)
			_, _ = m.cfg.Ledger.Append("enforce_block", "*", "", "", reason)
			m.writeBlock(w, r, tr.blockDecision("response", "", "", http.StatusBadGateway, reason, gerr))
			return nil, false, true, false
		}
		if hasEnforceResp && m.cfg.FailOpen {
			m.failOpens.Add(1)
			tr.failOpened = true
			tr.err = gerr
			tr.recordTrigger("", "", "response", ModeEnforce)
		}
		return rawRespBody, false, true, true
	default:
		if hasEnforceResp && !m.cfg.FailOpen {
			m.enforceBlocks.Add(1)
			_, _ = m.cfg.Ledger.Append("enforce_block", "*", "", "", "unsupported content-encoding: "+ce)
			m.writeBlock(w, r, tr.blockDecision("response", "", "", http.StatusBadGateway, "uninspectable response encoding blocked by security seal", nil))
			return nil, false, true, false
		}
		if hasEnforceResp && m.cfg.FailOpen {
			m.failOpens.Add(1)
			tr.failOpened = true
			tr.recordTrigger("", "", "response", ModeEnforce)
		}
		return rawRespBody, false, true, true
	}
}

func (m *Middleware) evalResponsePhase(
	w http.ResponseWriter, r *http.Request, normPath string,
	matched []*activeGuard, reqHeaders http.Header, reqBody []byte,
	cookies map[string]string, claims map[string]any,
	respStatus int, respHeaders http.Header, respBody []byte,
	deletedRespHeaders map[string]struct{}, tr *evalTrack,
) ([]byte, bool, bool) {
	respMutated := false
	for _, g := range matched {
		if !g.compiled.HasHook(HookResponse) {
			continue
		}
		eff := m.effectiveMode(g)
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
			RespStatus:  respStatus,
			RespHeaders: respHeaders.Clone(),
			RespBody:    append([]byte(nil), respBody...),
		}
		res, err := g.compiled.Eval(r.Context(), HookResponse, ec)
		tr.fuelUsed += res.FuelUsed
		tr.duration += res.Duration
		m.updatePeakFuel(res.FuelUsed)

		if err != nil {
			if !m.handleEvalError(w, r, g, eff, "response", "response blocked by security seal", res, err, tr) {
				return respBody, respMutated, false
			}
			continue
		}
		if ec.Denied {
			if eff == ModeShadow {
				m.shadowHits.Add(1)
				tr.shadowIDs = append(tr.shadowIDs, g.manifest.ID)
				tr.recordTrigger(g.manifest.ID, g.manifest.FindingID, "response", ModeShadow)
				_, _ = m.cfg.Ledger.Append("shadow_hit", g.manifest.ID, g.manifest.FindingID, g.manifest.WasmSHA256,
					fmt.Sprintf("resp %s %s -> %d %s", r.Method, normPath, ec.DenyStatus, ec.DenyReason))
				continue
			}
			m.enforceBlocks.Add(1)
			_, _ = m.cfg.Ledger.Append("enforce_block", g.manifest.ID, g.manifest.FindingID, g.manifest.WasmSHA256,
				fmt.Sprintf("resp %s %s -> %d %s", r.Method, normPath, ec.DenyStatus, ec.DenyReason))
			m.writeBlock(w, r, tr.blockDecision("response", g.manifest.ID, g.manifest.FindingID, ec.DenyStatus, ec.DenyReason, nil))
			return respBody, respMutated, false
		}

		mutatedHere := ec.RespBodyMutated || len(ec.SetRespHeaders) > 0
		if eff == ModeEnforce {
			if ec.RespBodyMutated {
				respBody = ec.RespBody
				respMutated = true
			}
			for k, v := range ec.SetRespHeaders {
				if v == "" {
					respHeaders.Del(k)
					deletedRespHeaders[k] = struct{}{}
				} else {
					delete(deletedRespHeaders, k)
					respHeaders.Set(k, v)
				}
			}
			if mutatedHere {
				tr.mutated = true
				m.mutations.Add(1)
				tr.recordTrigger(g.manifest.ID, g.manifest.FindingID, "response", ModeEnforce)
			}
		} else if mutatedHere {
			m.shadowHits.Add(1)
			tr.shadowIDs = append(tr.shadowIDs, g.manifest.ID)
			tr.recordTrigger(g.manifest.ID, g.manifest.FindingID, "response", ModeShadow)
			_, _ = m.cfg.Ledger.Append("shadow_hit", g.manifest.ID, g.manifest.FindingID, g.manifest.WasmSHA256,
				fmt.Sprintf("resp-mutate %s %s", r.Method, normPath))
		}
	}
	return respBody, respMutated, true
}

func (m *Middleware) handleEvalError(
	w http.ResponseWriter, r *http.Request, g *activeGuard, eff, phase, blockReason string,
	res EvalResult, err error, tr *evalTrack,
) (shouldContinue bool) {
	m.evalErrors.Add(1)
	tr.err = err
	if res.FuelExhausted {
		tr.fuelExhausted = true
		m.fuelTraps.Add(1)
		_, _ = m.cfg.Ledger.Append("fuel_trap", g.manifest.ID, g.manifest.FindingID, g.manifest.WasmSHA256, err.Error())
	}
	if eff == ModeEnforce {
		if !m.cfg.FailOpen {
			m.enforceBlocks.Add(1)
			_, _ = m.cfg.Ledger.Append("enforce_block", g.manifest.ID, g.manifest.FindingID, g.manifest.WasmSHA256, err.Error())
			m.writeBlock(w, r, tr.blockDecision(phase, g.manifest.ID, g.manifest.FindingID, http.StatusForbidden, blockReason, err))
			return false
		}
		m.failOpens.Add(1)
		tr.failOpened = true
		tr.sealID = g.manifest.ID
		tr.findingID = g.manifest.FindingID
		tr.phase = phase
		tr.mode = ModeEnforce
	}
	return true
}

type restoredReadCloser struct {
	io.Reader
	io.Closer
}

func (rc *restoredReadCloser) Close() error {
	if rc.Closer != nil {
		return rc.Closer.Close()
	}
	return nil
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vs := range src {
		dst[k] = append([]string(nil), vs...)
	}
}

// passthroughResponseWriter tracks the response status code while preserving full
// http.ResponseController compatibility (Flusher, Hijacker, deadlines, FullDuplex) via Unwrap().
type passthroughResponseWriter struct {
	w           http.ResponseWriter
	status      int
	wroteHeader bool
}

func (p *passthroughResponseWriter) Header() http.Header { return p.w.Header() }

func (p *passthroughResponseWriter) WriteHeader(code int) {
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		p.w.WriteHeader(code)
		return
	}
	if !p.wroteHeader {
		p.status = code
		p.wroteHeader = true
	}
	p.w.WriteHeader(code)
}

func (p *passthroughResponseWriter) Write(b []byte) (int, error) {
	if !p.wroteHeader {
		p.status = http.StatusOK
		p.wroteHeader = true
	}
	return p.w.Write(b)
}

func (p *passthroughResponseWriter) Unwrap() http.ResponseWriter { return p.w }

func (p *passthroughResponseWriter) statusCode() int {
	if !p.wroteHeader {
		return http.StatusOK
	}
	return p.status
}

// responseBuffer captures a downstream handler's status, headers, and bounded body
// so response-phase Wasm guards can inspect or block output before any byte reaches
// the client. Implements Unwrap() http.ResponseWriter for full http.ResponseController
// compatibility (deadlines, Hijacker, FullDuplex).
type responseBuffer struct {
	w           http.ResponseWriter
	header      http.Header
	status      int
	wroteHeader bool
	body        bytes.Buffer
	maxBody     int
	strict      bool // true in enforce + !FailOpen: stop buffering at maxBody (never flush uninspected bytes)
	oversized   bool
	passthrough bool // true in shadow/FailOpen after overflow: stream directly to w
}

func newResponseBuffer(w http.ResponseWriter, maxBody int, strict bool) *responseBuffer {
	return &responseBuffer{
		w:       w,
		header:  make(http.Header),
		maxBody: maxBody,
		strict:  strict,
	}
}

func (rb *responseBuffer) Header() http.Header {
	if rb.passthrough {
		return rb.w.Header()
	}
	return rb.header
}

func (rb *responseBuffer) WriteHeader(code int) {
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		if rb.passthrough {
			rb.w.WriteHeader(code)
		}
		return
	}
	if rb.wroteHeader {
		return
	}
	rb.status = code
	rb.wroteHeader = true
	if rb.passthrough {
		rb.w.WriteHeader(code)
	}
}

func (rb *responseBuffer) Write(p []byte) (int, error) {
	if !rb.wroteHeader {
		rb.status = http.StatusOK
		rb.wroteHeader = true
	}
	if rb.passthrough {
		return rb.w.Write(p)
	}
	if rb.oversized {
		// Strict enforce mode already tripped the buffer cap; discard remaining bytes cleanly.
		return len(p), nil
	}
	if rb.body.Len()+len(p) > rb.maxBody {
		rb.oversized = true
		if rb.strict {
			return len(p), nil
		}
		// Shadow mode or FailOpen: promote to live streaming with zero data loss.
		rb.passthrough = true
		copyResponseHeaders(rb.w.Header(), rb.header)
		rb.w.Header().Del("Content-Length")
		rb.w.WriteHeader(rb.status)
		if rb.body.Len() > 0 {
			if _, err := rb.w.Write(rb.body.Bytes()); err != nil {
				rb.body.Reset()
				return 0, err
			}
			rb.body.Reset()
		}
		return rb.w.Write(p)
	}
	return rb.body.Write(p)
}

// FlushError prevents premature header/body flushing while buffering an uninspected
// response, and delegates through http.ResponseController once in passthrough mode.
func (rb *responseBuffer) FlushError() error {
	if !rb.wroteHeader {
		rb.status = http.StatusOK
		rb.wroteHeader = true
	}
	if rb.passthrough {
		return http.NewResponseController(rb.w).Flush()
	}
	return nil
}

// Flush satisfies http.Flusher while keeping uninspected buffered responses from
// leaking prematurely to the underlying writer.
func (rb *responseBuffer) Flush() {
	_ = rb.FlushError()
}

func (rb *responseBuffer) Unwrap() http.ResponseWriter { return rb.w }

func (rb *responseBuffer) statusCode() int {
	if !rb.wroteHeader {
		return http.StatusOK
	}
	return rb.status
}
