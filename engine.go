package seal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

type execCtxKey struct{}

// ExecContext carries one HTTP exchange's trusted metadata and mutable outputs into host calls.
type ExecContext struct {
	Method      string
	RawPath     string
	NormPath    string
	RawQuery    string
	Query       url.Values
	ReqHeaders  http.Header
	ReqBody     []byte
	Cookies     map[string]string
	JWTClaims   map[string]any // populated ONLY after host cryptographic verification
	RespStatus  int
	RespHeaders http.Header
	RespBody    []byte

	// Outputs mutated by the Wasm guard via narrow ABI calls.
	Denied         bool
	DenyStatus     int
	DenyReason     string
	ReqBodyMutated bool
	RespBodyMutated bool
	SetReqHeaders  map[string]string
	SetRespHeaders map[string]string
}

// EvalResult records the outcome and exact fuel telemetry of one hook execution.
type EvalResult struct {
	ReturnCode    int32
	FuelUsed      int64
	FuelExhausted bool
	Duration      time.Duration
}

// StateStore holds bounded, TTL-expiring allowlist entries and atomic race leases.
type StateStore struct {
	mu         sync.Mutex
	maxEntries int
	kv         map[string]time.Time
	leases     map[string]time.Time
}

func NewStateStore(maxEntries int) *StateStore {
	if maxEntries <= 0 {
		maxEntries = 10_000
	}
	return &StateStore{
		maxEntries: maxEntries,
		kv:         make(map[string]time.Time),
		leases:     make(map[string]time.Time),
	}
}

func (s *StateStore) Has(ns, key string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := ns + "\x00" + key
	exp, ok := s.kv[k]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(s.kv, k)
		return false
	}
	return true
}

func (s *StateStore) Put(ns, key string, ttl time.Duration, now time.Time) {
	if ttl <= 0 || ttl > 24*time.Hour {
		ttl = 5 * time.Minute
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.kv) >= s.maxEntries {
		for k, exp := range s.kv {
			if now.After(exp) {
				delete(s.kv, k)
			}
		}
		if len(s.kv) >= s.maxEntries {
			for k := range s.kv {
				delete(s.kv, k)
				break
			}
		}
	}
	s.kv[ns+"\x00"+key] = now.Add(ttl)
}

func (s *StateStore) AcquireLease(key string, ttl time.Duration, now time.Time) bool {
	if ttl <= 0 || ttl > 60*time.Second {
		ttl = 2 * time.Second
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if exp, ok := s.leases[key]; ok && now.Before(exp) {
		return false
	}
	if len(s.leases) >= s.maxEntries {
		for k, exp := range s.leases {
			if now.After(exp) {
				delete(s.leases, k)
			}
		}
	}
	s.leases[key] = now.Add(ttl)
	return true
}

// Reset clears all allowlist entries and race leases (used between isolated eval probe suites).
func (s *StateStore) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kv = make(map[string]time.Time)
	s.leases = make(map[string]time.Time)
}

// Engine hosts verified, fuel-metered Wasm guards in wazero with zero CGo and zero WASI.
type Engine struct {
	rt    wazero.Runtime
	state *StateStore
}

func NewEngine(ctx context.Context, lim Limits, state *StateStore) (*Engine, error) {
	lim = lim.withDefaults()
	if state == nil {
		state = NewStateStore(10_000)
	}
	cfg := wazero.NewRuntimeConfig().
		WithMemoryLimitPages(lim.MaxMemPages).
		WithCloseOnContextDone(true)
	rt := wazero.NewRuntimeWithConfig(ctx, cfg)
	e := &Engine{rt: rt, state: state}
	if err := e.registerHost(ctx); err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}
	return e, nil
}

func (e *Engine) Close(ctx context.Context) error { return e.rt.Close(ctx) }

func (e *Engine) registerHost(ctx context.Context) error {
	_, err := e.rt.NewHostModuleBuilder(ImportModule).
		NewFunctionBuilder().WithFunc(e.hostGetField).Export("get_field").
		NewFunctionBuilder().WithFunc(e.hostDeny).Export("deny").
		NewFunctionBuilder().WithFunc(e.hostStripJSONKey).Export("strip_json_key").
		NewFunctionBuilder().WithFunc(e.hostSetHeader).Export("set_header").
		NewFunctionBuilder().WithFunc(e.hostCheckURL).Export("check_url").
		NewFunctionBuilder().WithFunc(e.hostKVHas).Export("kv_has").
		NewFunctionBuilder().WithFunc(e.hostKVPut).Export("kv_put").
		NewFunctionBuilder().WithFunc(e.hostLeaseAcquire).Export("lease_acquire").
		Instantiate(ctx)
	return err
}

// CompiledSeal is an immutable, pre-verified, pre-compiled Wasm guard ready for concurrent Eval.
type CompiledSeal struct {
	engine  *Engine
	mod     wazero.CompiledModule
	limits  Limits
	report  *VerifyReport
	hasReq  bool
	hasResp bool
}

// Compile verifies, injects $__murk_fuel metering, and compiles raw Wasm bytes.
func (e *Engine) Compile(ctx context.Context, rawWasm []byte, lim Limits) (*CompiledSeal, error) {
	lim = lim.withDefaults()
	metered, rep, err := VerifyAndMeter(rawWasm, lim)
	if err != nil {
		return nil, err
	}
	cm, err := e.rt.CompileModule(ctx, metered)
	if err != nil {
		return nil, fmt.Errorf("wazero compile failed: %w", err)
	}
	cs := &CompiledSeal{engine: e, mod: cm, limits: lim, report: rep}
	for _, h := range rep.Hooks {
		if h == HookRequest {
			cs.hasReq = true
		}
		if h == HookResponse {
			cs.hasResp = true
		}
	}
	return cs, nil
}

func (cs *CompiledSeal) Report() *VerifyReport { return cs.report }
func (cs *CompiledSeal) HasHook(name string) bool {
	return (name == HookRequest && cs.hasReq) || (name == HookResponse && cs.hasResp)
}
func (cs *CompiledSeal) Close(ctx context.Context) error { return cs.mod.Close(ctx) }

// Eval executes hookName ("on_request" or "on_response") inside a fresh isolated Wasm instance.
func (cs *CompiledSeal) Eval(ctx context.Context, hookName string, ec *ExecContext) (EvalResult, error) {
	start := time.Now()
	if !cs.HasHook(hookName) {
		return EvalResult{}, nil
	}
	callCtx := context.WithValue(ctx, execCtxKey{}, ec)
	inst, err := cs.engine.rt.InstantiateModule(callCtx, cs.mod, wazero.NewModuleConfig().WithName(""))
	if err != nil {
		return EvalResult{Duration: time.Since(start)}, fmt.Errorf("instantiate guard: %w", err)
	}
	defer inst.Close(callCtx)

	fg, ok := inst.ExportedGlobal(FuelGlobal).(api.MutableGlobal)
	if !ok {
		return EvalResult{Duration: time.Since(start)}, errors.New("missing mutable __murk_fuel global")
	}
	fg.Set(uint64(cs.limits.MaxFuel))

	fn := inst.ExportedFunction(hookName)
	if fn == nil {
		return EvalResult{Duration: time.Since(start)}, nil
	}
	res, callErr := fn.Call(callCtx)
	rem := int64(fg.Get())
	used := cs.limits.MaxFuel - rem
	if used < 0 {
		used = cs.limits.MaxFuel
	}
	out := EvalResult{FuelUsed: used, Duration: time.Since(start)}
	if callErr != nil {
		if rem < 0 {
			out.FuelExhausted = true
			return out, fmt.Errorf("guard exhausted fuel (%d ops)", cs.limits.MaxFuel)
		}
		return out, fmt.Errorf("guard trap in %s: %w", hookName, callErr)
	}
	if len(res) > 0 {
		out.ReturnCode = int32(res[0])
	}
	return out, nil
}

// ── Narrow Host ABI Implementations ─────────────────────────────────────────

func getEC(ctx context.Context) *ExecContext {
	ec, _ := ctx.Value(execCtxKey{}).(*ExecContext)
	return ec
}

func readMem(m api.Module, ptr, length int32) ([]byte, bool) {
	if ptr < 0 || length < 0 || length > 64*1024 {
		return nil, false
	}
	if length == 0 {
		return nil, true
	}
	return m.Memory().Read(uint32(ptr), uint32(length))
}

func writeMem(m api.Module, ptr, capLen int32, data []byte) int32 {
	if ptr < 0 || capLen <= 0 {
		return -1
	}
	n := len(data)
	if n > int(capLen) {
		n = int(capLen)
	}
	if !m.Memory().Write(uint32(ptr), data[:n]) {
		return -1
	}
	return int32(n)
}

func (e *Engine) hostGetField(ctx context.Context, m api.Module, kind, keyPtr, keyLen, outPtr, outCap int32) int32 {
	ec := getEC(ctx)
	if ec == nil {
		return -1
	}
	keyBytes, ok := readMem(m, keyPtr, keyLen)
	if !ok {
		return -1
	}
	key := string(keyBytes)
	var val []byte
	found := false

	switch kind {
	case FieldMethod:
		val, found = []byte(ec.Method), true
	case FieldPath:
		val, found = []byte(ec.RawPath), true
	case FieldNormPath:
		val, found = []byte(ec.NormPath), true
	case FieldQuery:
		if key == "" {
			val, found = []byte(ec.RawQuery), ec.RawQuery != ""
		} else if ec.Query != nil && ec.Query.Has(key) {
			val, found = []byte(ec.Query.Get(key)), true
		}
	case FieldReqHeader:
		if ec.ReqHeaders != nil {
			if v := ec.ReqHeaders.Get(key); v != "" {
				val, found = []byte(v), true
			}
		}
	case FieldReqBody:
		val, found = ec.ReqBody, len(ec.ReqBody) > 0
	case FieldReqJSON:
		if s, ok := QueryJSON(ec.ReqBody, key); ok {
			val, found = []byte(s), true
		}
	case FieldJWTClaim:
		if ec.JWTClaims != nil {
			if v, ok := ec.JWTClaims[key]; ok {
				val, found = []byte(formatScalar(v)), true
			}
		}
	case FieldRespStatus:
		if ec.RespStatus > 0 {
			val, found = []byte(strconv.Itoa(ec.RespStatus)), true
		}
	case FieldRespHeader:
		if ec.RespHeaders != nil {
			if v := ec.RespHeaders.Get(key); v != "" {
				val, found = []byte(v), true
			}
		}
	case FieldRespBody:
		val, found = ec.RespBody, len(ec.RespBody) > 0
	case FieldRespJSON:
		if s, ok := QueryJSON(ec.RespBody, key); ok {
			val, found = []byte(s), true
		}
	case FieldCookie:
		if ec.Cookies != nil {
			if v, ok := ec.Cookies[key]; ok {
				val, found = []byte(v), true
			}
		}
	case FieldReqForm:
		if len(ec.ReqBody) > 0 {
			if form, err := url.ParseQuery(string(ec.ReqBody)); err == nil && form.Has(key) {
				val, found = []byte(form.Get(key)), true
			}
		}
	}
	if !found {
		return -1
	}
	return writeMem(m, outPtr, outCap, val)
}

func (e *Engine) hostDeny(ctx context.Context, m api.Module, status, reasonPtr, reasonLen int32) {
	ec := getEC(ctx)
	if ec == nil {
		return
	}
	if status < 400 || status > 599 {
		status = http.StatusForbidden
	}
	reason, _ := readMem(m, reasonPtr, reasonLen)
	ec.Denied = true
	ec.DenyStatus = int(status)
	ec.DenyReason = string(reason)
}

func (e *Engine) hostStripJSONKey(ctx context.Context, m api.Module, phase, pathPtr, pathLen int32) int32 {
	ec := getEC(ctx)
	if ec == nil {
		return 0
	}
	p, ok := readMem(m, pathPtr, pathLen)
	if !ok || len(p) == 0 {
		return 0
	}
	if phase == PhaseReq {
		if nb, changed := StripJSONKey(ec.ReqBody, string(p)); changed {
			ec.ReqBody = nb
			ec.ReqBodyMutated = true
			return 1
		}
	} else if phase == PhaseResp {
		if nb, changed := StripJSONKey(ec.RespBody, string(p)); changed {
			ec.RespBody = nb
			ec.RespBodyMutated = true
			return 1
		}
	}
	return 0
}

func (e *Engine) hostSetHeader(ctx context.Context, m api.Module, phase, namePtr, nameLen, valPtr, valLen int32) int32 {
	ec := getEC(ctx)
	if ec == nil {
		return 0
	}
	nb, ok1 := readMem(m, namePtr, nameLen)
	vb, ok2 := readMem(m, valPtr, valLen)
	if !ok1 || !ok2 || len(nb) == 0 {
		return 0
	}
	name := http.CanonicalHeaderKey(strings.TrimSpace(string(nb)))
	val := string(vb)
	if phase == PhaseReq {
		if ec.SetReqHeaders == nil {
			ec.SetReqHeaders = map[string]string{}
		}
		ec.SetReqHeaders[name] = val
		if ec.ReqHeaders != nil {
			if val == "" {
				ec.ReqHeaders.Del(name)
			} else {
				ec.ReqHeaders.Set(name, val)
			}
		}
		return 1
	}
	if phase == PhaseResp {
		if ec.SetRespHeaders == nil {
			ec.SetRespHeaders = map[string]string{}
		}
		ec.SetRespHeaders[name] = val
		if ec.RespHeaders != nil {
			if val == "" {
				ec.RespHeaders.Del(name)
			} else {
				ec.RespHeaders.Set(name, val)
			}
		}
		return 1
	}
	return 0
}

func (e *Engine) hostCheckURL(_ context.Context, m api.Module, urlPtr, urlLen int32) int32 {
	ub, ok := readMem(m, urlPtr, urlLen)
	if !ok || len(ub) == 0 {
		return URLInvalid
	}
	return ClassifyURL(string(ub))
}

func (e *Engine) hostKVHas(_ context.Context, m api.Module, nsPtr, nsLen, keyPtr, keyLen int32) int32 {
	ns, ok1 := readMem(m, nsPtr, nsLen)
	k, ok2 := readMem(m, keyPtr, keyLen)
	if !ok1 || !ok2 {
		return 0
	}
	if e.state.Has(string(ns), string(k), time.Now()) {
		return 1
	}
	return 0
}

func (e *Engine) hostKVPut(_ context.Context, m api.Module, nsPtr, nsLen, keyPtr, keyLen, ttlMs int32) int32 {
	ns, ok1 := readMem(m, nsPtr, nsLen)
	k, ok2 := readMem(m, keyPtr, keyLen)
	if !ok1 || !ok2 {
		return 0
	}
	e.state.Put(string(ns), string(k), time.Duration(ttlMs)*time.Millisecond, time.Now())
	return 1
}

func (e *Engine) hostLeaseAcquire(_ context.Context, m api.Module, keyPtr, keyLen, ttlMs int32) int32 {
	k, ok := readMem(m, keyPtr, keyLen)
	if !ok || len(k) == 0 {
		return 0
	}
	if e.state.AcquireLease(string(k), time.Duration(ttlMs)*time.Millisecond, time.Now()) {
		return 1
	}
	return 0
}

// Helper for extracting JSON response error body consistently.
func denyJSON(reason string) []byte {
	b, _ := json.Marshal(map[string]string{"error": reason})
	return b
}
