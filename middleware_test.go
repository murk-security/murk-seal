package seal

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ── Pure-Go Wasm 1.0 test module builder (zero rustc dependency) ──────────────

type wasmImportDef struct {
	name    string
	typeIdx uint32
}

type wasmFuncDef struct {
	exportName string
	typeIdx    uint32
	locals     []byte // pairs of (count, valtype) encoded via writeU32 + type
	body       []byte
}

func buildTestWasm(types []funcSig, imports []wasmImportDef, funcs []wasmFuncDef, dataOff uint32, data []byte) []byte {
	var out bytes.Buffer
	out.Write([]byte("\x00asm\x01\x00\x00\x00"))

	// Section 1: Type
	var tsec bytes.Buffer
	writeU32(&tsec, uint32(len(types)))
	for _, s := range types {
		tsec.WriteByte(0x60)
		writeU32(&tsec, uint32(len(s.params)))
		tsec.Write(s.params)
		writeU32(&tsec, uint32(len(s.results)))
		tsec.Write(s.results)
	}
	writeSection(&out, 1, tsec.Bytes())

	// Section 2: Import
	if len(imports) > 0 {
		var isec bytes.Buffer
		writeU32(&isec, uint32(len(imports)))
		for _, imp := range imports {
			writeStr(&isec, ImportModule)
			writeStr(&isec, imp.name)
			isec.WriteByte(0x00) // func
			writeU32(&isec, imp.typeIdx)
		}
		writeSection(&out, 2, isec.Bytes())
	}

	// Section 3: Function
	var fsec bytes.Buffer
	writeU32(&fsec, uint32(len(funcs)))
	for _, fn := range funcs {
		writeU32(&fsec, fn.typeIdx)
	}
	writeSection(&out, 3, fsec.Bytes())

	// Section 5: Memory (explicit min=1, max=1 page = 64 KiB)
	writeSection(&out, 5, []byte{0x01, 0x01, 0x01, 0x01})

	// Section 7: Export ("memory" + each exported function)
	var esec bytes.Buffer
	exportCount := uint32(1)
	for _, fn := range funcs {
		if fn.exportName != "" {
			exportCount++
		}
	}
	writeU32(&esec, exportCount)
	writeStr(&esec, "memory")
	esec.WriteByte(0x02)
	writeU32(&esec, 0)
	for i, fn := range funcs {
		if fn.exportName != "" {
			writeStr(&esec, fn.exportName)
			esec.WriteByte(0x00)
			writeU32(&esec, uint32(len(imports)+i))
		}
	}
	writeSection(&out, 7, esec.Bytes())

	// Section 10: Code
	var csec bytes.Buffer
	writeU32(&csec, uint32(len(funcs)))
	for _, fn := range funcs {
		var fb bytes.Buffer
		if len(fn.locals) == 0 {
			writeU32(&fb, 0)
		} else {
			fb.Write(fn.locals)
		}
		fb.Write(fn.body)
		fb.WriteByte(0x0b) // end
		writeU32(&csec, uint32(fb.Len()))
		csec.Write(fb.Bytes())
	}
	writeSection(&out, 10, csec.Bytes())

	// Section 11: Data (active segment at dataOff)
	if len(data) > 0 {
		var dsec bytes.Buffer
		writeU32(&dsec, 1) // 1 segment
		writeU32(&dsec, 0) // memory index 0
		dsec.WriteByte(0x41)
		writeS64(&dsec, int64(dataOff))
		dsec.WriteByte(0x0b)
		writeU32(&dsec, uint32(len(data)))
		dsec.Write(data)
		writeSection(&out, 11, dsec.Bytes())
	}
	return out.Bytes()
}

func emitI32Const(b *bytes.Buffer, v int32) {
	b.WriteByte(0x41)
	writeS64(b, int64(v))
}

func emitCall(b *bytes.Buffer, idx uint32) {
	b.WriteByte(0x10)
	writeU32(b, idx)
}

func wasmAllowGuard(hook string) []byte {
	var body bytes.Buffer
	emitI32Const(&body, 0)
	return buildTestWasm(
		[]funcSig{{params: nil, results: []byte{0x7f}}},
		nil,
		[]wasmFuncDef{{exportName: hook, typeIdx: 0, body: body.Bytes()}},
		0, nil,
	)
}

func wasmBlockIfFieldPresentGuard(hook string, fieldKind int32, key string, status int32, reason string) []byte {
	const base = 1024
	keyOff := int32(base)
	reasonOff := int32(base + len(key))
	data := append([]byte(key), []byte(reason)...)

	types := []funcSig{
		{params: nil, results: []byte{0x7f}},                                  // 0: () -> i32
		{params: []byte{0x7f, 0x7f, 0x7f, 0x7f, 0x7f}, results: []byte{0x7f}}, // 1: get_field
		{params: []byte{0x7f, 0x7f, 0x7f}, results: nil},                      // 2: deny
	}
	imports := []wasmImportDef{
		{name: "get_field", typeIdx: 1}, // func 0
		{name: "deny", typeIdx: 2},      // func 1
	}

	var body bytes.Buffer
	emitI32Const(&body, fieldKind)
	emitI32Const(&body, keyOff)
	emitI32Const(&body, int32(len(key)))
	emitI32Const(&body, 2048) // out_ptr
	emitI32Const(&body, 256)  // out_cap
	emitCall(&body, 0)        // get_field -> n
	emitI32Const(&body, 0)
	body.WriteByte(0x4e)           // i32.ge_s
	body.Write([]byte{0x04, 0x40}) // if (void)
	emitI32Const(&body, status)
	emitI32Const(&body, reasonOff)
	emitI32Const(&body, int32(len(reason)))
	emitCall(&body, 1) // deny
	emitI32Const(&body, 1)
	body.WriteByte(0x0f) // return 1
	body.WriteByte(0x0b) // end if
	emitI32Const(&body, 0)

	return buildTestWasm(types, imports, []wasmFuncDef{{exportName: hook, typeIdx: 0, body: body.Bytes()}}, base, data)
}

func wasmAlwaysBlockGuard(hook string, status int32, reason string) []byte {
	const base = 1024
	types := []funcSig{
		{params: nil, results: []byte{0x7f}},
		{params: []byte{0x7f, 0x7f, 0x7f}, results: nil},
	}
	imports := []wasmImportDef{{name: "deny", typeIdx: 1}}
	var body bytes.Buffer
	emitI32Const(&body, status)
	emitI32Const(&body, base)
	emitI32Const(&body, int32(len(reason)))
	emitCall(&body, 0)
	emitI32Const(&body, 1)
	return buildTestWasm(types, imports, []wasmFuncDef{{exportName: hook, typeIdx: 0, body: body.Bytes()}}, base, []byte(reason))
}

func wasmRewriteGuard(hook string, phase int32, stripKey, setHdrName, setHdrVal, delHdrName string) []byte {
	const base = 1024
	var data []byte
	addStr := func(s string) (int32, int32) {
		off := int32(base + len(data))
		data = append(data, []byte(s)...)
		return off, int32(len(s))
	}
	skOff, skLen := addStr(stripKey)
	snOff, snLen := addStr(setHdrName)
	svOff, svLen := addStr(setHdrVal)
	dnOff, dnLen := addStr(delHdrName)

	types := []funcSig{
		{params: nil, results: []byte{0x7f}},                                  // 0: hook
		{params: []byte{0x7f, 0x7f, 0x7f}, results: []byte{0x7f}},             // 1: strip_json_key
		{params: []byte{0x7f, 0x7f, 0x7f, 0x7f, 0x7f}, results: []byte{0x7f}}, // 2: set_header
	}
	imports := []wasmImportDef{
		{name: "strip_json_key", typeIdx: 1}, // func 0
		{name: "set_header", typeIdx: 2},     // func 1
	}

	var body bytes.Buffer
	if skLen > 0 {
		emitI32Const(&body, phase)
		emitI32Const(&body, skOff)
		emitI32Const(&body, skLen)
		emitCall(&body, 0)
		body.WriteByte(0x1a) // drop
	}
	if snLen > 0 {
		emitI32Const(&body, phase)
		emitI32Const(&body, snOff)
		emitI32Const(&body, snLen)
		emitI32Const(&body, svOff)
		emitI32Const(&body, svLen)
		emitCall(&body, 1)
		body.WriteByte(0x1a) // drop
	}
	if dnLen > 0 {
		emitI32Const(&body, phase)
		emitI32Const(&body, dnOff)
		emitI32Const(&body, dnLen)
		emitI32Const(&body, 0)
		emitI32Const(&body, 0)
		emitCall(&body, 1)
		body.WriteByte(0x1a) // drop
	}
	emitI32Const(&body, 0)
	return buildTestWasm(types, imports, []wasmFuncDef{{exportName: hook, typeIdx: 0, body: body.Bytes()}}, base, data)
}

func wasmSSRFGuard(jsonKey string) []byte {
	const base = 1024
	reason := "ssrf target blocked"
	keyOff := int32(base)
	reasonOff := int32(base + len(jsonKey))
	data := append([]byte(jsonKey), []byte(reason)...)

	types := []funcSig{
		{params: nil, results: []byte{0x7f}},                                  // 0: hook
		{params: []byte{0x7f, 0x7f, 0x7f, 0x7f, 0x7f}, results: []byte{0x7f}}, // 1: get_field
		{params: []byte{0x7f, 0x7f}, results: []byte{0x7f}},                   // 2: check_url
		{params: []byte{0x7f, 0x7f, 0x7f}, results: nil},                      // 3: deny
	}
	imports := []wasmImportDef{
		{name: "get_field", typeIdx: 1}, // func 0
		{name: "check_url", typeIdx: 2}, // func 1
		{name: "deny", typeIdx: 3},      // func 2
	}

	var locals bytes.Buffer
	writeU32(&locals, 1) // 1 decl group
	writeU32(&locals, 1) // 1 local
	locals.WriteByte(0x7f)

	var body bytes.Buffer
	emitI32Const(&body, FieldReqJSON)
	emitI32Const(&body, keyOff)
	emitI32Const(&body, int32(len(jsonKey)))
	emitI32Const(&body, 2048)
	emitI32Const(&body, 512)
	emitCall(&body, 0)          // get_field -> len
	body.Write([]byte{0x22, 0}) // local.tee 0
	emitI32Const(&body, 0)
	body.WriteByte(0x4a)           // i32.gt_s
	body.Write([]byte{0x04, 0x40}) // if len > 0
	emitI32Const(&body, 2048)
	body.Write([]byte{0x20, 0}) // local.get 0
	emitCall(&body, 1)          // check_url -> mask
	emitI32Const(&body, 0)
	body.WriteByte(0x47)           // i32.ne
	body.Write([]byte{0x04, 0x40}) // if mask != 0
	emitI32Const(&body, 403)
	emitI32Const(&body, reasonOff)
	emitI32Const(&body, int32(len(reason)))
	emitCall(&body, 2) // deny
	emitI32Const(&body, 1)
	body.WriteByte(0x0f) // return 1
	body.WriteByte(0x0b) // end inner if
	body.WriteByte(0x0b) // end outer if
	emitI32Const(&body, 0)

	return buildTestWasm(types, imports, []wasmFuncDef{{exportName: HookRequest, typeIdx: 0, locals: locals.Bytes(), body: body.Bytes()}}, base, data)
}

func wasmLeaseGuard(claimKey string) []byte {
	const base = 1024
	reason := "concurrent redemption blocked"
	keyOff := int32(base)
	reasonOff := int32(base + len(claimKey))
	data := append([]byte(claimKey), []byte(reason)...)

	types := []funcSig{
		{params: nil, results: []byte{0x7f}},                                  // 0: hook
		{params: []byte{0x7f, 0x7f, 0x7f, 0x7f, 0x7f}, results: []byte{0x7f}}, // 1: get_field
		{params: []byte{0x7f, 0x7f, 0x7f}, results: []byte{0x7f}},             // 2: lease_acquire
		{params: []byte{0x7f, 0x7f, 0x7f}, results: nil},                      // 3: deny
	}
	imports := []wasmImportDef{
		{name: "get_field", typeIdx: 1},     // func 0
		{name: "lease_acquire", typeIdx: 2}, // func 1
		{name: "deny", typeIdx: 3},          // func 2
	}

	var locals bytes.Buffer
	writeU32(&locals, 1)
	writeU32(&locals, 1)
	locals.WriteByte(0x7f)

	var body bytes.Buffer
	emitI32Const(&body, FieldJWTClaim)
	emitI32Const(&body, keyOff)
	emitI32Const(&body, int32(len(claimKey)))
	emitI32Const(&body, 2048)
	emitI32Const(&body, 128)
	emitCall(&body, 0)
	body.Write([]byte{0x22, 0}) // local.tee 0
	emitI32Const(&body, 0)
	body.WriteByte(0x4a) // i32.gt_s
	body.Write([]byte{0x04, 0x40})
	emitI32Const(&body, 2048)
	body.Write([]byte{0x20, 0})
	emitI32Const(&body, 2000) // ttl_ms
	emitCall(&body, 1)        // lease_acquire -> 0 or 1
	body.WriteByte(0x45)      // i32.eqz
	body.Write([]byte{0x04, 0x40})
	emitI32Const(&body, 409)
	emitI32Const(&body, reasonOff)
	emitI32Const(&body, int32(len(reason)))
	emitCall(&body, 2)
	emitI32Const(&body, 1)
	body.WriteByte(0x0f)
	body.WriteByte(0x0b)
	body.WriteByte(0x0b)
	emitI32Const(&body, 0)

	return buildTestWasm(types, imports, []wasmFuncDef{{exportName: HookRequest, typeIdx: 0, locals: locals.Bytes(), body: body.Bytes()}}, base, data)
}

func wasmInfiniteLoopGuard(hook string) []byte {
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x40}) // loop (void)
	body.Write([]byte{0x0c, 0x00}) // br 0
	body.WriteByte(0x0b)           // end loop
	emitI32Const(&body, 0)
	return buildTestWasm(
		[]funcSig{{params: nil, results: []byte{0x7f}}},
		nil,
		[]wasmFuncDef{{exportName: hook, typeIdx: 0, body: body.Bytes()}},
		0, nil,
	)
}

func wasmTrapGuard(hook string) []byte {
	return buildTestWasm(
		[]funcSig{{params: nil, results: []byte{0x7f}}},
		nil,
		[]wasmFuncDef{{exportName: hook, typeIdx: 0, body: []byte{0x00}}}, // unreachable
		0, nil,
	)
}

// loadDemoIDORWasm loads the precompiled 775-byte cross-tenant IDOR Wasm guard shipped with the repo.
func loadDemoIDORWasm(t *testing.T) []byte {
	t.Helper()
	b, err := ReadBundleFile(filepath.Join("cmd", "murk-seal", "demo_idor.mseal"))
	if err != nil {
		t.Fatalf("ReadBundleFile demo_idor.mseal: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(b.WasmB64)
	if err != nil {
		t.Fatalf("decode demo_idor wasm_b64: %v", err)
	}
	return raw
}

func mustCompileTestGuard(t *testing.T, eng *Engine, id, mode string, routes []RouteRule, rawWasm []byte, lim Limits) Guard {
	t.Helper()
	cs, err := eng.Compile(context.Background(), rawWasm, lim)
	if err != nil {
		t.Fatalf("eng.Compile(%s): %v", id, err)
	}
	t.Cleanup(func() { _ = cs.Close(context.Background()) })
	return Guard{
		Manifest: Manifest{
			ID:        id,
			FindingID: "F-" + id,
			Mode:      mode,
			Routes:    routes,
			Limits:    lim,
		},
		Compiled: cs,
	}
}

func mustSignedBundle(t *testing.T, id, mode string, routes []RouteRule, rawWasm []byte, lim Limits, priv []byte) *Bundle {
	t.Helper()
	b, _, err := BuildBundle(Manifest{
		ID:        id,
		FindingID: "F-" + id,
		Title:     id,
		Tier:      2,
		Mode:      mode,
		Routes:    routes,
		Limits:    lim,
	}, rawWasm, "", &ProofReceipt{ExploitBlocked: true})
	if err != nil {
		t.Fatalf("BuildBundle(%s): %v", id, err)
	}
	if priv != nil {
		if err := SignBundle(b, priv); err != nil {
			t.Fatalf("SignBundle(%s): %v", id, err)
		}
	}
	return b
}

// ── Tests ────────────────────────────────────────────────────────────────────

func TestMiddlewareZeroConfigAndUnguardedPassthrough(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	t.Run("zero config passes requests cleanly", func(t *testing.T) {
		mw := NewMiddleware(MiddlewareConfig{})
		h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte("ok"))
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if rec.Code != http.StatusAccepted || rec.Body.String() != "ok" {
			t.Fatalf("got status=%d body=%q", rec.Code, rec.Body.String())
		}
	})

	t.Run("nil next handler defaults to 404 without panic", func(t *testing.T) {
		h := NewMiddleware(MiddlewareConfig{})(nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/missing", nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", rec.Code)
		}
	})

	t.Run("unguarded route skips buffering and emits allow decision", func(t *testing.T) {
		guard := mustCompileTestGuard(t, eng, "seal-admin", ModeEnforce,
			[]RouteRule{{Methods: []string{"GET"}, PathPrefix: "/admin"}},
			wasmAlwaysBlockGuard(HookRequest, 403, "blocked"), DefaultLimits())

		var gotDecision Decision
		var downstreamCalled bool
		h := NewMiddleware(MiddlewareConfig{
			Engine: eng,
			Guards: []Guard{guard},
			OnDecision: func(_ *http.Request, d Decision) {
				gotDecision = d
			},
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			downstreamCalled = true
			b, _ := io.ReadAll(r.Body)
			_, _ = w.Write(b)
		}))

		payload := strings.Repeat("stream-byte-", 500)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/public/upload", strings.NewReader(payload)))
		if !downstreamCalled || rec.Code != http.StatusOK || rec.Body.String() != payload {
			t.Fatalf("unguarded route disrupted: called=%v status=%d len=%d", downstreamCalled, rec.Code, rec.Body.Len())
		}
		if gotDecision.Action != ActionAllow || len(gotDecision.MatchedSeals) != 0 {
			t.Fatalf("unexpected decision: %+v", gotDecision)
		}
	})
}

func TestMiddlewareRequestAllowBlockAndPathCanonicalization(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	hdrGuard := mustCompileTestGuard(t, eng, "seal-nextjs", ModeEnforce,
		[]RouteRule{{PathPrefix: "/"}},
		wasmBlockIfFieldPresentGuard(HookRequest, FieldReqHeader, "x-middleware-subrequest", 403, "CVE-2025-29927 blocked"),
		DefaultLimits())
	adminGuard := mustCompileTestGuard(t, eng, "seal-setup", ModeEnforce,
		[]RouteRule{{PathPrefix: "/setup"}},
		wasmAlwaysBlockGuard(HookRequest, 403, "setup endpoint blocked"),
		DefaultLimits())

	var downstreamHits atomic.Int32
	var lastDecision Decision
	h := NewMiddleware(MiddlewareConfig{
		Engine: eng,
		Guards: []Guard{hdrGuard, adminGuard},
		OnDecision: func(_ *http.Request, d Decision) {
			lastDecision = d
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("app-ok"))
	}))

	// 1. Clean request -> allowed
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dashboard", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "app-ok" || downstreamHits.Load() != 1 {
		t.Fatalf("clean request failed: st=%d body=%q hits=%d", rec.Code, rec.Body.String(), downstreamHits.Load())
	}
	if lastDecision.Action != ActionAllow || lastDecision.FuelUsed <= 0 {
		t.Fatalf("expected allow with fuel > 0, got %+v", lastDecision)
	}

	// 2. Spoofed x-middleware-subrequest header -> blocked 403 before downstream runs
	req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	req.Header.Set("X-Middleware-Subrequest", "middleware:middleware")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || downstreamHits.Load() != 1 {
		t.Fatalf("exploit header not blocked: st=%d hits=%d", rec.Code, downstreamHits.Load())
	}
	if rec.Header().Get("X-Murk-Seal") != "seal-nextjs" || !strings.Contains(rec.Body.String(), "CVE-2025-29927") {
		t.Fatalf("unexpected block response: hdr=%q body=%q", rec.Header().Get("X-Murk-Seal"), rec.Body.String())
	}
	if lastDecision.Action != ActionBlock || lastDecision.Phase != "request" || lastDecision.SealID != "seal-nextjs" {
		t.Fatalf("unexpected block decision: %+v", lastDecision)
	}

	// 3. Traversal / double-encoded / double-slash evasions onto /setup -> all blocked 403!
	for _, p := range []string{"/setup/admin", "//setup/admin", "/pages/../setup/admin", "/%73etup/admin", "/pages/%252e%252e/setup/admin"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusForbidden || downstreamHits.Load() != 1 {
			t.Fatalf("evasion path %q bypassed seal: st=%d hits=%d", p, rec.Code, downstreamHits.Load())
		}
	}
}

type trackingBody struct {
	io.Reader
	closed atomic.Bool
}

func (tb *trackingBody) Close() error {
	tb.closed.Store(true)
	return nil
}

func TestMiddlewareRequestBodyLosslessRestoration(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	ssrfGuard := mustCompileTestGuard(t, eng, "seal-ssrf", ModeEnforce,
		[]RouteRule{{Methods: []string{"POST"}, PathPrefix: "/api/webhooks"}},
		wasmSSRFGuard("url"), DefaultLimits())

	cases := []struct {
		name        string
		body        []byte
		expectCode  int
		nilBody     bool
		noBody      bool
		checkGetBdy bool
	}{
		{
			name:        "json with whitespace and 64-bit id preserved byte-for-byte",
			body:        []byte("{\n  \"id\": 9007199254740993,\n  \"url\": \"https://hooks.example.com/ok\"\n}\n"),
			expectCode:  http.StatusOK,
			checkGetBdy: true,
		},
		{
			name:        "arbitrary binary payload preserved byte-for-byte",
			body:        []byte{0x00, 0x01, 0x02, 0xff, 0xfe, 0x7f, '\r', '\n', 'A', 'B'},
			expectCode:  http.StatusOK,
			checkGetBdy: true,
		},
		{
			name:        "malformed json passes untouched without panic",
			body:        []byte(`{"url": "unterminated`),
			expectCode:  http.StatusOK,
			checkGetBdy: true,
		},
		{
			name:       "empty body",
			body:       []byte{},
			expectCode: http.StatusOK,
		},
		{
			name:       "http.NoBody",
			noBody:     true,
			expectCode: http.StatusOK,
		},
		{
			name:       "nil body",
			nilBody:    true,
			expectCode: http.StatusOK,
		},
		{
			name:       "SSRF IMDS blocked",
			body:       []byte(`{"url":"http://169.254.169.254/latest/meta-data/"}`),
			expectCode: http.StatusForbidden,
		},
		{
			name:       "SSRF hex IPv4 blocked",
			body:       []byte(`{"url":"http://0x7f000001/admin"}`),
			expectCode: http.StatusForbidden,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotBody []byte
			var gotCL int64
			var getBodyMatch bool

			h := NewMiddleware(MiddlewareConfig{
				Engine: eng,
				Guards: []Guard{ssrfGuard},
			})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotCL = r.ContentLength
				if r.Body != nil {
					gotBody, _ = io.ReadAll(r.Body)
					_ = r.Body.Close()
				}
				if tc.checkGetBdy && r.GetBody != nil {
					rc, err := r.GetBody()
					if err == nil {
						gb, _ := io.ReadAll(rc)
						_ = rc.Close()
						getBodyMatch = bytes.Equal(gb, tc.body)
					}
				}
				w.WriteHeader(http.StatusOK)
			}))

			var req *http.Request
			var tb *trackingBody
			switch {
			case tc.nilBody:
				req = httptest.NewRequest(http.MethodPost, "/api/webhooks", nil)
				req.Body = nil
			case tc.noBody:
				req = httptest.NewRequest(http.MethodPost, "/api/webhooks", http.NoBody)
			default:
				tb = &trackingBody{Reader: bytes.NewReader(tc.body)}
				req = httptest.NewRequest(http.MethodPost, "/api/webhooks", tb)
				req.ContentLength = int64(len(tc.body))
			}

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.expectCode {
				t.Fatalf("status=%d, want %d (body=%q)", rec.Code, tc.expectCode, rec.Body.String())
			}
			if tc.expectCode == http.StatusOK && !tc.nilBody && !tc.noBody {
				if !bytes.Equal(gotBody, tc.body) {
					t.Fatalf("restored body mismatch: got %q, want %q", gotBody, tc.body)
				}
				if gotCL != int64(len(tc.body)) {
					t.Fatalf("ContentLength=%d, want %d", gotCL, len(tc.body))
				}
				if tc.checkGetBdy && !getBodyMatch {
					t.Fatal("r.GetBody did not reproduce exact original body")
				}
				if tb != nil && !tb.closed.Load() {
					t.Fatal("closing restored r.Body did not propagate Close to original body")
				}
			}
		})
	}
}

func TestMiddlewareRequestBodyAndHeaderRewrite(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	guard := mustCompileTestGuard(t, eng, "seal-ma", ModeEnforce,
		[]RouteRule{{Methods: []string{"PATCH"}, PathPrefix: "/api/profile"}},
		wasmRewriteGuard(HookRequest, PhaseReq, "role", "X-Seal-Sanitized", "true", "X-Debug-Admin"),
		DefaultLimits())

	var gotBody string
	var gotCL int64
	var gotCLHdr, gotSanitized, gotDeleted string
	var gotDec Decision

	h := NewMiddleware(MiddlewareConfig{
		Engine: eng,
		Guards: []Guard{guard},
		OnDecision: func(_ *http.Request, d Decision) {
			gotDec = d
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		gotCL = r.ContentLength
		gotCLHdr = r.Header.Get("Content-Length")
		gotSanitized = r.Header.Get("X-Seal-Sanitized")
		gotDeleted = r.Header.Get("X-Debug-Admin")
		w.WriteHeader(http.StatusOK)
	}))

	in := `{"id":9007199254740993,"name":"alice","role":"superadmin"}`
	req := httptest.NewRequest(http.MethodPatch, "/api/profile", strings.NewReader(in))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Length", fmt.Sprintf("%d", len(in)))
	req.Header.Set("X-Debug-Admin", "1")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if strings.Contains(gotBody, "superadmin") || !strings.Contains(gotBody, "alice") || !strings.Contains(gotBody, "9007199254740993") {
		t.Fatalf("unexpected rewritten request body: %s", gotBody)
	}
	if gotCL != int64(len(gotBody)) || gotCLHdr != fmt.Sprintf("%d", len(gotBody)) {
		t.Fatalf("Content-Length not updated after rewrite: cl=%d hdr=%q bodyLen=%d", gotCL, gotCLHdr, len(gotBody))
	}
	if gotSanitized != "true" || gotDeleted != "" {
		t.Fatalf("request header rewrite failed: sanitized=%q deleted=%q", gotSanitized, gotDeleted)
	}
	if gotDec.Action != ActionMutate || !gotDec.Mutated || gotDec.Phase != "request" || gotDec.SealID != "seal-ma" {
		t.Fatalf("unexpected decision: %+v", gotDec)
	}
}

func TestMiddlewareResponseIDORAndExtractIdentity(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	type authCtxKey struct{}
	idorGuard := mustCompileTestGuard(t, eng, "seal-idor", ModeEnforce,
		[]RouteRule{{Methods: []string{"GET"}, PathPrefix: "/api/invoices/"}},
		loadDemoIDORWasm(t), DefaultLimits())

	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Secret-Origin", "must-not-leak-on-block")
		if strings.HasSuffix(r.URL.Path, "/inv_100") {
			_, _ = w.Write([]byte(`{"id":"inv_100","workspaceId":"ws_alice","total":4200}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"inv_200","workspaceId":"ws_bob","total":99500}`))
	})

	var lastDec Decision
	h := NewMiddleware(MiddlewareConfig{
		Engine: eng,
		Guards: []Guard{idorGuard},
		ExtractIdentity: func(ctx context.Context) map[string]any {
			m, _ := ctx.Value(authCtxKey{}).(map[string]any)
			return m
		},
		OnDecision: func(_ *http.Request, d Decision) {
			lastDec = d
		},
	})(app)

	// 1. Cross-tenant access blocked 404 with zero leaked bytes and discarded origin headers.
	aliceClaims := map[string]any{"ws_id": "ws_alice", "sub": "u_alice"}
	reqLeak := httptest.NewRequest(http.MethodGet, "/api/invoices/inv_200", nil)
	reqLeak = reqLeak.WithContext(context.WithValue(reqLeak.Context(), authCtxKey{}, aliceClaims))
	recLeak := httptest.NewRecorder()
	h.ServeHTTP(recLeak, reqLeak)
	if recLeak.Code != http.StatusNotFound || strings.Contains(recLeak.Body.String(), "ws_bob") || strings.Contains(recLeak.Body.String(), "99500") {
		t.Fatalf("cross-tenant IDOR leaked: st=%d body=%q", recLeak.Code, recLeak.Body.String())
	}
	if recLeak.Header().Get("X-Secret-Origin") != "" {
		t.Fatalf("downstream response header leaked on block: %q", recLeak.Header().Get("X-Secret-Origin"))
	}
	if lastDec.Action != ActionBlock || lastDec.Phase != "response" || lastDec.Status != 404 || lastDec.FuelUsed <= 0 {
		t.Fatalf("unexpected block decision: %+v", lastDec)
	}

	// 2. Own invoice allowed 200 untouched.
	reqOwn := httptest.NewRequest(http.MethodGet, "/api/invoices/inv_100", nil)
	reqOwn = reqOwn.WithContext(context.WithValue(reqOwn.Context(), authCtxKey{}, aliceClaims))
	recOwn := httptest.NewRecorder()
	h.ServeHTTP(recOwn, reqOwn)
	if recOwn.Code != http.StatusOK || !strings.Contains(recOwn.Body.String(), "ws_alice") {
		t.Fatalf("legitimate invoice failed: st=%d body=%q", recOwn.Code, recOwn.Body.String())
	}
	if recOwn.Header().Get("X-Secret-Origin") != "must-not-leak-on-block" {
		t.Fatalf("origin header missing on allow: %q", recOwn.Header().Get("X-Secret-Origin"))
	}
	if lastDec.Action != ActionAllow || lastDec.Status != 200 {
		t.Fatalf("unexpected allow decision: %+v", lastDec)
	}

	// 3. Unauthenticated (ExtractIdentity returns nil) -> blocked 404 fail-closed.
	recAnon := httptest.NewRecorder()
	h.ServeHTTP(recAnon, httptest.NewRequest(http.MethodGet, "/api/invoices/inv_100", nil))
	if recAnon.Code != http.StatusNotFound {
		t.Fatalf("unauthenticated request should be blocked 404, got %d", recAnon.Code)
	}
	// Verify caller's claims map was not mutated.
	if len(aliceClaims) != 2 || aliceClaims["ws_id"] != "ws_alice" {
		t.Fatalf("ExtractIdentity map was mutated: %v", aliceClaims)
	}
}

func TestMiddlewareIdentityPrecedenceJWTAndHeaders(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	type ctxKey struct{}
	jwtSecret := []byte("middleware-jwt-secret")
	idorGuard := mustCompileTestGuard(t, eng, "seal-idor", ModeEnforce,
		[]RouteRule{{Methods: []string{"GET"}, PathPrefix: "/api/invoices/"}},
		loadDemoIDORWasm(t), DefaultLimits())

	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"inv_1","workspaceId":"ws_alice"}`))
	})

	h := NewMiddleware(MiddlewareConfig{
		Engine:              eng,
		Guards:              []Guard{idorGuard},
		JWTSecret:           jwtSecret,
		JWTCookieNames:      []string{"__session"},
		TrustedClaimHeaders: map[string]string{"ws_id": "X-Auth-Workspace"},
		ExtractIdentity: func(ctx context.Context) map[string]any {
			m, _ := ctx.Value(ctxKey{}).(map[string]any)
			return m
		},
	})(app)

	aliceTok := makeHS256JWT(jwtSecret, map[string]any{"ws_id": "ws_alice"})
	bobTok := makeHS256JWT(jwtSecret, map[string]any{"ws_id": "ws_bob"})

	// 1. Cookie JWT (__session) allows matching workspace.
	r1 := httptest.NewRequest(http.MethodGet, "/api/invoices/1", nil)
	r1.AddCookie(&http.Cookie{Name: "__session", Value: aliceTok})
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, r1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("cookie JWT failed: %d", rec1.Code)
	}

	// 2. Trusted header allows matching workspace without JWT.
	r2 := httptest.NewRequest(http.MethodGet, "/api/invoices/1", nil)
	r2.Header.Set("X-Auth-Workspace", "ws_alice")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, r2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("trusted claim header failed: %d", rec2.Code)
	}

	// 3. ExtractIdentity takes precedence over JWT claim (e.g. impersonation/app-resolved tenant).
	r3 := httptest.NewRequest(http.MethodGet, "/api/invoices/1", nil)
	r3.Header.Set("Authorization", "Bearer "+bobTok)
	r3 = r3.WithContext(context.WithValue(r3.Context(), ctxKey{}, map[string]any{"ws_id": "ws_alice"}))
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, r3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("ExtractIdentity precedence failed: %d", rec3.Code)
	}
}

func TestMiddlewareResponseRewriteHeadersAndStatusEdgeCases(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	guard := mustCompileTestGuard(t, eng, "seal-pii", ModeEnforce,
		[]RouteRule{{PathPrefix: "/api/users"}},
		wasmRewriteGuard(HookResponse, PhaseResp, "passwordHash", "X-PII-Scrubbed", "1", "X-Powered-By"),
		DefaultLimits())

	t.Run("scrubs json field, preserves multi-value cookies, deletes pre-existing header", func(t *testing.T) {
		var gotDec Decision
		h := NewMiddleware(MiddlewareConfig{
			Engine:     eng,
			Guards:     []Guard{guard},
			OnDecision: func(_ *http.Request, d Decision) { gotDec = d },
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Powered-By", "leaky-framework")
			w.Header().Add("Set-Cookie", "a=1; Path=/")
			w.Header().Add("Set-Cookie", "b=2; Path=/")
			w.WriteHeader(http.StatusCreated)
			w.WriteHeader(http.StatusInternalServerError) // duplicate WriteHeader must be ignored
			_, _ = w.Write([]byte(`{"id":9007199254740993,"email":"a@b.co","passwordHash":"secret-hash"}`))
		}))

		rec := httptest.NewRecorder()
		rec.Header().Set("X-Powered-By", "outer-server")
		rec.Header().Set("X-Request-Id", "req-42")
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/users/me", nil))

		if rec.Code != http.StatusCreated {
			t.Fatalf("status=%d, want 201", rec.Code)
		}
		body := rec.Body.String()
		if strings.Contains(body, "secret-hash") || !strings.Contains(body, "a@b.co") || !strings.Contains(body, "9007199254740993") {
			t.Fatalf("unexpected scrubbed body: %s", body)
		}
		if rec.Header().Get("X-PII-Scrubbed") != "1" || rec.Header().Get("X-Powered-By") != "" {
			t.Fatalf("response header mutation failed: scrubbed=%q poweredBy=%q", rec.Header().Get("X-PII-Scrubbed"), rec.Header().Get("X-Powered-By"))
		}
		if rec.Header().Get("X-Request-Id") != "req-42" {
			t.Fatalf("pre-existing outer header lost: %q", rec.Header().Get("X-Request-Id"))
		}
		if cookies := rec.Header().Values("Set-Cookie"); len(cookies) != 2 {
			t.Fatalf("expected 2 Set-Cookie headers preserved, got %v", cookies)
		}
		if gotDec.Action != ActionMutate || !gotDec.Mutated || gotDec.Status != http.StatusCreated {
			t.Fatalf("unexpected decision: %+v", gotDec)
		}
	})

	t.Run("204 No Content passes cleanly with empty body", func(t *testing.T) {
		h := NewMiddleware(MiddlewareConfig{
			Engine: eng,
			Guards: []Guard{guard},
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/users/me", nil))
		if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
			t.Fatalf("204 failed: st=%d len=%d", rec.Code, rec.Body.Len())
		}
	})
}

func TestMiddlewareOversizedRequestBodyModesAndNoResponseBypass(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	reqGuard := mustCompileTestGuard(t, eng, "seal-req", ModeEnforce,
		[]RouteRule{{PathPrefix: "/api/upload"}},
		wasmAllowGuard(HookRequest), DefaultLimits())
	bigPayload := strings.Repeat("Z", 3000)

	t.Run("enforce fail-closed returns 413 without calling downstream", func(t *testing.T) {
		var called bool
		var gotDec Decision
		h := NewMiddleware(MiddlewareConfig{
			Engine:       eng,
			Guards:       []Guard{reqGuard},
			MaxBodyBytes: 1024,
			OnDecision:   func(_ *http.Request, d Decision) { gotDec = d },
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/upload", strings.NewReader(bigPayload)))
		if rec.Code != http.StatusRequestEntityTooLarge || called {
			t.Fatalf("expected 413 without downstream call: st=%d called=%v", rec.Code, called)
		}
		if gotDec.Action != ActionBlock || gotDec.Status != http.StatusRequestEntityTooLarge {
			t.Fatalf("unexpected decision: %+v", gotDec)
		}
	})

	t.Run("shadow mode stitches full stream without 413", func(t *testing.T) {
		var gotLen int
		h := NewMiddleware(MiddlewareConfig{
			Engine:       eng,
			Guards:       []Guard{reqGuard},
			Mode:         ModeShadow,
			MaxBodyBytes: 1024,
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			gotLen = len(b)
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/upload", strings.NewReader(bigPayload)))
		if rec.Code != http.StatusOK || gotLen != len(bigPayload) {
			t.Fatalf("shadow oversized upload failed: st=%d gotLen=%d want=%d", rec.Code, gotLen, len(bigPayload))
		}
	})

	t.Run("enforce FailOpen stitches full stream and emits ActionFailOpen", func(t *testing.T) {
		var gotLen int
		var gotDec Decision
		h := NewMiddleware(MiddlewareConfig{
			Engine:       eng,
			Guards:       []Guard{reqGuard},
			FailOpen:     true,
			MaxBodyBytes: 1024,
			OnDecision:   func(_ *http.Request, d Decision) { gotDec = d },
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			gotLen = len(b)
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/upload", strings.NewReader(bigPayload)))
		if rec.Code != http.StatusOK || gotLen != len(bigPayload) || gotDec.Action != ActionFailOpen {
			t.Fatalf("FailOpen oversized upload failed: st=%d gotLen=%d dec=%+v", rec.Code, gotLen, gotDec)
		}
	})

	t.Run("oversized request body cannot bypass on_response IDOR guard", func(t *testing.T) {
		idorGuard := mustCompileTestGuard(t, eng, "seal-idor", ModeEnforce,
			[]RouteRule{{PathPrefix: "/api/invoices/"}},
			loadDemoIDORWasm(t), DefaultLimits())
		h := NewMiddleware(MiddlewareConfig{
			Engine:       eng,
			Guards:       []Guard{idorGuard},
			MaxBodyBytes: 512,
			ExtractIdentity: func(context.Context) map[string]any {
				return map[string]any{"ws_id": "ws_alice"}
			},
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"inv_200","workspaceId":"ws_bob"}`))
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/invoices/inv_200", strings.NewReader(bigPayload)))
		if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "ws_bob") {
			t.Fatalf("oversized request body bypassed on_response IDOR guard: st=%d body=%q", rec.Code, rec.Body.String())
		}
	})
}

func TestMiddlewareOversizedResponseBodyModes(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	idorGuard := mustCompileTestGuard(t, eng, "seal-idor", ModeEnforce,
		[]RouteRule{{PathPrefix: "/api/invoices/"}},
		loadDemoIDORWasm(t), DefaultLimits())

	paddedLeak := `{"workspaceId":"ws_bob","pad":"` + strings.Repeat("A", 4096) + `"}`
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Stream-Check", "present")
		// Write in multiple chunks to verify chunked buffer overflow transition.
		for i := 0; i < len(paddedLeak); i += 512 {
			end := i + 512
			if end > len(paddedLeak) {
				end = len(paddedLeak)
			}
			_, _ = w.Write([]byte(paddedLeak[i:end]))
		}
	})

	t.Run("enforce fail-closed returns 502 with zero leaked bytes", func(t *testing.T) {
		h := NewMiddleware(MiddlewareConfig{
			Engine:       eng,
			Guards:       []Guard{idorGuard},
			MaxBodyBytes: 1024,
			ExtractIdentity: func(context.Context) map[string]any {
				return map[string]any{"ws_id": "ws_alice"}
			},
		})(app)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/invoices/big", nil))
		if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "ws_bob") {
			t.Fatalf("oversized enforce response leaked: st=%d body=%q", rec.Code, rec.Body.String())
		}
	})

	t.Run("shadow mode streams full oversized response intact", func(t *testing.T) {
		h := NewMiddleware(MiddlewareConfig{
			Engine:       eng,
			Guards:       []Guard{idorGuard},
			Mode:         ModeShadow,
			MaxBodyBytes: 1024,
		})(app)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/invoices/big", nil))
		if rec.Code != http.StatusOK || rec.Body.String() != paddedLeak || rec.Header().Get("X-Stream-Check") != "present" {
			t.Fatalf("shadow oversized response broken: st=%d len=%d want=%d", rec.Code, rec.Body.Len(), len(paddedLeak))
		}
	})

	t.Run("enforce FailOpen streams full oversized response intact", func(t *testing.T) {
		var gotDec Decision
		h := NewMiddleware(MiddlewareConfig{
			Engine:       eng,
			Guards:       []Guard{idorGuard},
			FailOpen:     true,
			MaxBodyBytes: 1024,
			OnDecision:   func(_ *http.Request, d Decision) { gotDec = d },
		})(app)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/invoices/big", nil))
		if rec.Code != http.StatusOK || rec.Body.String() != paddedLeak || gotDec.Action != ActionFailOpen {
			t.Fatalf("FailOpen oversized response broken: st=%d len=%d dec=%+v", rec.Code, rec.Body.Len(), gotDec)
		}
	})
}

func TestMiddlewareResponseCompressionHandling(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	idorGuard := mustCompileTestGuard(t, eng, "seal-idor", ModeEnforce,
		[]RouteRule{{PathPrefix: "/api/invoices/"}},
		loadDemoIDORWasm(t), DefaultLimits())

	gzipBytes := func(s string) []byte {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		_, _ = gw.Write([]byte(s))
		_ = gw.Close()
		return buf.Bytes()
	}

	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/invoices/gzip-bob":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzipBytes(`{"id":"inv_2","workspaceId":"ws_bob"}`))
		case "/api/invoices/gzip-alice":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzipBytes(`{"id":"inv_1","workspaceId":"ws_alice"}`))
		case "/api/invoices/gzip-corrupt":
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write([]byte("not-a-valid-gzip-stream"))
		case "/api/invoices/gzip-bomb":
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzipBytes(`{"workspaceId":"ws_bob","pad":"` + strings.Repeat("A", 8192) + `"}`))
		case "/api/invoices/brotli":
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write([]byte("compressed-brotli-ws_bob"))
		}
	})

	aliceExt := func(context.Context) map[string]any { return map[string]any{"ws_id": "ws_alice"} }
	enforceH := NewMiddleware(MiddlewareConfig{
		Engine:          eng,
		Guards:          []Guard{idorGuard},
		MaxBodyBytes:    2048,
		ExtractIdentity: aliceExt,
	})(app)

	// 1. Gzipped cross-tenant leak -> decompressed & blocked 404.
	rec := httptest.NewRecorder()
	enforceH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/invoices/gzip-bob", nil))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "ws_bob") {
		t.Fatalf("gzip IDOR bypassed: st=%d body=%q", rec.Code, rec.Body.String())
	}

	// 2. Gzipped own invoice -> decompressed, verified, allowed 200 without stale Content-Encoding.
	rec = httptest.NewRecorder()
	enforceH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/invoices/gzip-alice", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "" || !strings.Contains(rec.Body.String(), "ws_alice") {
		t.Fatalf("legit gzip response failed: st=%d ce=%q body=%q", rec.Code, rec.Header().Get("Content-Encoding"), rec.Body.String())
	}

	// 3. Corrupt gzip -> 502 fail-closed.
	rec = httptest.NewRecorder()
	enforceH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/invoices/gzip-corrupt", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("corrupt gzip not fail-closed: st=%d", rec.Code)
	}

	// 4. Gzip bomb (> MaxBodyBytes decompressed) -> 502 fail-closed.
	rec = httptest.NewRecorder()
	enforceH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/invoices/gzip-bomb", nil))
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "ws_bob") {
		t.Fatalf("gzip bomb not fail-closed: st=%d body=%q", rec.Code, rec.Body.String())
	}

	// 5. Unsupported Content-Encoding: br -> 502 fail-closed in enforce, untouched in FailOpen.
	rec = httptest.NewRecorder()
	enforceH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/invoices/brotli", nil))
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "ws_bob") {
		t.Fatalf("brotli not fail-closed: st=%d body=%q", rec.Code, rec.Body.String())
	}

	failOpenH := NewMiddleware(MiddlewareConfig{
		Engine:          eng,
		Guards:          []Guard{idorGuard},
		FailOpen:        true,
		ExtractIdentity: aliceExt,
	})(app)
	rec = httptest.NewRecorder()
	failOpenH.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/invoices/brotli", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "br" {
		t.Fatalf("FailOpen brotli failed: st=%d ce=%q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
}

func TestMiddlewareShadowModeAndLedger(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	rtPub, rtPriv, _ := GenerateKeypair()
	lpath := filepath.Join(t.TempDir(), "shadow-mw.jsonl")
	ledger, err := OpenLedger(lpath, rtPriv)
	if err != nil {
		t.Fatal(err)
	}

	reqBlock := mustCompileTestGuard(t, eng, "seal-req-block", ModeEnforce,
		[]RouteRule{{PathPrefix: "/api/"}},
		wasmAlwaysBlockGuard(HookRequest, 403, "would-block"), DefaultLimits())
	respMut := mustCompileTestGuard(t, eng, "seal-resp-mut", ModeEnforce,
		[]RouteRule{{PathPrefix: "/api/"}},
		wasmRewriteGuard(HookResponse, PhaseResp, "secret", "X-No", "1", ""), DefaultLimits())

	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"secret":"still-here"}`))
	})

	// Global ModeShadow overrides enforce guards, suppresses shadow header by default.
	var gotDec Decision
	mw, err := OpenMiddleware(ctx, MiddlewareConfig{
		Engine:     eng,
		Guards:     []Guard{reqBlock, respMut},
		Mode:       ModeShadow,
		Ledger:     ledger,
		OnDecision: func(_ *http.Request, d Decision) { gotDec = d },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mw.Close(ctx)

	rec := httptest.NewRecorder()
	mw.Handler(app).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/data", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "still-here") || rec.Header().Get("X-No") != "" {
		t.Fatalf("shadow mode mutated or blocked traffic: st=%d body=%q hdr=%q", rec.Code, rec.Body.String(), rec.Header().Get("X-No"))
	}
	if rec.Header().Get("X-Murk-Seal-Shadow") != "" {
		t.Fatalf("X-Murk-Seal-Shadow leaked by default: %q", rec.Header().Get("X-Murk-Seal-Shadow"))
	}
	if gotDec.Action != ActionShadow || len(gotDec.ShadowHits) != 2 {
		t.Fatalf("expected ActionShadow with 2 hits, got %+v", gotDec)
	}
	if st := mw.Stats(); st.ShadowHits != 2 || st.EnforceBlocks != 0 || st.Mutations != 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	n, err := VerifyLedger(lpath, rtPub)
	if err != nil || n != 2 {
		t.Fatalf("VerifyLedger: n=%d err=%v", n, err)
	}

	// EmitShadowHeader: true exposes X-Murk-Seal-Shadow.
	hEmit := NewMiddleware(MiddlewareConfig{
		Engine:           eng,
		Guards:           []Guard{reqBlock},
		Mode:             ModeShadow,
		EmitShadowHeader: true,
	})(app)
	rec2 := httptest.NewRecorder()
	hEmit.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/data", nil))
	if rec2.Header().Get("X-Murk-Seal-Shadow") != "seal-req-block" {
		t.Fatalf("expected X-Murk-Seal-Shadow=seal-req-block, got %q", rec2.Header().Get("X-Murk-Seal-Shadow"))
	}
}

func TestMiddlewareFuelExhaustionAndTrapsFailClosedVsFailOpen(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	tightLim := DefaultLimits()
	tightLim.MaxFuel = 2000

	reqLoop := mustCompileTestGuard(t, eng, "seal-req-loop", ModeEnforce,
		[]RouteRule{{PathPrefix: "/loop-req"}}, wasmInfiniteLoopGuard(HookRequest), tightLim)
	respLoop := mustCompileTestGuard(t, eng, "seal-resp-loop", ModeEnforce,
		[]RouteRule{{PathPrefix: "/loop-resp"}}, wasmInfiniteLoopGuard(HookResponse), tightLim)
	reqTrap := mustCompileTestGuard(t, eng, "seal-req-trap", ModeEnforce,
		[]RouteRule{{PathPrefix: "/trap-req"}}, wasmTrapGuard(HookRequest), DefaultLimits())

	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("downstream-data"))
	})

	t.Run("fail-closed traps block request and response loops and unreachable", func(t *testing.T) {
		rtPub, rtPriv, _ := GenerateKeypair()
		lpath := filepath.Join(t.TempDir(), "fuel.jsonl")
		ledger, _ := OpenLedger(lpath, rtPriv)

		var decs []Decision
		mw, err := OpenMiddleware(ctx, MiddlewareConfig{
			Engine:     eng,
			Guards:     []Guard{reqLoop, respLoop, reqTrap},
			FailOpen:   false,
			Ledger:     ledger,
			OnDecision: func(_ *http.Request, d Decision) { decs = append(decs, d) },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mw.Close(ctx)
		h := mw.Handler(app)

		for _, tc := range []struct {
			path          string
			wantPhase     string
			wantExhausted bool
		}{
			{"/loop-req", "request", true},
			{"/loop-resp", "response", true},
			{"/trap-req", "request", false},
		} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "downstream-data") {
				t.Fatalf("%s not fail-closed: st=%d body=%q", tc.path, rec.Code, rec.Body.String())
			}
			d := decs[len(decs)-1]
			if d.Action != ActionBlock || d.Phase != tc.wantPhase || d.FuelExhausted != tc.wantExhausted || d.Err == nil {
				t.Fatalf("%s unexpected decision: %+v", tc.path, d)
			}
		}
		st := mw.Stats()
		if st.FuelTraps != 2 || st.EvalErrors != 3 || st.EnforceBlocks != 3 || st.FailOpens != 0 {
			t.Fatalf("unexpected fail-closed stats: %+v", st)
		}
		if n, err := VerifyLedger(lpath, rtPub); err != nil || n < 5 {
			t.Fatalf("VerifyLedger failed: n=%d err=%v", n, err)
		}
	})

	t.Run("fail-open allows downstream on fuel trap and unreachable", func(t *testing.T) {
		var decs []Decision
		mw, err := OpenMiddleware(ctx, MiddlewareConfig{
			Engine:     eng,
			Guards:     []Guard{reqLoop, respLoop, reqTrap},
			FailOpen:   true,
			OnDecision: func(_ *http.Request, d Decision) { decs = append(decs, d) },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer mw.Close(ctx)
		h := mw.Handler(app)

		for _, p := range []string{"/loop-req", "/loop-resp", "/trap-req"} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
			if rec.Code != http.StatusOK || rec.Body.String() != "downstream-data" {
				t.Fatalf("%s FailOpen failed: st=%d body=%q", p, rec.Code, rec.Body.String())
			}
			d := decs[len(decs)-1]
			if d.Action != ActionFailOpen || d.Err == nil {
				t.Fatalf("%s unexpected FailOpen decision: %+v", p, d)
			}
		}
		st := mw.Stats()
		if st.FailOpens != 3 || st.FuelTraps != 2 || st.EnforceBlocks != 0 {
			t.Fatalf("unexpected FailOpen stats: %+v", st)
		}
	})

	t.Run("shadow mode never blocks on fuel trap even when FailOpen is false", func(t *testing.T) {
		h := NewMiddleware(MiddlewareConfig{
			Engine:   eng,
			Guards:   []Guard{reqLoop},
			Mode:     ModeShadow,
			FailOpen: false,
		})(app)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/loop-req", nil))
		if rec.Code != http.StatusOK || rec.Body.String() != "downstream-data" {
			t.Fatalf("shadow mode blocked on fuel trap: st=%d body=%q", rec.Code, rec.Body.String())
		}
	})
}

// spyResponseWriter implements every optional interface checked by http.ResponseController.
type spyResponseWriter struct {
	*httptest.ResponseRecorder
	flushed       bool
	hijacked      bool
	readDeadline  time.Time
	writeDeadline time.Time
	fullDuplex    bool
}

func (s *spyResponseWriter) Flush() {
	s.flushed = true
	s.ResponseRecorder.Flush()
}

func (s *spyResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	s.hijacked = true
	return nil, nil, nil
}

func (s *spyResponseWriter) SetReadDeadline(t time.Time) error {
	s.readDeadline = t
	return nil
}

func (s *spyResponseWriter) SetWriteDeadline(t time.Time) error {
	s.writeDeadline = t
	return nil
}

func (s *spyResponseWriter) EnableFullDuplex() error {
	s.fullDuplex = true
	return nil
}

// outerUnwrapWriter verifies Unwrap() chaining across multiple nested middlewares.
type outerUnwrapWriter struct{ w http.ResponseWriter }

func (o *outerUnwrapWriter) Header() http.Header         { return o.w.Header() }
func (o *outerUnwrapWriter) Write(b []byte) (int, error) { return o.w.Write(b) }
func (o *outerUnwrapWriter) WriteHeader(code int)        { o.w.WriteHeader(code) }
func (o *outerUnwrapWriter) Unwrap() http.ResponseWriter { return o.w }

func TestMiddlewareResponseControllerUnwrap(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	reqGuard := mustCompileTestGuard(t, eng, "seal-req-only", ModeEnforce,
		[]RouteRule{{PathPrefix: "/stream"}}, wasmAllowGuard(HookRequest), DefaultLimits())
	respBlockGuard := mustCompileTestGuard(t, eng, "seal-resp-block", ModeEnforce,
		[]RouteRule{{PathPrefix: "/buffered-block"}}, wasmAlwaysBlockGuard(HookResponse, 404, "blocked"), DefaultLimits())
	respAllowGuard := mustCompileTestGuard(t, eng, "seal-resp-allow", ModeEnforce,
		[]RouteRule{{PathPrefix: "/buffered-allow"}}, wasmAllowGuard(HookResponse), DefaultLimits())

	mw := NewMiddleware(MiddlewareConfig{
		Engine: eng,
		Guards: []Guard{reqGuard, respBlockGuard, respAllowGuard},
	})

	deadline := time.Now().Add(5 * time.Second).Truncate(time.Second)

	t.Run("request-only guarded route unwraps through nested ResponseController for Flush, Hijack, Deadlines, FullDuplex", func(t *testing.T) {
		spy := &spyResponseWriter{ResponseRecorder: httptest.NewRecorder()}
		h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rc := http.NewResponseController(w)
			if err := rc.SetReadDeadline(deadline); err != nil {
				t.Errorf("SetReadDeadline: %v", err)
			}
			if err := rc.SetWriteDeadline(deadline); err != nil {
				t.Errorf("SetWriteDeadline: %v", err)
			}
			if err := rc.EnableFullDuplex(); err != nil {
				t.Errorf("EnableFullDuplex: %v", err)
			}
			_, _ = w.Write([]byte("chunk1"))
			if err := rc.Flush(); err != nil {
				t.Errorf("Flush: %v", err)
			}
			if _, _, err := rc.Hijack(); err != nil {
				t.Errorf("Hijack: %v", err)
			}
		}))

		h.ServeHTTP(&outerUnwrapWriter{w: spy}, httptest.NewRequest(http.MethodGet, "/stream/events", nil))
		if !spy.flushed || !spy.hijacked || !spy.fullDuplex || !spy.readDeadline.Equal(deadline) || !spy.writeDeadline.Equal(deadline) {
			t.Fatalf("ResponseController did not unwrap all capabilities: %+v", spy)
		}
	})

	t.Run("response-guarded route preserves Unwrap for deadlines while preventing premature Flush leak before block", func(t *testing.T) {
		spy := &spyResponseWriter{ResponseRecorder: httptest.NewRecorder()}
		h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rc := http.NewResponseController(w)
			if err := rc.SetWriteDeadline(deadline); err != nil {
				t.Errorf("SetWriteDeadline: %v", err)
			}
			if err := rc.SetReadDeadline(deadline); err != nil {
				t.Errorf("SetReadDeadline: %v", err)
			}
			if err := rc.EnableFullDuplex(); err != nil {
				t.Errorf("EnableFullDuplex: %v", err)
			}
			_, _ = w.Write([]byte(`{"secret":"must-not-flush"}`))
			_ = rc.Flush() // must NOT flush uninspected bytes to spy!
		}))

		h.ServeHTTP(spy, httptest.NewRequest(http.MethodGet, "/buffered-block", nil))
		if spy.flushed {
			t.Fatal("Flush leaked uninspected buffered response before on_response ran")
		}
		if !spy.writeDeadline.Equal(deadline) || !spy.readDeadline.Equal(deadline) || !spy.fullDuplex {
			t.Fatalf("responseBuffer Unwrap failed for deadlines/FullDuplex: %+v", spy)
		}
		if spy.Code != http.StatusNotFound || strings.Contains(spy.Body.String(), "must-not-flush") {
			t.Fatalf("response not blocked cleanly: st=%d body=%q", spy.Code, spy.Body.String())
		}
	})

	t.Run("response-guarded allow route exposes Unwrap() directly", func(t *testing.T) {
		spy := &spyResponseWriter{ResponseRecorder: httptest.NewRecorder()}
		var unwrapped http.ResponseWriter
		h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, ok := w.(interface{ Unwrap() http.ResponseWriter })
			if !ok {
				t.Fatal("ResponseWriter does not implement Unwrap() http.ResponseWriter")
			}
			unwrapped = u.Unwrap()
			_, _ = w.Write([]byte("ok"))
		}))
		h.ServeHTTP(spy, httptest.NewRequest(http.MethodGet, "/buffered-allow", nil))
		if unwrapped != spy || spy.Code != http.StatusOK || spy.Body.String() != "ok" {
			t.Fatalf("Unwrap check failed: unwrapped==spy:%v st=%d body=%q", unwrapped == spy, spy.Code, spy.Body.String())
		}
	})
}

func TestMiddlewareCustomOnBlockAndHMACBypass(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	bypassSecret := []byte("mw-bypass-hmac-secret")
	guard := mustCompileTestGuard(t, eng, "seal-custom", ModeEnforce,
		[]RouteRule{{PathPrefix: "/api/"}},
		wasmAlwaysBlockGuard(HookRequest, 403, "policy violation"), DefaultLimits())

	var lastDec Decision
	var downstreamBypassHdr string
	h := NewMiddleware(MiddlewareConfig{
		Engine:       eng,
		Guards:       []Guard{guard},
		BypassSecret: bypassSecret,
		OnBlock: func(w http.ResponseWriter, r *http.Request, d Decision) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.Header().Set("X-Custom-Block", d.SealID)
			w.WriteHeader(http.StatusTeapot)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"title":  d.Reason,
				"seal":   d.SealID,
				"status": d.Status,
			})
		},
		OnDecision: func(_ *http.Request, d Decision) { lastDec = d },
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstreamBypassHdr = r.Header.Get(BypassHeader)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-reached"))
	}))

	// 1. Custom OnBlock formatting.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/secret", nil))
	if rec.Code != http.StatusTeapot || rec.Header().Get("Content-Type") != "application/problem+json" ||
		rec.Header().Get("X-Custom-Block") != "seal-custom" || !strings.Contains(rec.Body.String(), "policy violation") {
		t.Fatalf("custom OnBlock failed: st=%d ct=%q hdr=%q body=%q",
			rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("X-Custom-Block"), rec.Body.String())
	}

	// 2. Forged HMAC bypass header is rejected fail-closed.
	reqForge := httptest.NewRequest(http.MethodGet, "/api/secret", nil)
	reqForge.Header.Set(BypassHeader, "run-1:deadbeef")
	recForge := httptest.NewRecorder()
	h.ServeHTTP(recForge, reqForge)
	if recForge.Code != http.StatusTeapot {
		t.Fatalf("forged bypass header succeeded: st=%d", recForge.Code)
	}

	// 3. Valid HMAC bypass token reaches downstream AND strips BypassHeader.
	reqValid := httptest.NewRequest(http.MethodGet, "/api/secret", nil)
	reqValid.Header.Set(BypassHeader, SignBypassToken(bypassSecret, "retest-99"))
	recValid := httptest.NewRecorder()
	h.ServeHTTP(recValid, reqValid)
	if recValid.Code != http.StatusOK || recValid.Header().Get("X-Murk-Seal-Bypassed") != "1" || recValid.Body.String() != "origin-reached" {
		t.Fatalf("valid HMAC bypass failed: st=%d hdr=%q body=%q", recValid.Code, recValid.Header().Get("X-Murk-Seal-Bypassed"), recValid.Body.String())
	}
	if downstreamBypassHdr != "" {
		t.Fatalf("BypassHeader leaked downstream: %q", downstreamBypassHdr)
	}
	if lastDec.Action != ActionBypass || lastDec.BypassScope != "retest-99" {
		t.Fatalf("unexpected bypass decision: %+v", lastDec)
	}
}

func TestMiddlewareOpenLoadDirHotReloadRetireAndClose(t *testing.T) {
	ctx := context.Background()
	opPub, opPriv, _ := GenerateKeypair()
	rtPub, rtPriv, _ := GenerateKeypair()

	// Validation checks: missing pubkey & invalid mode must fail closed.
	if _, err := OpenMiddleware(ctx, MiddlewareConfig{}); err == nil {
		t.Fatal("OpenMiddleware without OperatorPubKey should fail closed")
	}
	if _, err := OpenMiddleware(ctx, MiddlewareConfig{OperatorPubKey: opPub, Mode: "invalid"}); err == nil {
		t.Fatal("OpenMiddleware with invalid Mode should fail")
	}
	if _, err := NewMiddlewareFromDir(ctx, t.TempDir(), MiddlewareConfig{}); err == nil {
		t.Fatal("NewMiddlewareFromDir without OperatorPubKey should fail closed")
	}

	dir := t.TempDir()
	lpath := filepath.Join(t.TempDir(), "lifecycle.jsonl")
	ledger, err := OpenLedger(lpath, rtPriv)
	if err != nil {
		t.Fatal(err)
	}

	// Write two signed bundles + one retirement order into dir.
	bActive := mustSignedBundle(t, "seal-active", ModeEnforce,
		[]RouteRule{{PathPrefix: "/api/blocked"}},
		wasmAlwaysBlockGuard(HookRequest, 403, "active-seal"), DefaultLimits(), opPriv)
	bRetired := mustSignedBundle(t, "seal-retired", ModeEnforce,
		[]RouteRule{{PathPrefix: "/api/retired"}},
		wasmAlwaysBlockGuard(HookRequest, 403, "retired-seal"), DefaultLimits(), opPriv)
	if err := WriteBundleFile(filepath.Join(dir, "active.mseal"), bActive); err != nil {
		t.Fatal(err)
	}
	if err := WriteBundleFile(filepath.Join(dir, "retired.mseal"), bRetired); err != nil {
		t.Fatal(err)
	}
	ord := &RetirementOrder{SealID: "seal-retired", FindingID: "F-seal-retired", VerifiedCommit: "abc1234"}
	if err := SignRetirement(ord, opPriv); err != nil {
		t.Fatal(err)
	}
	ordBytes, _ := json.Marshal(ord)
	if err := os.WriteFile(filepath.Join(dir, "seal-retired.retire.json"), ordBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. OpenMiddleware + LoadPath
	mw, err := OpenMiddleware(ctx, MiddlewareConfig{
		OperatorPubKey: opPub,
		Ledger:         ledger,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mw.LoadPath(ctx, dir); err != nil {
		t.Fatalf("LoadPath: %v", err)
	}

	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	h := mw.Handler(app)

	// Active seal enforces 403; retired seal is unloaded (200).
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/blocked", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("active seal failed to block: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/retired", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("retired seal unexpectedly blocked: %d", rec.Code)
	}

	// Unsigned bundle rejected fail-closed.
	bUnsigned := mustSignedBundle(t, "seal-unsigned", ModeEnforce, nil, wasmAllowGuard(HookRequest), DefaultLimits(), nil)
	if err := mw.LoadBundle(ctx, bUnsigned); err == nil {
		t.Fatal("unsigned bundle unexpectedly loaded")
	}

	// Anti-resurrection: attempting to reload seal-retired fails.
	if err := mw.LoadBundle(ctx, bRetired); err == nil || !strings.Contains(err.Error(), "already retired") {
		t.Fatalf("retired seal resurrected: err=%v", err)
	}

	// Hot-reload seal-active from enforce -> shadow atomically.
	bShadow := mustSignedBundle(t, "seal-active", ModeShadow,
		[]RouteRule{{PathPrefix: "/api/blocked"}},
		wasmAlwaysBlockGuard(HookRequest, 403, "active-seal"), DefaultLimits(), opPriv)
	if err := mw.LoadBundle(ctx, bShadow); err != nil {
		t.Fatalf("hot-reload failed: %v", err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/blocked", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("hot-reloaded shadow seal still blocked: %d", rec.Code)
	}

	// Explicit retirement unloads seal-active.
	ord2 := &RetirementOrder{SealID: "seal-active", FindingID: "F-seal-active", VerifiedCommit: "def5678"}
	_ = SignRetirement(ord2, opPriv)
	if err := mw.Retire(ctx, ord2); err != nil {
		t.Fatalf("Retire: %v", err)
	}
	if len(mw.Stats().ActiveSeals) != 0 {
		t.Fatalf("expected 0 active seals after retire, got %v", mw.Stats().ActiveSeals)
	}

	// Verify signed audit ledger offline.
	entries, err := VerifyLedger(lpath, rtPub)
	if err != nil || entries < 5 {
		t.Fatalf("VerifyLedger: entries=%d err=%v", entries, err)
	}

	// Close is idempotent and prevents subsequent loads.
	if err := mw.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := mw.Close(ctx); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := mw.LoadBundle(ctx, bActive); err == nil {
		t.Fatal("LoadBundle after Close should fail")
	}

	// 2. NewMiddlewareFromDir one-call setup with cancellable context cleanup.
	dirCtx, cancel := context.WithCancel(ctx)
	mwFn, err := NewMiddlewareFromDir(dirCtx, dir, MiddlewareConfig{OperatorPubKey: opPub})
	if err != nil {
		t.Fatalf("NewMiddlewareFromDir: %v", err)
	}
	rec = httptest.NewRecorder()
	mwFn(app).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/blocked", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("NewMiddlewareFromDir active seal failed: %d", rec.Code)
	}
	cancel()

	// 3. Caller-owned Engine stays usable after mw.Close(ctx).
	sharedEng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sharedEng.Close(ctx)
	mwShared, err := OpenMiddleware(ctx, MiddlewareConfig{Engine: sharedEng, OperatorPubKey: opPub})
	if err != nil {
		t.Fatal(err)
	}
	if err := mwShared.LoadBundle(ctx, bActive); err != nil {
		t.Fatal(err)
	}
	if err := mwShared.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if cs, err := sharedEng.Compile(ctx, wasmAllowGuard(HookRequest), DefaultLimits()); err != nil {
		t.Fatalf("caller-owned Engine was closed by Middleware.Close: %v", err)
	} else {
		_ = cs.Close(ctx)
	}
}

func TestMiddlewareGuardProviderHotReloadAndExpiry(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	blockG := mustCompileTestGuard(t, eng, "seal-dyn", ModeEnforce,
		[]RouteRule{{PathPrefix: "/dyn"}}, wasmAlwaysBlockGuard(HookRequest, 403, "dyn-block"), DefaultLimits())
	expiredG := mustCompileTestGuard(t, eng, "seal-expired", ModeEnforce,
		[]RouteRule{{PathPrefix: "/dyn"}}, wasmAlwaysBlockGuard(HookRequest, 403, "expired"), DefaultLimits())
	expiredG.Manifest.ExpiresAt = time.Now().Add(-time.Minute)

	var current atomic.Pointer[[]Guard]
	initList := []Guard{blockG}
	current.Store(&initList)

	h := NewMiddleware(MiddlewareConfig{
		Engine: eng,
		GuardProvider: func() []Guard {
			p := current.Load()
			if p == nil {
				return nil
			}
			return *p
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Initially blocked by blockG.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dyn/test", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}

	// Swap atomically to expired guard -> skipped -> 200 OK.
	nextList := []Guard{expiredG}
	current.Store(&nextList)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dyn/test", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expired guard should be skipped, got %d", rec.Code)
	}
}

func TestMiddlewareServeMuxPathValuesAndConcurrentRaceLease(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	raceGuard := mustCompileTestGuard(t, eng, "seal-race", ModeEnforce,
		[]RouteRule{{Methods: []string{"POST"}, PathPrefix: "/api/coupons/"}},
		wasmLeaseGuard("sub"), DefaultLimits())

	type userKey struct{}
	var redeems atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/coupons/{code}/redeem", func(w http.ResponseWriter, r *http.Request) {
		code := r.PathValue("code")
		if code != "SAVE50" {
			t.Errorf("PathValue lost through middleware: got %q", code)
		}
		time.Sleep(25 * time.Millisecond)
		n := redeems.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "redeemed": n})
	})

	// Chain outer auth middleware -> seal.NewMiddleware -> Go 1.22+ ServeMux.
	sealMW := NewMiddleware(MiddlewareConfig{
		Engine: eng,
		Guards: []Guard{raceGuard},
		ExtractIdentity: func(ctx context.Context) map[string]any {
			if u, ok := ctx.Value(userKey{}).(string); ok {
				return map[string]any{"sub": u}
			}
			return nil
		},
	})
	authMW := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u := r.Header.Get("X-Test-User")
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, u)))
		})
	}
	handler := authMW(sealMW(mux))

	var wg sync.WaitGroup
	var ok200, blocked409 atomic.Int32
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/api/coupons/SAVE50/redeem", nil)
			req.Header.Set("X-Test-User", "u_alice")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusOK:
				ok200.Add(1)
			case http.StatusConflict:
				blocked409.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok200.Load() != 1 || blocked409.Load() != 5 || redeems.Load() != 1 {
		t.Fatalf("race lease failed: 200=%d 409=%d redeems=%d", ok200.Load(), blocked409.Load(), redeems.Load())
	}
}

func TestMiddlewareConcurrentMultiTenantLoadAndHotReload(t *testing.T) {
	ctx := context.Background()
	opPub, opPriv, _ := GenerateKeypair()
	idorWasm := loadDemoIDORWasm(t)

	type tenantKey struct{}
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(CanonicalPath(r.URL.Path), "/api/invoices/")
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":%q,"workspaceId":%q}`, id, "ws_"+id)
	})

	var decisions atomic.Int64
	mw, err := OpenMiddleware(ctx, MiddlewareConfig{
		OperatorPubKey: opPub,
		ExtractIdentity: func(ctx context.Context) map[string]any {
			if ws, ok := ctx.Value(tenantKey{}).(string); ok {
				return map[string]any{"ws_id": ws}
			}
			return nil
		},
		OnDecision: func(_ *http.Request, _ Decision) {
			decisions.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mw.Close(ctx)

	makeBundle := func() *Bundle {
		return mustSignedBundle(t, "seal-idor-conc", ModeEnforce,
			[]RouteRule{{Methods: []string{"GET"}, PathPrefix: "/api/invoices/"}},
			idorWasm, DefaultLimits(), opPriv)
	}
	if err := mw.LoadBundle(ctx, makeBundle()); err != nil {
		t.Fatal(err)
	}

	h := mw.Handler(app)
	var wg sync.WaitGroup
	var leaks, ownFails atomic.Int32
	doneReload := make(chan struct{})

	// Concurrent hot-reload + Stats polling under load.
	go func() {
		defer close(doneReload)
		for i := 0; i < 8; i++ {
			if err := mw.LoadBundle(ctx, makeBundle()); err != nil {
				t.Errorf("hot-reload %d: %v", i, err)
			}
			_ = mw.Stats()
			time.Sleep(2 * time.Millisecond)
		}
	}()

	const totalReqs = 200
	for i := 0; i < totalReqs; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tenant := i % 10
			target := tenant
			if i%2 == 1 {
				target = (tenant + 1) % 10
			}
			req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/invoices/%d", target), nil)
			req = req.WithContext(context.WithValue(req.Context(), tenantKey{}, fmt.Sprintf("ws_%d", tenant)))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			body := rec.Body.String()
			if target != tenant {
				if rec.Code != http.StatusNotFound || strings.Contains(body, fmt.Sprintf("ws_%d", target)) {
					leaks.Add(1)
				}
			} else {
				if rec.Code != http.StatusOK || !strings.Contains(body, fmt.Sprintf("ws_%d", tenant)) {
					ownFails.Add(1)
				}
			}
		}(i)
	}
	wg.Wait()
	<-doneReload

	if leaks.Load() != 0 || ownFails.Load() != 0 {
		t.Fatalf("concurrent stress failed: leaks=%d ownFails=%d", leaks.Load(), ownFails.Load())
	}
	st := mw.Stats()
	if st.Requests != totalReqs || st.EnforceBlocks != totalReqs/2 || decisions.Load() != totalReqs {
		t.Fatalf("unexpected stress counters: stats=%+v decisions=%d", st, decisions.Load())
	}
}

func TestCompileGuardHelper(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	opPub, opPriv, _ := GenerateKeypair()
	signed := mustSignedBundle(t, "seal-cg", ModeEnforce, nil, wasmAllowGuard(HookRequest), DefaultLimits(), opPriv)
	unsigned := mustSignedBundle(t, "seal-cg-dev", ModeEnforce, nil, wasmAllowGuard(HookRequest), DefaultLimits(), nil)

	if _, err := CompileGuard(ctx, nil, signed, opPub, false); err == nil {
		t.Fatal("nil engine should fail")
	}
	if _, err := CompileGuard(ctx, eng, nil, opPub, false); err == nil {
		t.Fatal("nil bundle should fail")
	}
	if _, err := CompileGuard(ctx, eng, unsigned, opPub, false); err == nil {
		t.Fatal("unsigned bundle must fail when allowUnsignedDev=false")
	}
	g, err := CompileGuard(ctx, eng, signed, opPub, false)
	if err != nil || g.Compiled == nil || g.Manifest.ID != "seal-cg" {
		t.Fatalf("CompileGuard signed failed: g=%+v err=%v", g, err)
	}
	_ = g.Compiled.Close(ctx)

	gDev, err := CompileGuard(ctx, eng, unsigned, nil, true)
	if err != nil || gDev.Compiled == nil {
		t.Fatalf("CompileGuard unsigned dev failed: err=%v", err)
	}
	_ = gDev.Compiled.Close(ctx)
}

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }
func (f failingReader) Close() error             { return nil }

func TestMiddlewareRequestBodyReadErrors(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	guard := mustCompileTestGuard(t, eng, "seal-io", ModeEnforce,
		[]RouteRule{{PathPrefix: "/api/io"}}, wasmAllowGuard(HookRequest), DefaultLimits())

	t.Run("generic read error fails closed with 400", func(t *testing.T) {
		var gotDec Decision
		h := NewMiddleware(MiddlewareConfig{
			Engine:     eng,
			Guards:     []Guard{guard},
			OnDecision: func(_ *http.Request, d Decision) { gotDec = d },
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("downstream should not be called on fail-closed read error")
		}))
		req := httptest.NewRequest(http.MethodPost, "/api/io", failingReader{err: errors.New("connection reset")})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || gotDec.Action != ActionBlock || gotDec.Err == nil {
			t.Fatalf("expected 400 fail-closed, got st=%d dec=%+v", rec.Code, gotDec)
		}
	})

	t.Run("http.MaxBytesError fails closed with 413", func(t *testing.T) {
		h := NewMiddleware(MiddlewareConfig{
			Engine: eng,
			Guards: []Guard{guard},
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("downstream should not be called on MaxBytesError")
		}))
		req := httptest.NewRequest(http.MethodPost, "/api/io", failingReader{err: &http.MaxBytesError{Limit: 10}})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413 on MaxBytesError, got %d", rec.Code)
		}
	})

	t.Run("read error with FailOpen proceeds to downstream", func(t *testing.T) {
		var called bool
		var gotDec Decision
		h := NewMiddleware(MiddlewareConfig{
			Engine:     eng,
			Guards:     []Guard{guard},
			FailOpen:   true,
			OnDecision: func(_ *http.Request, d Decision) { gotDec = d },
		})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(http.MethodPost, "/api/io", failingReader{err: errors.New("reset")})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if !called || rec.Code != http.StatusOK || gotDec.Action != ActionFailOpen {
			t.Fatalf("expected FailOpen 200, got called=%v st=%d dec=%+v", called, rec.Code, gotDec)
		}
	})
}

func TestMiddlewareLiveTCPSSEWebSocketAndConcurrentClose(t *testing.T) {
	ctx := context.Background()
	opPub, opPriv, _ := GenerateKeypair()

	mw, err := OpenMiddleware(ctx, MiddlewareConfig{OperatorPubKey: opPub})
	if err != nil {
		t.Fatal(err)
	}
	defer mw.Close(ctx)

	sseGuard := mustSignedBundle(t, "seal-sse", ModeEnforce,
		[]RouteRule{{Methods: []string{"GET"}, PathPrefix: "/sse"}, {Methods: []string{"GET"}, PathPrefix: "/ws-guarded"}},
		wasmAllowGuard(HookRequest), DefaultLimits(), opPriv)
	if err := mw.LoadBundle(ctx, sseGuard); err != nil {
		t.Fatal(err)
	}

	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			rc := http.NewResponseController(w)
			_, _ = w.Write([]byte("data: first\n\n"))
			if err := rc.Flush(); err != nil {
				t.Errorf("SSE Flush via ResponseController failed: %v", err)
			}
			time.Sleep(150 * time.Millisecond)
			_, _ = w.Write([]byte("data: second\n\n"))
			_ = rc.Flush()
		case "/ws-guarded":
			rc := http.NewResponseController(w)
			conn, rw, err := rc.Hijack()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = rw.Flush()
			if line, err := rw.ReadString('\n'); err == nil {
				_, _ = rw.WriteString("echo:" + line)
				_ = rw.Flush()
			}
		default:
			w.WriteHeader(http.StatusOK)
		}
	})

	srv := httptest.NewServer(mw.Handler(app))
	defer srv.Close()

	// 1. Live SSE on a request-guarded route flushes chunk #1 immediately via ResponseController.Flush().
	t0 := time.Now()
	resp, err := http.Get(srv.URL + "/sse")
	if err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("loopback TCP blocked by sandbox: %v", err)
		}
		t.Fatal(err)
	}
	br := bufio.NewReader(resp.Body)
	firstLine, err := br.ReadString('\n')
	firstLatency := time.Since(t0)
	resp.Body.Close()
	if err != nil || firstLine != "data: first\n" {
		t.Fatalf("SSE first chunk failed: %q err=%v", firstLine, err)
	}
	if firstLatency >= 120*time.Millisecond {
		t.Fatalf("SSE chunk #1 was buffered instead of flushed immediately (%v)", firstLatency)
	}

	// 2. Live WebSocket 101 upgrade on a request-guarded route succeeds via ResponseController.Hijack().
	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(srv.URL, "http://"), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte("GET /ws-guarded HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"))
	wsr := bufio.NewReader(conn)
	statusLine, err := wsr.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 Switching Protocols, got %q err=%v", statusLine, err)
	}
	for {
		l, err := wsr.ReadString('\n')
		if err != nil {
			t.Fatalf("reading upgrade headers: %v", err)
		}
		if l == "\r\n" {
			break
		}
	}
	_, _ = conn.Write([]byte("hello-ws\n"))
	reply, err := wsr.ReadString('\n')
	if err != nil || reply != "echo:hello-ws\n" {
		t.Fatalf("upgraded echo failed: got %q err=%v", reply, err)
	}

	// 3. Concurrent requests racing with mw.Close(ctx) must complete cleanly with zero panics/races.
	mwClose, err := OpenMiddleware(ctx, MiddlewareConfig{OperatorPubKey: opPub})
	if err != nil {
		t.Fatal(err)
	}
	if err := mwClose.LoadBundle(ctx, sseGuard); err != nil {
		t.Fatal(err)
	}
	ch := mwClose.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			ch.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sse", nil))
		}()
	}
	_ = mwClose.Close(ctx)
	wg.Wait()
}
