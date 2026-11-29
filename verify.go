package seal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// Static Wasm binary verifier + deterministic $__murk_fuel bytecode injector.
//
// Enforces five hard invariants BEFORE any Wasm runtime instantiates a guard:
//   1. Well-formed Wasm 1.0 binary <= MaxWasmBytes; zero custom sections in output.
//   2. Imports strictly limited to the fixed `murk_seal` host ABI with exact signatures
//      (no WASI, no sockets, no FS, no imported memory/table/globals).
//   3. Linear memory explicitly bounded <= MaxMemPages; `memory.grow` and `start` forbidden;
//      no threads/atomics (0xFE) or SIMD (0xFD).
//   4. At least one valid hook exported (`on_request` or `on_response`) with `() -> i32`.
//   5. Deterministic fuel metering injected at every function entry, `loop` header, and
//      `call`/`call_indirect` using an exported mutable i64 global `__murk_fuel`, guaranteeing
//      bounded execution across any compliant Wasm runtime.

type funcSig struct {
	params  []byte
	results []byte
}

// Allowed host imports in module "murk_seal".
var allowedImports = map[string]funcSig{
	"get_field":      {params: []byte{0x7f, 0x7f, 0x7f, 0x7f, 0x7f}, results: []byte{0x7f}},
	"deny":           {params: []byte{0x7f, 0x7f, 0x7f}, results: nil},
	"strip_json_key": {params: []byte{0x7f, 0x7f, 0x7f}, results: []byte{0x7f}},
	"set_header":     {params: []byte{0x7f, 0x7f, 0x7f, 0x7f, 0x7f}, results: []byte{0x7f}},
	"check_url":      {params: []byte{0x7f, 0x7f}, results: []byte{0x7f}},
	"kv_has":         {params: []byte{0x7f, 0x7f, 0x7f, 0x7f}, results: []byte{0x7f}},
	"kv_put":         {params: []byte{0x7f, 0x7f, 0x7f, 0x7f, 0x7f}, results: []byte{0x7f}},
	"lease_acquire":  {params: []byte{0x7f, 0x7f, 0x7f}, results: []byte{0x7f}},
}

// VerifyReport summarizes what the static verifier proved about a guard binary.
type VerifyReport struct {
	RawBytes      int      `json:"raw_bytes"`
	MeteredBytes  int      `json:"metered_bytes"`
	Imports       []string `json:"imports"`
	Hooks         []string `json:"hooks"`
	Funcs         int      `json:"funcs"`
	MemMinPages   uint32   `json:"mem_min_pages"`
	MemMaxPages   uint32   `json:"mem_max_pages"`
	FuelChecks    int      `json:"fuel_checks"`
	FuelGlobalIdx uint32   `json:"fuel_global_idx"`
}

// VerifyAndMeter statically validates raw Wasm bytes against lim and returns a stripped,
// fuel-metered Wasm binary ready for execution.
func VerifyAndMeter(raw []byte, lim Limits) ([]byte, *VerifyReport, error) {
	lim = lim.withDefaults()
	if len(raw) < 8 {
		return nil, nil, errors.New("wasm too short")
	}
	if len(raw) > lim.MaxWasmBytes {
		return nil, nil, fmt.Errorf("wasm size %d exceeds limit %d", len(raw), lim.MaxWasmBytes)
	}
	if string(raw[:4]) != "\x00asm" || binary.LittleEndian.Uint32(raw[4:8]) != 1 {
		return nil, nil, errors.New("invalid wasm magic or version")
	}

	type rawSec struct {
		id      byte
		payload []byte
	}
	var secs []rawSec
	var seenSec [13]bool
	var lastSecID byte
	r := &reader{b: raw[8:]}
	for r.rem() > 0 {
		id, err := r.byte()
		if err != nil {
			return nil, nil, err
		}
		if id > 12 {
			return nil, nil, fmt.Errorf("unknown wasm section id %d", id)
		}
		sz, err := r.u32()
		if err != nil {
			return nil, nil, err
		}
		if int(sz) > r.rem() {
			return nil, nil, fmt.Errorf("section %d declares %d bytes exceeding remaining %d", id, sz, r.rem())
		}
		pay, err := r.slice(int(sz))
		if err != nil {
			return nil, nil, fmt.Errorf("section %d truncated: %w", id, err)
		}
		if id == 0 {
			continue // strip unverified custom sections
		}
		if id == 8 {
			return nil, nil, errors.New("start section forbidden (no code on instantiate)")
		}
		if seenSec[id] {
			return nil, nil, fmt.Errorf("duplicate wasm section %d", id)
		}
		// Wasm spec requires non-custom sections in ascending order (except DataCount=12 before Code=10).
		if id != 12 && lastSecID != 0 && id < lastSecID {
			return nil, nil, fmt.Errorf("out-of-order wasm section %d after %d", id, lastSecID)
		}
		seenSec[id] = true
		if id != 12 {
			lastSecID = id
		}
		secs = append(secs, rawSec{id: id, payload: pay})
	}

	rep := &VerifyReport{RawBytes: len(raw)}
	var types []funcSig
	var importFuncTypes []uint32
	var definedFuncTypes []uint32
	var hasMem bool
	var existingGlobals uint32
	var hasGlobalSec bool

	// First pass: validate metadata sections (Type, Import, Function, Table, Memory, Global, Export).
	for _, s := range secs {
		sr := &reader{b: s.payload}
		switch s.id {
		case 1: // Type
			n, err := sr.count(256)
			if err != nil {
				return nil, nil, fmt.Errorf("type section: %w", err)
			}
			for i := uint32(0); i < n; i++ {
				tag, err := sr.byte()
				if err != nil || tag != 0x60 {
					return nil, nil, errors.New("type section: expected func type 0x60")
				}
				pn, err := sr.count(64)
				if err != nil {
					return nil, nil, err
				}
				params, err := sr.slice(int(pn))
				if err != nil {
					return nil, nil, err
				}
				rn, err := sr.count(16)
				if err != nil {
					return nil, nil, err
				}
				results, err := sr.slice(int(rn))
				if err != nil {
					return nil, nil, err
				}
				types = append(types, funcSig{params: params, results: results})
			}

		case 2: // Import
			n, err := sr.count(32)
			if err != nil {
				return nil, nil, fmt.Errorf("import section: %w", err)
			}
			for i := uint32(0); i < n; i++ {
				mod, err := sr.str()
				if err != nil {
					return nil, nil, err
				}
				name, err := sr.str()
				if err != nil {
					return nil, nil, err
				}
				kind, err := sr.byte()
				if err != nil {
					return nil, nil, err
				}
				if mod != ImportModule {
					return nil, nil, fmt.Errorf("forbidden import module %q (only %q allowed)", mod, ImportModule)
				}
				if kind != 0x00 {
					return nil, nil, fmt.Errorf("forbidden non-function import %s.%s (kind 0x%02x)", mod, name, kind)
				}
				tidx, err := sr.u32()
				if err != nil || int(tidx) >= len(types) {
					return nil, nil, fmt.Errorf("invalid type index for import %s.%s", mod, name)
				}
				want, ok := allowedImports[name]
				if !ok {
					return nil, nil, fmt.Errorf("forbidden import %s.%s", mod, name)
				}
				if !sigEqual(types[tidx], want) {
					return nil, nil, fmt.Errorf("signature mismatch for import %s.%s", mod, name)
				}
				importFuncTypes = append(importFuncTypes, tidx)
				rep.Imports = append(rep.Imports, name)
			}

		case 3: // Function
			n, err := sr.u32()
			if err != nil {
				return nil, nil, fmt.Errorf("function section: %w", err)
			}
			if int(n) > lim.MaxFuncs {
				return nil, nil, fmt.Errorf("function count %d exceeds limit %d", n, lim.MaxFuncs)
			}
			for i := uint32(0); i < n; i++ {
				tidx, err := sr.u32()
				if err != nil || int(tidx) >= len(types) {
					return nil, nil, errors.New("invalid function type index")
				}
				definedFuncTypes = append(definedFuncTypes, tidx)
			}
			rep.Funcs = int(n)

		case 4: // Table
			n, err := sr.u32()
			if err != nil {
				return nil, nil, fmt.Errorf("table section: %w", err)
			}
			if n > 1 {
				return nil, nil, errors.New("at most 1 table allowed")
			}
			for i := uint32(0); i < n; i++ {
				if _, err := sr.byte(); err != nil { // elemtype
					return nil, nil, err
				}
				flags, err := sr.byte()
				if err != nil {
					return nil, nil, err
				}
				mn, err := sr.u32()
				if err != nil || mn > 64 {
					return nil, nil, errors.New("table min size exceeds 64")
				}
				if flags&0x01 != 0 {
					mx, err := sr.u32()
					if err != nil || mx > 64 {
						return nil, nil, errors.New("table max size exceeds 64")
					}
				}
			}

		case 5: // Memory
			n, err := sr.u32()
			if err != nil {
				return nil, nil, fmt.Errorf("memory section: %w", err)
			}
			if n != 1 {
				return nil, nil, fmt.Errorf("expected exactly 1 memory, got %d", n)
			}
			flags, err := sr.byte()
			if err != nil {
				return nil, nil, err
			}
			if flags&0x02 != 0 {
				return nil, nil, errors.New("shared memory forbidden")
			}
			mn, err := sr.u32()
			if err != nil {
				return nil, nil, err
			}
			if flags&0x01 == 0 {
				return nil, nil, errors.New("memory must declare an explicit maximum (--max-memory)")
			}
			mx, err := sr.u32()
			if err != nil {
				return nil, nil, err
			}
			if mn > lim.MaxMemPages || mx > lim.MaxMemPages || mn > mx {
				return nil, nil, fmt.Errorf("memory pages [%d..%d] exceed limit %d", mn, mx, lim.MaxMemPages)
			}
			hasMem = true
			rep.MemMinPages, rep.MemMaxPages = mn, mx

		case 6: // Global
			n, err := sr.u32()
			if err != nil {
				return nil, nil, fmt.Errorf("global section: %w", err)
			}
			existingGlobals = n
			hasGlobalSec = true

		case 7: // Export
			n, err := sr.count(128)
			if err != nil {
				return nil, nil, fmt.Errorf("export section: %w", err)
			}
			allFuncTypes := append(append([]uint32{}, importFuncTypes...), definedFuncTypes...)
			for i := uint32(0); i < n; i++ {
				name, err := sr.str()
				if err != nil {
					return nil, nil, err
				}
				kind, err := sr.byte()
				if err != nil {
					return nil, nil, err
				}
				idx, err := sr.u32()
				if err != nil {
					return nil, nil, err
				}
				if name == FuelGlobal {
					return nil, nil, fmt.Errorf("export name %q is reserved", FuelGlobal)
				}
				if kind == 0x00 && (name == HookRequest || name == HookResponse) {
					if int(idx) >= len(allFuncTypes) {
						return nil, nil, fmt.Errorf("exported hook %q has invalid func idx", name)
					}
					sig := types[allFuncTypes[idx]]
					if !sigEqual(sig, funcSig{params: nil, results: []byte{0x7f}}) {
						return nil, nil, fmt.Errorf("hook %q must have signature () -> i32", name)
					}
					rep.Hooks = append(rep.Hooks, name)
				}
			}
		}
	}

	if !hasMem {
		return nil, nil, errors.New("module must define a bounded linear memory")
	}
	if len(rep.Hooks) == 0 {
		return nil, nil, errors.New("module must export on_request and/or on_response")
	}
	fuelIdx := existingGlobals
	rep.FuelGlobalIdx = fuelIdx

	// Second pass: rebuild binary with injected mutable i64 global $__murk_fuel, export,
	// and fuel checks in every function body.
	var out bytes.Buffer
	out.Write([]byte("\x00asm\x01\x00\x00\x00"))
	globalWritten := false
	exportWritten := false

	writeFuelGlobal := func() {
		var p bytes.Buffer
		writeU32(&p, 1)
		p.Write([]byte{0x7e, 0x01, 0x42, 0x00, 0x0b}) // mut i64 = 0
		writeSection(&out, 6, p.Bytes())
		globalWritten = true
	}

	for _, s := range secs {
		if !globalWritten && !hasGlobalSec && s.id > 6 {
			writeFuelGlobal()
		}
		switch s.id {
		case 6: // append $__murk_fuel to existing global section
			sr := &reader{b: s.payload}
			n, _ := sr.u32()
			var p bytes.Buffer
			writeU32(&p, n+1)
			p.Write(sr.rest())
			p.Write([]byte{0x7e, 0x01, 0x42, 0x00, 0x0b})
			writeSection(&out, 6, p.Bytes())
			globalWritten = true

		case 7: // append export "__murk_fuel"
			sr := &reader{b: s.payload}
			n, _ := sr.u32()
			var p bytes.Buffer
			writeU32(&p, n+1)
			p.Write(sr.rest())
			writeStr(&p, FuelGlobal)
			p.WriteByte(0x03) // global
			writeU32(&p, fuelIdx)
			writeSection(&out, 7, p.Bytes())
			exportWritten = true

		case 10: // Code: verify opcodes + inject fuel checks
			metered, checks, err := meterCodeSection(s.payload, fuelIdx)
			if err != nil {
				return nil, nil, err
			}
			rep.FuelChecks = checks
			writeSection(&out, 10, metered)

		default:
			writeSection(&out, s.id, s.payload)
		}
	}
	if !globalWritten {
		writeFuelGlobal()
	}
	if !exportWritten {
		return nil, nil, errors.New("missing export section")
	}
	rep.MeteredBytes = out.Len()
	return out.Bytes(), rep, nil
}

func sigEqual(a, b funcSig) bool {
	return bytes.Equal(a.params, b.params) && bytes.Equal(a.results, b.results)
}

func emitFuelCheck(buf *bytes.Buffer, fuelIdx uint32, cost int64) {
	if cost < 1 {
		cost = 1
	}
	buf.WriteByte(0x23) // global.get $__murk_fuel
	writeU32(buf, fuelIdx)
	buf.WriteByte(0x42) // i64.const cost
	writeS64(buf, cost)
	buf.WriteByte(0x7d) // i64.sub
	buf.WriteByte(0x24) // global.set $__murk_fuel
	writeU32(buf, fuelIdx)
	buf.WriteByte(0x23) // global.get $__murk_fuel
	writeU32(buf, fuelIdx)
	buf.WriteByte(0x42) // i64.const 0
	buf.WriteByte(0x00)
	buf.WriteByte(0x53) // i64.lt_s
	buf.WriteByte(0x04) // if (empty)
	buf.WriteByte(0x40)
	buf.WriteByte(0x00) // unreachable
	buf.WriteByte(0x0b) // end
}

func meterCodeSection(payload []byte, fuelIdx uint32) ([]byte, int, error) {
	sr := &reader{b: payload}
	n, err := sr.count(256)
	if err != nil {
		return nil, 0, fmt.Errorf("code section: %w", err)
	}
	var out bytes.Buffer
	writeU32(&out, n)
	totalChecks := 0
	for i := uint32(0); i < n; i++ {
		bodySz, err := sr.u32()
		if err != nil || int(bodySz) > sr.rem() {
			return nil, 0, errors.New("code body size exceeds section bounds")
		}
		body, err := sr.slice(int(bodySz))
		if err != nil {
			return nil, 0, err
		}
		metered, checks, err := meterFuncBody(body, fuelIdx)
		if err != nil {
			return nil, 0, fmt.Errorf("func %d: %w", i, err)
		}
		totalChecks += checks
		writeU32(&out, uint32(len(metered)))
		out.Write(metered)
	}
	return out.Bytes(), totalChecks, nil
}

// meterFuncBody walks every instruction in a Wasm function body, rejects forbidden
// opcodes (memory.grow, threads, SIMD), and injects fuel checks at function entry,
// every loop header, and every call / call_indirect.
func meterFuncBody(body []byte, fuelIdx uint32) ([]byte, int, error) {
	r := &reader{b: body}
	localDeclCount, err := r.count(256)
	if err != nil {
		return nil, 0, err
	}
	localsStart := 0
	for i := uint32(0); i < localDeclCount; i++ {
		if _, err := r.u32(); err != nil {
			return nil, 0, err
		}
		if _, err := r.byte(); err != nil {
			return nil, 0, err
		}
	}
	localsEnd := r.pos

	// Parse instructions into slices so we can charge basic-block instruction counts.
	type inst struct {
		op  byte
		raw []byte
	}
	var insts []inst
	for r.rem() > 0 {
		start := r.pos
		op, err := r.byte()
		if err != nil {
			return nil, 0, err
		}
		if err := skipImmediate(r, op); err != nil {
			return nil, 0, err
		}
		insts = append(insts, inst{op: op, raw: body[start:r.pos]})
	}

	// Compute cost until next control boundary (used to weight entry and loop checks).
	blockCost := func(from int) int64 {
		var c int64 = 1
		for j := from; j < len(insts); j++ {
			c++
			switch insts[j].op {
			case 0x03, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11:
				return c
			}
		}
		return c
	}

	var out bytes.Buffer
	out.Write(body[localsStart:localsEnd])
	checks := 0
	emitFuelCheck(&out, fuelIdx, blockCost(0))
	checks++

	for idx, in := range insts {
		switch in.op {
		case 0x10, 0x11: // call / call_indirect: charge before call to bound recursion
			emitFuelCheck(&out, fuelIdx, 4)
			checks++
			out.Write(in.raw)
		case 0x03: // loop: emit header first, then charge inside loop
			out.Write(in.raw)
			emitFuelCheck(&out, fuelIdx, blockCost(idx+1))
			checks++
		default:
			out.Write(in.raw)
		}
	}
	return out.Bytes(), checks, nil
}

// skipImmediate advances r past the immediate bytes for opcode op, rejecting forbidden opcodes.
func skipImmediate(r *reader, op byte) error {
	switch op {
	case 0x00, 0x01, 0x05, 0x0b, 0x0f, 0x1a, 0x1b: // unreachable, nop, else, end, return, drop, select
		return nil
	case 0x02, 0x03, 0x04: // block, loop, if (blocktype)
		b, err := r.peek()
		if err != nil {
			return err
		}
		if b == 0x40 || b == 0x7f || b == 0x7e || b == 0x7d || b == 0x7c || b == 0x70 || b == 0x6f {
			_, err = r.byte()
			return err
		}
		_, err = r.s64()
		return err
	case 0x0c, 0x0d, 0x10, 0x20, 0x21, 0x22, 0x23, 0x24: // br, br_if, call, local.*, global.*
		_, err := r.u32()
		return err
	case 0x0e: // br_table: vec(labelidx) + default labelidx
		n, err := r.count(512)
		if err != nil {
			return err
		}
		for i := uint32(0); i <= n; i++ {
			if _, err := r.u32(); err != nil {
				return err
			}
		}
		return nil
	case 0x11: // call_indirect: typeidx + tableidx
		if _, err := r.u32(); err != nil {
			return err
		}
		_, err := r.u32()
		return err
	case 0x1c: // typed select
		n, err := r.u32()
		if err != nil {
			return err
		}
		_, err = r.slice(int(n))
		return err
	case 0x25, 0x26: // table.get, table.set
		_, err := r.u32()
		return err
	case 0x3f: // memory.size (1 byte 0x00)
		_, err := r.byte()
		return err
	case 0x40: // memory.grow — FORBIDDEN (static memory cap)
		return errors.New("memory.grow opcode forbidden")
	case 0x41: // i32.const
		_, err := r.s64()
		return err
	case 0x42: // i64.const
		_, err := r.s64()
		return err
	case 0x43: // f32.const
		_, err := r.slice(4)
		return err
	case 0x44: // f64.const
		_, err := r.slice(8)
		return err
	case 0xfc: // saturating trunc (0..7) + bulk memory (8..11) + table ops (12..17)
		sub, err := r.u32()
		if err != nil {
			return err
		}
		switch sub {
		case 0, 1, 2, 3, 4, 5, 6, 7:
			return nil
		case 8: // memory.init: dataidx + 0x00
			if _, err := r.u32(); err != nil {
				return err
			}
			_, err = r.byte()
			return err
		case 9: // data.drop: dataidx
			_, err = r.u32()
			return err
		case 10: // memory.copy: 0x00, 0x00
			_, err = r.slice(2)
			return err
		case 11: // memory.fill: 0x00
			_, err = r.byte()
			return err
		default:
			return fmt.Errorf("unsupported 0xfc sub-opcode %d", sub)
		}
	case 0xfd:
		return errors.New("SIMD opcodes (0xfd) forbidden")
	case 0xfe:
		return errors.New("atomic/thread opcodes (0xfe) forbidden")
	}
	// Memory loads/stores (0x28..0x3e): align (u32) + offset (u32)
	if op >= 0x28 && op <= 0x3e {
		if _, err := r.u32(); err != nil {
			return err
		}
		_, err := r.u32()
		return err
	}
	// Numeric ops (0x45..0xc4): all zero-immediate in Wasm 1.0 + sign-ext
	if op >= 0x45 && op <= 0xc4 {
		return nil
	}
	return fmt.Errorf("unsupported opcode 0x%02x", op)
}

// ── Minimal LEB128 & section helpers ────────────────────────────────────────

type reader struct {
	b   []byte
	pos int
}

func (r *reader) rem() int  { return len(r.b) - r.pos }
func (r *reader) rest() []byte { return r.b[r.pos:] }

func (r *reader) peek() (byte, error) {
	if r.pos >= len(r.b) {
		return 0, errors.New("unexpected EOF")
	}
	return r.b[r.pos], nil
}

func (r *reader) byte() (byte, error) {
	if r.pos >= len(r.b) {
		return 0, errors.New("unexpected EOF")
	}
	v := r.b[r.pos]
	r.pos++
	return v, nil
}

func (r *reader) slice(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.b) {
		return nil, errors.New("unexpected EOF")
	}
	s := r.b[r.pos : r.pos+n]
	r.pos += n
	return s, nil
}

func (r *reader) u32() (uint32, error) {
	var v uint32
	for shift := uint(0); shift < 35; shift += 7 {
		b, err := r.byte()
		if err != nil {
			return 0, err
		}
		v |= uint32(b&0x7f) << shift
		if b&0x80 == 0 {
			return v, nil
		}
	}
	return 0, errors.New("u32 LEB128 overflow")
}

// count reads a bounded vector count to prevent DoS/OOM on hostile Wasm binaries.
func (r *reader) count(max uint32) (uint32, error) {
	n, err := r.u32()
	if err != nil {
		return 0, err
	}
	if n > max || int(n) > r.rem() {
		return 0, fmt.Errorf("vector count %d exceeds safe bound %d", n, max)
	}
	return n, nil
}

func (r *reader) s64() (int64, error) {
	var v int64
	for shift := uint(0); shift < 70; shift += 7 {
		b, err := r.byte()
		if err != nil {
			return 0, err
		}
		v |= int64(b&0x7f) << shift
		if b&0x80 == 0 {
			if shift < 64 && b&0x40 != 0 {
				v |= ^int64(0) << (shift + 7)
			}
			return v, nil
		}
	}
	return 0, errors.New("s64 LEB128 overflow")
}

func (r *reader) str() (string, error) {
	n, err := r.u32()
	if err != nil {
		return "", err
	}
	s, err := r.slice(int(n))
	return string(s), err
}

func writeU32(w *bytes.Buffer, v uint32) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		w.WriteByte(b)
		if v == 0 {
			return
		}
	}
}

func writeS64(w *bytes.Buffer, v int64) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		done := (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0)
		if !done {
			b |= 0x80
		}
		w.WriteByte(b)
		if done {
			return
		}
	}
}

func writeStr(w *bytes.Buffer, s string) {
	writeU32(w, uint32(len(s)))
	w.WriteString(s)
}

func writeSection(w *bytes.Buffer, id byte, payload []byte) {
	w.WriteByte(id)
	writeU32(w, uint32(len(payload)))
	w.Write(payload)
}
