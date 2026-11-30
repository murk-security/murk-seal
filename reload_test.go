package seal

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func ledgerEvents(t *testing.T, path string) []LedgerEntry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []LedgerEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var e LedgerEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func countEvents(evs []LedgerEntry, event, sealID string) int {
	n := 0
	for _, e := range evs {
		if e.Event == event && (sealID == "" || e.SealID == sealID) {
			n++
		}
	}
	return n
}

func TestReloadUnloadsRemovedSealsAndToleratesBadFiles(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	opPub, opPriv, _ := GenerateKeypair()
	_, otherPriv, _ := GenerateKeypair()
	rtPub, rtPriv, _ := GenerateKeypair()
	ledgerPath := filepath.Join(t.TempDir(), "ledger.jsonl")
	ledger, err := OpenLedger(ledgerPath, rtPriv)
	if err != nil {
		t.Fatal(err)
	}
	up, _ := url.Parse("http://target.internal")
	p, err := NewProxy(ctx, ProxyConfig{Upstream: up, OperatorPubKey: opPub, Ledger: ledger})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close(ctx)

	wasm := demoIDORWasm(t)
	write := func(name, id string, key ed25519.PrivateKey) {
		t.Helper()
		b, _, err := BuildBundle(Manifest{ID: id, FindingID: "F-" + id, Mode: "enforce",
			Routes: []RouteRule{{PathPrefix: "/api/" + id}}}, wasm, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := SignBundle(b, key); err != nil {
			t.Fatal(err)
		}
		if err := WriteBundleFile(filepath.Join(dir, name), b); err != nil {
			t.Fatal(err)
		}
	}
	active := func() []string { return p.Stats().ActiveSeals }

	write("a.mseal", "seal-a", opPriv)
	write("b.mseal", "seal-b", opPriv)
	rep, err := p.Reload(ctx, dir)
	if err != nil || rep.Err() != nil || !reflect.DeepEqual(active(), []string{"seal-a", "seal-b"}) {
		t.Fatalf("initial load: err=%v rep=%+v active=%v", err, rep, active())
	}

	// A seal loaded directly (not from the directory) is never unloaded by a reload.
	direct, _, _ := BuildBundle(Manifest{ID: "seal-direct", Mode: "enforce", Routes: []RouteRule{{PathPrefix: "/d"}}}, wasm, "", nil)
	_ = SignBundle(direct, opPriv)
	if err := p.LoadBundle(ctx, direct); err != nil {
		t.Fatal(err)
	}

	// Unchanged files are not recompiled or re-logged.
	rep, _ = p.Reload(ctx, dir)
	if len(rep.Loaded) != 0 || !reflect.DeepEqual(rep.Unchanged, []string{"seal-a", "seal-b"}) {
		t.Fatalf("no-op reload: %+v", rep)
	}

	// Delete a's file, add: a corrupt file, a bundle signed by an unknown key, an unsigned
	// bundle, a bad retirement order, and a new good bundle c. One reload must unload a, load
	// c, keep b and the direct seal, and report every bad file without aborting.
	if err := os.Remove(filepath.Join(dir, "a.mseal")); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "corrupt.mseal"), []byte("{not json"), 0o644)
	write("evil.mseal", "seal-evil", otherPriv)
	unsigned, _, _ := BuildBundle(Manifest{ID: "seal-unsigned", Mode: "enforce"}, wasm, "", nil)
	_ = WriteBundleFile(filepath.Join(dir, "unsigned.mseal"), unsigned)
	_ = os.WriteFile(filepath.Join(dir, "bad.retire.json"), []byte(`{"version":"murk.seal/v1","action":"retire","seal_id":"seal-b"}`), 0o644)
	write("c.mseal", "seal-c", opPriv)

	rep, err = p.Reload(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rep.Unloaded, []string{"seal-a"}) || !reflect.DeepEqual(rep.Loaded, []string{"seal-c"}) {
		t.Fatalf("reload: %+v", rep)
	}
	if !reflect.DeepEqual(active(), []string{"seal-b", "seal-c", "seal-direct"}) {
		t.Fatalf("active after reload: %v", active())
	}
	if len(rep.Errors) != 4 {
		t.Fatalf("want 4 per-file errors (corrupt, evil, unsigned, bad retire), got %+v", rep.Errors)
	}
	if err := p.LoadPath(ctx, dir); err == nil || !strings.Contains(err.Error(), "corrupt.mseal") {
		t.Fatalf("LoadPath must surface per-file errors: %v", err)
	}

	// A file that exists but stops parsing keeps the version loaded from it.
	_ = os.WriteFile(filepath.Join(dir, "b.mseal"), []byte("garbage"), 0o644)
	rep, _ = p.Reload(ctx, dir)
	if len(rep.Unloaded) != 0 || !reflect.DeepEqual(active(), []string{"seal-b", "seal-c", "seal-direct"}) {
		t.Fatalf("garbled file must not unload its seal: rep=%+v active=%v", rep, active())
	}
	// ...and removing it for real unloads it.
	_ = os.Remove(filepath.Join(dir, "b.mseal"))
	rep, _ = p.Reload(ctx, dir)
	if !reflect.DeepEqual(rep.Unloaded, []string{"seal-b"}) {
		t.Fatalf("unload b: %+v", rep)
	}

	// Unload is not retirement: putting the file back loads the seal again.
	write("a.mseal", "seal-a", opPriv)
	rep, _ = p.Reload(ctx, dir)
	if !reflect.DeepEqual(rep.Loaded, []string{"seal-a"}) {
		t.Fatalf("re-add a: %+v", rep)
	}

	// Ledger: exactly one unload per removal, rejects recorded, chain intact.
	evs := ledgerEvents(t, ledgerPath)
	if countEvents(evs, "unload", "seal-a") != 1 || countEvents(evs, "unload", "seal-b") != 1 || countEvents(evs, "unload", "seal-direct") != 0 {
		t.Fatalf("unload ledger entries wrong: %+v", evs)
	}
	if countEvents(evs, "load", "seal-a") != 2 || countEvents(evs, "load", "seal-b") != 1 {
		t.Fatalf("load ledger entries wrong (unchanged reloads must not re-log)")
	}
	if countEvents(evs, "reject", "") < 4 {
		t.Fatalf("rejects not logged: %+v", evs)
	}
	if _, err := VerifyLedger(ledgerPath, rtPub); err != nil {
		t.Fatalf("ledger chain: %v", err)
	}
}

func TestReloadSingleFileMode(t *testing.T) {
	ctx := context.Background()
	opPub, opPriv, _ := GenerateKeypair()
	up, _ := url.Parse("http://target.internal")
	p, err := NewProxy(ctx, ProxyConfig{Upstream: up, OperatorPubKey: opPub})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close(ctx)
	file := filepath.Join(t.TempDir(), "one.mseal")
	b, _, _ := BuildBundle(Manifest{ID: "seal-one", Mode: "enforce", Routes: []RouteRule{{PathPrefix: "/x"}}}, demoIDORWasm(t), "", nil)
	_ = SignBundle(b, opPriv)
	_ = WriteBundleFile(file, b)
	if err := p.LoadPath(ctx, file); err != nil {
		t.Fatal(err)
	}
	// A missing file is a path-level error and leaves the active seal untouched.
	_ = os.Remove(file)
	if _, err := p.Reload(ctx, file); err == nil {
		t.Fatal("expected stat error")
	}
	if got := p.Stats().ActiveSeals; !reflect.DeepEqual(got, []string{"seal-one"}) {
		t.Fatalf("active: %v", got)
	}
}
