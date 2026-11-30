package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	seal "github.com/murk-security/murk-seal"
)

// silence redirects stdout for commands that print JSON.
func silence(t *testing.T) func() {
	t.Helper()
	old := os.Stdout
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = f
	return func() { os.Stdout = old; _ = f.Close() }
}

// TestTemplateBuildProveVerifySignFlow drives the CLI the way the product runner does.
func TestTemplateBuildProveVerifySignFlow(t *testing.T) {
	dir := t.TempDir()
	fixture := filepath.Join("..", "..", "testdata", "prove")
	bundle := filepath.Join(dir, "seal.mseal")
	proven := filepath.Join(dir, "proven.mseal")
	transcript := filepath.Join(dir, "transcript.json")
	result := filepath.Join(dir, "result.json")
	restore := silence(t)
	defer restore()

	if err := cmdTemplateBuild([]string{"--template", "strip_request_fields", "--params", `{"fields":["role"]}`,
		"--finding", "F-MA", "--title", "Strip role from profile updates", "--route", "PATCH:/api/profile", "--ttl", "48h", "--out", bundle}); err != nil {
		t.Fatalf("template build: %v", err)
	}
	if err := cmdProve([]string{"--bundle", bundle, "--cases", filepath.Join(fixture, "mass-assignment-owner-control", "cases.json"),
		"--transcript", transcript, "--out", result, "--out-bundle", proven}); err != nil {
		t.Fatalf("prove: %v", err)
	}
	var res seal.ProveResult
	raw, _ := os.ReadFile(result)
	if err := json.Unmarshal(raw, &res); err != nil || !res.OK {
		t.Fatalf("result: %v %s", err, raw)
	}
	tr, _ := os.ReadFile(transcript)
	b, err := seal.ReadBundleFile(proven)
	if err != nil {
		t.Fatal(err)
	}
	if b.Proof == nil || *b.Proof != res.Receipt || b.Proof.TranscriptSHA256 != sha(tr) {
		t.Fatalf("embedded proof %+v does not bind transcript", b.Proof)
	}
	if b.Manifest.Mode != "shadow" || b.Manifest.Routes[0].Match != seal.RouteMatchSegment {
		t.Fatalf("manifest: %+v", b.Manifest)
	}
	if err := cmdTemplateVerify([]string{proven}); err != nil {
		t.Fatalf("template verify after proof: %v", err)
	}
	// The operator signs (promoting to enforce) and the signature covers the proof.
	keyPrefix := filepath.Join(dir, "op")
	if err := cmdKeygen([]string{"--out", keyPrefix}); err != nil {
		t.Fatal(err)
	}
	if err := cmdSign([]string{"--key", keyPrefix + ".key", "--mode", "enforce", proven}); err != nil {
		t.Fatal(err)
	}
	pub, _ := seal.LoadPublicKey(keyPrefix + ".pub")
	sb, _ := seal.ReadBundleFile(proven)
	if _, _, err := seal.VerifyBundle(sb, pub, time.Now()); err != nil {
		t.Fatalf("signed bundle: %v", err)
	}
	// A signed bundle cannot have a proof embedded afterwards.
	if err := cmdProve([]string{"--bundle", proven, "--cases", filepath.Join(fixture, "mass-assignment-owner-control", "cases.json"), "--out-bundle", filepath.Join(dir, "x.mseal")}); err == nil || !strings.Contains(err.Error(), "already signed") {
		t.Fatalf("embedding into a signed bundle: %v", err)
	}

	// A defect fixture fails with a non-nil error (non-zero exit) and writes no proven bundle.
	bad := filepath.Join(dir, "bad.mseal")
	if err := cmdTemplateBuild([]string{"--template", "strip_response_fields", "--params", `{"fields":["password_hash"]}`,
		"--id", "seal-pii", "--route", "GET:/api/users", "--out", bad}); err != nil {
		t.Fatal(err)
	}
	badOut := filepath.Join(dir, "bad-proven.mseal")
	err = cmdProve([]string{"--bundle", bad, "--cases", filepath.Join(fixture, "defect1-array-response-leaks", "cases.json"), "--out-bundle", badOut})
	if err == nil || !strings.Contains(err.Error(), "proof failed") || !strings.Contains(err.Error(), "exploit-list") {
		t.Fatalf("defect fixture: %v", err)
	}
	if _, statErr := os.Stat(badOut); statErr == nil {
		t.Fatal("a failed proof must not produce a proven bundle")
	}
}

func TestBypassSecretFileAndTokenCommand(t *testing.T) {
	dir := t.TempDir()
	sf := filepath.Join(dir, "secret")
	if err := os.WriteFile(sf, []byte("  s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readSecretFile(sf)
	if err != nil || string(got) != "s3cret" {
		t.Fatalf("readSecretFile: %q %v", got, err)
	}
	_ = os.WriteFile(filepath.Join(dir, "empty"), []byte("\n"), 0o600)
	if _, err := readSecretFile(filepath.Join(dir, "empty")); err == nil {
		t.Fatal("empty secret file accepted")
	}
	restore := silence(t)
	defer restore()
	if err := cmdBypassToken([]string{"--secret-file", sf, "--scope", "run:r1", "--ttl", "25h"}); err == nil {
		t.Fatal("ttl > 24h accepted")
	}
	if err := cmdBypassToken([]string{"--secret-file", sf, "--scope", "run:r1:exp=1"}); err == nil {
		t.Fatal("scope with exp= accepted")
	}
	if err := cmdBypassToken([]string{"--secret-file", sf, "--scope", "run:r1", "--aud", "app-1"}); err != nil {
		t.Fatal(err)
	}
}

func sha(b []byte) string { return sha256Hex(b) }
