package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
)

func TestCmdDemoFastNoColor(t *testing.T) {
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = origStdout }()

	var buf bytes.Buffer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&buf, r)
		close(done)
	}()

	demoErr := cmdDemo([]string{"--fast", "--no-color"})
	_ = w.Close()
	os.Stdout = origStdout
	<-done
	_ = r.Close()

	if demoErr != nil {
		if strings.Contains(demoErr.Error(), "operation not permitted") {
			t.Skipf("loopback TCP blocked by sandbox: %v", demoErr)
		}
		t.Fatalf("cmdDemo failed: %v\noutput:\n%s", demoErr, buf.String())
	}

	out := buf.String()
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("--no-color output contained ANSI escapes:\n%s", out)
	}
	for _, want := range []string{
		"murk-seal demo · zero-prereq live walkthrough",
		"200 LEAKED",
		"ws_bob",
		"775 B Wasm",
		"no-wasi",
		"404 BLOCKED",
		"X-Murk-Seal: seal-demo-idor",
		"/api//invoices/inv_200",
		"200 OK",
		"ws_alice",
		"200 BYPASSED",
		"X-Murk-Seal-Bypassed: 1",
		"commit 3e7d0c4",
		"active_seals: []",
		"VERIFIED",
		"hash-chained Ed25519 entries",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("demo output missing %q\nfull output:\n%s", want, out)
		}
	}
}
