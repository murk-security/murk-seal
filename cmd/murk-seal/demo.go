package main

import (
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	seal "github.com/murk-security/murk-seal"
)

//go:embed demo_idor.mseal
var demoIDORBundle []byte

type demoInvoice struct {
	ID          string `json:"id"`
	WorkspaceID string `json:"workspaceId"`
	Total       int    `json:"total"`
}

type demoPrinter struct {
	w     io.Writer
	color bool
	fast  bool
}

func (p demoPrinter) style(code, s string) string {
	if !p.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p demoPrinter) bold(s string) string   { return p.style("1", s) }
func (p demoPrinter) dim(s string) string    { return p.style("2", s) }
func (p demoPrinter) cyan(s string) string   { return p.style("1;36", s) }
func (p demoPrinter) red(s string) string    { return p.style("1;31", s) }
func (p demoPrinter) green(s string) string  { return p.style("1;32", s) }
func (p demoPrinter) yellow(s string) string { return p.style("1;33", s) }

func (p demoPrinter) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(p.w, format, args...)
}

func (p demoPrinter) pause(d time.Duration) {
	if !p.fast && d > 0 {
		time.Sleep(d)
	}
}

func cmdDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fast := fs.Bool("fast", false, "run without interactive pacing delays")
	noColor := fs.Bool("no-color", false, "disable ANSI color output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	out := demoPrinter{
		w:     os.Stdout,
		color: !*noColor && os.Getenv("NO_COLOR") == "",
		fast:  *fast,
	}
	return runDemo(out)
}

func runDemo(out demoPrinter) error {
	ctx := context.Background()

	// Ephemeral Ed25519 operator & runtime ledger keys, JWT & bypass secrets, and temp ledger.
	opPub, opPriv, err := seal.GenerateKeypair()
	if err != nil {
		return err
	}
	rtPub, rtPriv, err := seal.GenerateKeypair()
	if err != nil {
		return err
	}
	jwtSecret := demoRandomSecret()
	bypassSecret := demoRandomSecret()

	tmpDir, err := os.MkdirTemp("", "murk-seal-demo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	ledgerPath := filepath.Join(tmpDir, "demo-audit.jsonl")
	ledger, err := seal.OpenLedger(ledgerPath, rtPriv)
	if err != nil {
		return err
	}

	// Start in-process vulnerable multi-tenant invoice API (always gzipped).
	upSrv, upURL, err := startDemoOrigin()
	if err != nil {
		return err
	}
	defer upSrv.Close()

	// Start live Murk Seal reverse proxy on ephemeral loopback listener.
	proxy, err := seal.NewProxy(ctx, seal.ProxyConfig{
		Upstream:       upURL,
		OperatorPubKey: opPub,
		JWTSecret:      jwtSecret,
		BypassSecret:   bypassSecret,
		Ledger:         ledger,
	})
	if err != nil {
		return err
	}
	defer proxy.Close(ctx)

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	proxySrv := &http.Server{Handler: proxy, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = proxySrv.Serve(proxyLn) }()
	defer proxySrv.Close()

	proxyBase := "http://" + proxyLn.Addr().String()
	client := &http.Client{Timeout: 5 * time.Second}
	aliceJWT := demoMakeHS256JWT(jwtSecret, map[string]any{"sub": "u_alice", "ws_id": "ws_alice"})

	// Header banner
	out.printf("%s\n", out.bold("murk-seal demo · zero-prereq live walkthrough"))
	out.printf("  %s  %s %s\n", out.dim("origin"), upURL.String(), out.dim("(vulnerable gzipped invoice API)"))
	out.printf("  %s  %s %s\n\n", out.dim("proxy "), proxyBase, out.dim("(Ed25519 zero-trust · wazero)"))
	out.pause(900 * time.Millisecond)

	// Step 1: Unsealed cross-tenant IDOR
	out.printf("%s %s\n", out.cyan("[1/7]"), out.bold("Unsealed cross-tenant IDOR"))
	st1, body1, _, _, err := demoGet(client, proxyBase+"/api/invoices/inv_200", aliceJWT, "")
	if err != nil {
		return err
	}
	if st1 != http.StatusOK || !strings.Contains(body1, "ws_bob") {
		return fmt.Errorf("step 1 expected unsealed 200 leak, got %d %s", st1, body1)
	}
	out.printf("      %-48s %s\n", "Alice -> GET /api/invoices/inv_200", out.red("200 LEAKED"))
	out.printf("      %s\n\n", out.dim("body: "+strings.TrimSpace(body1)))
	out.pause(1800 * time.Millisecond)

	// Step 2: Sign, static-verify, and enforce embedded .mseal
	out.printf("%s %s\n", out.cyan("[2/7]"), out.bold("Sign, static-verify & load embedded .mseal"))
	var bundle seal.Bundle
	if err := json.Unmarshal(demoIDORBundle, &bundle); err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	bundle.Manifest.CreatedAt = now
	bundle.Manifest.ExpiresAt = now.Add(7 * 24 * time.Hour)
	if err := seal.SignBundle(&bundle, opPriv); err != nil {
		return err
	}
	rawWasm, rep, err := seal.VerifyBundle(&bundle, opPub, time.Now())
	if err != nil {
		return err
	}
	if err := proxy.LoadBundle(ctx, &bundle); err != nil {
		return err
	}
	out.printf("      %-48s %s\n",
		fmt.Sprintf("%s (%d B Wasm · Ed25519 %s)", bundle.Manifest.ID, len(rawWasm), bundle.Signature.KeyID[:8]),
		out.green("LOADED (enforce)"))
	out.printf("      %s\n\n", out.dim(fmt.Sprintf(
		"verify: no-wasi · <=%d KiB · fuel<=%dk · %d fuel checks",
		bundle.Manifest.Limits.MaxMemPages*64, bundle.Manifest.Limits.MaxFuel/1000, rep.FuelChecks)))
	out.pause(1600 * time.Millisecond)

	// Step 3: Replay cross-tenant IDOR + path-normalization evasion
	out.printf("%s %s\n", out.cyan("[3/7]"), out.bold("Replay cross-tenant IDOR + path evasion"))
	for _, p := range []string{"/api/invoices/inv_200", "/api//invoices/inv_200"} {
		st, body, hdr, dur, err := demoGet(client, proxyBase+p, aliceJWT, "")
		if err != nil {
			return err
		}
		if st != http.StatusNotFound || strings.Contains(body, "ws_bob") || strings.Contains(body, "99500") {
			return fmt.Errorf("step 3 path %s not blocked 404: status=%d body=%s", p, st, body)
		}
		fuel := proxy.Stats().PeakFuel
		out.printf("      %-48s %s\n", "Alice -> GET "+p, out.red("404 BLOCKED"))
		out.printf("      %s\n", out.dim(fmt.Sprintf(
			"X-Murk-Seal: %s · %s · %d fuel", hdr.Get("X-Murk-Seal"), formatDemoDur(dur), fuel)))
	}
	out.printf("\n")
	out.pause(1800 * time.Millisecond)

	// Step 4: Replay legitimate owner request
	out.printf("%s %s\n", out.cyan("[4/7]"), out.bold("Replay legitimate owner request"))
	st4, body4, _, _, err := demoGet(client, proxyBase+"/api/invoices/inv_100", aliceJWT, "")
	if err != nil {
		return err
	}
	if st4 != http.StatusOK || !strings.Contains(body4, "ws_alice") {
		return fmt.Errorf("step 4 legitimate request failed: %d %s", st4, body4)
	}
	out.printf("      %-48s %s\n", "Alice -> GET /api/invoices/inv_100", out.green("200 OK"))
	out.printf("      %s\n\n", out.dim("body: "+strings.TrimSpace(body4)))
	out.pause(1300 * time.Millisecond)

	// Step 5: Forged vs authenticated HMAC bypass
	out.printf("%s %s\n", out.cyan("[5/7]"), out.bold("Retest bypass (fail-closed HMAC capability)"))
	st5a, body5a, _, _, err := demoGet(client, proxyBase+"/api/invoices/inv_200", aliceJWT, "retest-demo:deadbeef")
	if err != nil {
		return err
	}
	if st5a != http.StatusNotFound || strings.Contains(body5a, "ws_bob") {
		return fmt.Errorf("step 5 forged bypass not blocked: %d %s", st5a, body5a)
	}
	out.printf("      %-48s %s\n", "forged X-Murk-Seal-Bypass", out.red("404 BLOCKED"))

	validTok := seal.SignBypassTokenWithExpiry(bypassSecret, "retest-demo", time.Now().Add(10*time.Minute))
	st5b, _, hdr5b, _, err := demoGet(client, proxyBase+"/api/invoices/inv_200", aliceJWT, validTok)
	if err != nil {
		return err
	}
	if st5b != http.StatusOK || hdr5b.Get("X-Murk-Seal-Bypassed") != "1" {
		return fmt.Errorf("step 5 valid bypass failed: status=%d hdr=%q", st5b, hdr5b.Get("X-Murk-Seal-Bypassed"))
	}
	out.printf("      %-48s %s\n", "valid  X-Murk-Seal-Bypass (HMAC-SHA256)", out.yellow("200 BYPASSED"))
	out.printf("      %s\n\n", out.dim("X-Murk-Seal-Bypassed: 1 (verifying permanent fix underneath)"))
	out.pause(1600 * time.Millisecond)

	// Step 6: Sign RetirementOrder and unload seal
	out.printf("%s %s\n", out.cyan("[6/7]"), out.bold("Sign RetirementOrder & unload seal"))
	ord := &seal.RetirementOrder{
		SealID:         bundle.Manifest.ID,
		FindingID:      bundle.Manifest.FindingID,
		VerifiedCommit: "3e7d0c4",
	}
	if err := seal.SignRetirement(ord, opPriv); err != nil {
		return err
	}
	if err := proxy.Retire(ctx, ord); err != nil {
		return err
	}
	active := proxy.Stats().ActiveSeals
	if len(active) != 0 {
		return fmt.Errorf("step 6 seal still active after retire: %v", active)
	}
	out.printf("      %-48s %s\n", fmt.Sprintf("retire %s (commit %s)", ord.SealID, ord.VerifiedCommit), out.green("RETIRED"))
	out.printf("      %s\n\n", out.dim(fmt.Sprintf("active_seals: %v", active)))
	out.pause(1200 * time.Millisecond)

	// Step 7: Offline tamper-evident audit ledger verification
	out.printf("%s %s\n", out.cyan("[7/7]"), out.bold("Offline tamper-evident audit ledger"))
	n, err := seal.VerifyLedger(ledgerPath, rtPub)
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("step 7 expected non-empty audit ledger")
	}
	out.printf("      seal.VerifyLedger -> %s %s\n",
		out.green("VERIFIED"),
		out.dim(fmt.Sprintf("(%d hash-chained Ed25519 entries)", n)))
	out.pause(400 * time.Millisecond)

	return nil
}

func startDemoOrigin() (*http.Server, *url.URL, error) {
	invoices := map[string]demoInvoice{
		"inv_100": {ID: "inv_100", WorkspaceID: "ws_alice", Total: 4200},
		"inv_200": {ID: "inv_200", WorkspaceID: "ws_bob", Total: 99500},
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := seal.CanonicalPath(r.URL.Path)
		if !strings.HasPrefix(clean, "/api/invoices/") {
			http.NotFound(w, r)
			return
		}
		inv, ok := invoices[strings.TrimPrefix(clean, "/api/invoices/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		// Intentionally vulnerable: missing workspaceId check, and always gzip-compressed.
		raw, _ := json.Marshal(inv)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		_, _ = gz.Write(raw)
		_ = gz.Close()
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	u, _ := url.Parse("http://" + ln.Addr().String())
	return srv, u, nil
}

func demoGet(client *http.Client, targetURL, jwtToken, bypassHeader string) (int, string, http.Header, time.Duration, error) {
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, "", nil, 0, err
	}
	if jwtToken != "" {
		req.Header.Set("Authorization", "Bearer "+jwtToken)
	}
	if bypassHeader != "" {
		req.Header.Set(seal.BypassHeader, bypassHeader)
	}
	t0 := time.Now()
	resp, err := client.Do(req)
	dur := time.Since(t0)
	if err != nil {
		return 0, "", nil, dur, err
	}
	defer resp.Body.Close()

	var reader io.Reader = resp.Body
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		gr, gerr := gzip.NewReader(resp.Body)
		if gerr != nil {
			return resp.StatusCode, "", resp.Header, dur, gerr
		}
		defer gr.Close()
		reader = gr
	}
	body, err := io.ReadAll(reader)
	return resp.StatusCode, string(body), resp.Header, dur, err
}

func demoRandomSecret() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

func demoMakeHS256JWT(secret []byte, claims map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	cb, _ := json.Marshal(claims)
	pay := base64.RawURLEncoding.EncodeToString(cb)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(hdr + "." + pay))
	return hdr + "." + pay + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func formatDemoDur(d time.Duration) string {
	if d < time.Millisecond {
		return fmt.Sprintf("%d µs", d.Microseconds())
	}
	return fmt.Sprintf("%.2f ms", float64(d.Microseconds())/1000.0)
}
