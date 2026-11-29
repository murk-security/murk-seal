package seal

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func compileExampleGuard(t *testing.T, eng *Engine, relPath string) (*CompiledSeal, *VerifyReport) {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("examples", relPath))
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}
	raw, err := CompileRust(string(src))
	if err != nil {
		t.Fatalf("CompileRust(%s): %v", relPath, err)
	}
	_, rep, err := VerifyAndMeter(raw, DefaultLimits())
	if err != nil {
		t.Fatalf("VerifyAndMeter(%s): %v", relPath, err)
	}
	cs, err := eng.Compile(context.Background(), raw, DefaultLimits())
	if err != nil {
		t.Fatalf("eng.Compile(%s): %v", relPath, err)
	}
	t.Cleanup(func() { _ = cs.Close(context.Background()) })
	return cs, rep
}

func TestExampleCVE202529927NextJS(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close(ctx)

	cs, rep := compileExampleGuard(t, eng, "cve-2025-29927-nextjs.rs")
	t.Logf("CVE-2025-29927 guard: raw=%dB metered=%dB hooks=%v fuel_checks=%d",
		rep.RawBytes, rep.MeteredBytes, rep.Hooks, rep.FuelChecks)

	exploits := []struct {
		name string
		val  string
	}{
		{"single middleware", "middleware"},
		{"repeated src/middleware bypass", "src/middleware:src/middleware:src/middleware:src/middleware:src/middleware"},
		{"pages router middleware", "pages/_middleware"},
	}
	for _, tc := range exploits {
		hdrs := http.Header{}
		hdrs.Set("x-middleware-subrequest", tc.val)
		ec := &ExecContext{
			Method:     "GET",
			RawPath:    "/admin/users",
			NormPath:   CanonicalPath("/admin/users"),
			ReqHeaders: hdrs,
		}
		res, err := cs.Eval(ctx, HookRequest, ec)
		if err != nil {
			t.Fatalf("exploit %q eval error: %v", tc.name, err)
		}
		if !ec.Denied || ec.DenyStatus != 403 || !strings.Contains(ec.DenyReason, "CVE-2025-29927") {
			t.Fatalf("exploit %q not blocked 403: denied=%v status=%d reason=%q", tc.name, ec.Denied, ec.DenyStatus, ec.DenyReason)
		}
		t.Logf("exploit %q -> 403 blocked (fuel=%d)", tc.name, res.FuelUsed)
	}

	negatives := []struct {
		name    string
		method  string
		path    string
		headers http.Header
	}{
		{"normal admin request", "GET", "/admin/users", http.Header{"Authorization": {"Bearer tok"}, "X-Forwarded-For": {"203.0.113.5"}}},
		{"public homepage", "GET", "/", http.Header{"Accept": {"text/html"}}},
		{"api login", "POST", "/api/auth/login", http.Header{"Content-Type": {"application/json"}}},
	}
	for _, tc := range negatives {
		ec := &ExecContext{
			Method:     tc.method,
			RawPath:    tc.path,
			NormPath:   CanonicalPath(tc.path),
			ReqHeaders: tc.headers,
		}
		res, err := cs.Eval(ctx, HookRequest, ec)
		if err != nil || ec.Denied || res.ReturnCode != 0 {
			t.Fatalf("legitimate %q should pass: err=%v denied=%v rc=%d", tc.name, err, ec.Denied, res.ReturnCode)
		}
	}
}

func TestExampleCVE202322515Confluence(t *testing.T) {
	ctx := context.Background()
	eng, err := NewEngine(ctx, DefaultLimits(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close(ctx)

	cs, rep := compileExampleGuard(t, eng, "cve-2023-22515-confluence.rs")
	t.Logf("CVE-2023-22515 guard: raw=%dB metered=%dB hooks=%v fuel_checks=%d",
		rep.RawBytes, rep.MeteredBytes, rep.Hooks, rep.FuelChecks)

	exploits := []struct {
		name   string
		method string
		path   string
		query  string
		body   string
	}{
		{"setup admin endpoint", "POST", "/setup/setupadministrator.action", "", "username=pwn&password=pwn"},
		{"setup root trailing slash", "GET", "/setup/", "", ""},
		{"setup path traversal", "POST", "/pages/../setup/finishsetup.action", "", ""},
		{"setup percent-encoded path", "GET", "/%73etup/setupadministrator.action", "", ""},
		{"query bootstrapStatusProvider", "GET", "/server-info.action", "bootstrapStatusProvider.applicationConfig.setupComplete=false", ""},
		{"query encoded bootstrapStatusProvider", "GET", "/server-info.action", "bootstrapStatus%50rovider.applicationConfig.setupComplete=false", ""},
		{"form body bootstrapStatusProvider", "POST", "/server-info.action", "", "bootstrapStatusProvider.applicationConfig.setupComplete=false"},
		{"form encoded bootstrapStatusProvider", "POST", "/server-info.action", "", "bootstrapStatus%50rovider.applicationConfig.setupComplete=false"},
		{"raw mixed-case body", "POST", "/server-info.action", "", `{"BootstrapStatusProvider":"false"}`},
	}
	for _, tc := range exploits {
		qv, _ := url.ParseQuery(tc.query)
		ec := &ExecContext{
			Method:   tc.method,
			RawPath:  tc.path,
			NormPath: CanonicalPath(tc.path),
			RawQuery: tc.query,
			Query:    qv,
			ReqBody:  []byte(tc.body),
		}
		res, err := cs.Eval(ctx, HookRequest, ec)
		if err != nil {
			t.Fatalf("exploit %q eval error: %v", tc.name, err)
		}
		if !ec.Denied || ec.DenyStatus != 403 || !strings.Contains(ec.DenyReason, "CVE-2023-22515") {
			t.Fatalf("exploit %q not blocked 403: denied=%v status=%d reason=%q", tc.name, ec.Denied, ec.DenyStatus, ec.DenyReason)
		}
		t.Logf("exploit %q -> 403 blocked (fuel=%d)", tc.name, res.FuelUsed)
	}

	negatives := []struct {
		name   string
		method string
		path   string
		query  string
		body   string
	}{
		{"view wiki page", "GET", "/pages/viewpage.action", "pageId=12345", ""},
		{"setup-guide lookalike prefix", "GET", "/setup-guide/getting-started", "", ""},
		{"normal server-info", "GET", "/server-info.action", "", ""},
		{"create content JSON", "POST", "/rest/api/content", "", `{"type":"page","title":"Q4 Roadmap"}`},
		{"normal form submit", "POST", "/dologin.action", "", "os_username=alice&os_password=secret"},
		{"4KB benign body", "POST", "/rest/api/content", "", `{"body":"` + strings.Repeat("x", 4080) + `"}`},
	}
	for _, tc := range negatives {
		qv, _ := url.ParseQuery(tc.query)
		ec := &ExecContext{
			Method:   tc.method,
			RawPath:  tc.path,
			NormPath: CanonicalPath(tc.path),
			RawQuery: tc.query,
			Query:    qv,
			ReqBody:  []byte(tc.body),
		}
		res, err := cs.Eval(ctx, HookRequest, ec)
		if err != nil || ec.Denied || res.ReturnCode != 0 {
			t.Fatalf("legitimate %q should pass: err=%v denied=%v rc=%d", tc.name, err, ec.Denied, res.ReturnCode)
		}
	}
}
