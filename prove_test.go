package seal

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type proveFixtureSpec struct {
	Description    string            `json:"description"`
	Template       string            `json:"template"`
	Params         TemplateParams    `json:"params"`
	Wasm           string            `json:"wasm"`
	Routes         []RouteRule       `json:"routes"`
	JWTSecret      string            `json:"jwt_secret"`
	Expect         string            `json:"expect"`
	ExpectFailures map[string]string `json:"expect_failures"`
}

func loadProveFixture(t *testing.T, dir string) (*Bundle, *ProveCases, ProveOptions, proveFixtureSpec) {
	t.Helper()
	var spec proveFixtureSpec
	raw, err := os.ReadFile(filepath.Join(dir, "seal.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	var b *Bundle
	switch {
	case spec.Template != "":
		b, _, err = BuildTemplateBundle(TemplateBuildOptions{Template: spec.Template, Params: spec.Params, ID: "seal-" + filepath.Base(dir), FindingID: "F-FIXTURE", Routes: spec.Routes})
	case spec.Wasm == "demo_idor":
		b, _, err = BuildBundle(Manifest{ID: "seal-" + filepath.Base(dir), Mode: "shadow", Routes: spec.Routes}, demoIDORWasm(t), "", nil)
	default:
		t.Fatalf("fixture %s: no template or wasm", dir)
	}
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	craw, err := os.ReadFile(filepath.Join(dir, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	pc, err := ParseProveCases(craw)
	if err != nil {
		t.Fatalf("cases: %v", err)
	}
	return b, pc, ProveOptions{JWTSecret: []byte(spec.JWTSecret)}, spec
}

// TestProveFixtures runs every testdata/prove fixture: the defect reproductions must FAIL with
// the expected reasons, the fixed/healthy ones must pass every case and every variant.
func TestProveFixtures(t *testing.T) {
	dirs, _ := filepath.Glob(filepath.Join("testdata", "prove", "*", "seal.json"))
	if len(dirs) < 10 {
		t.Fatalf("expected the prove fixtures, found %d", len(dirs))
	}
	for _, sj := range dirs {
		dir := filepath.Dir(sj)
		t.Run(filepath.Base(dir), func(t *testing.T) {
			b, pc, opts, spec := loadProveFixture(t, dir)
			res, err := Prove(context.Background(), b, pc, opts)
			if err != nil {
				t.Fatalf("Prove: %v", err)
			}
			failed := map[string]string{}
			for _, f := range res.Failures {
				failed[f.ID] = f.Reason
			}
			switch spec.Expect {
			case "pass":
				if !res.OK {
					t.Fatalf("expected pass, %d failures: %+v", len(res.Failures), res.Failures)
				}
				if !res.Receipt.ExploitBlocked || res.Receipt.BypassesBlocked != res.Receipt.BypassAttempts ||
					res.Receipt.NegativesPassed != res.Receipt.NegativesTotal {
					t.Fatalf("receipt inconsistent with pass: %+v", res.Receipt)
				}
			case "fail":
				if res.OK {
					t.Fatalf("expected the proof to FAIL, it passed: %+v", res.Summary)
				}
				for id, want := range spec.ExpectFailures {
					got, ok := failed[id]
					if !ok {
						t.Errorf("case %s should have failed; failures: %+v", id, res.Failures)
						continue
					}
					if !strings.Contains(got, want) {
						t.Errorf("case %s failed for %q, want reason containing %q", id, got, want)
					}
				}
			default:
				t.Fatalf("bad expect %q", spec.Expect)
			}
			t.Logf("%s: ok=%v summary=%v receipt=%+v", filepath.Base(dir), res.OK, res.Summary, res.Receipt)
		})
	}
}

func TestProveTranscriptDeterministicAndRedacted(t *testing.T) {
	b, pc, opts, _ := loadProveFixture(t, filepath.Join("testdata", "prove", "defect1-array-response-fixed"))
	r1, err := Prove(context.Background(), b, pc, opts)
	if err != nil {
		t.Fatal(err)
	}
	r2, _ := Prove(context.Background(), b, pc, opts)
	if r1.TranscriptSHA256 != r2.TranscriptSHA256 || r1.Receipt != r2.Receipt {
		t.Fatalf("not deterministic: %s vs %s", r1.TranscriptSHA256, r2.TranscriptSHA256)
	}
	if r1.Receipt.TranscriptSHA256 != sha256Hex(r1.TranscriptJSON) {
		t.Fatal("receipt does not bind the transcript")
	}
	tj := string(r1.TranscriptJSON)
	for _, secret := range []string{"$2b$12$", "Bearer ", "eyJ"} {
		if strings.Contains(tj, secret) {
			t.Fatalf("transcript leaks recorded content %q", secret)
		}
	}
	if r1.Transcript.WasmSHA256 != b.Manifest.WasmSHA256 || r1.Transcript.Mode != "enforce" {
		t.Fatalf("transcript binding: %+v", r1.Transcript)
	}
	// Generated variants and recorded cases are both present, with provenance.
	var gen, rec int
	for _, c := range r1.Transcript.Cases {
		if strings.HasPrefix(c.Origin, "generated:") {
			gen++
			if c.Parent == "" || c.Kind != ProveKindVariant {
				t.Fatalf("variant without provenance: %+v", c)
			}
		} else {
			rec++
		}
	}
	if gen < 10 || rec != len(pc.Cases) {
		t.Fatalf("generated=%d recorded=%d", gen, rec)
	}
	if r1.Receipt.BypassRounds != 1 || r1.Receipt.BypassAttempts != gen+r1.Summary[ProveKindRouteSibling].Total {
		t.Fatalf("receipt counts: %+v summary %+v", r1.Receipt, r1.Summary)
	}
}

func TestProveCaseValidation(t *testing.T) {
	good := `{"id":"e","kind":"exploit","request":{"method":"GET","path":"/x"},"response":{"status":200,"body":"{}"}}`
	bad := map[string]string{
		"format":      `{"format":"v0","cases":[` + good + `]}`,
		"no exploit":  `{"format":"murk.seal.prove/v1","cases":[{"id":"b","kind":"benign","request":{"path":"/x"},"response":{"status":200}}]}`,
		"dup id":      `{"format":"murk.seal.prove/v1","cases":[` + good + `,` + good + `]}`,
		"bad kind":    `{"format":"murk.seal.prove/v1","cases":[{"id":"e","kind":"attack","request":{"path":"/x"},"response":{"status":200}}]}`,
		"no status":   `{"format":"murk.seal.prove/v1","cases":[{"id":"e","kind":"exploit","request":{"path":"/x"},"response":{}}]}`,
		"rel path":    `{"format":"murk.seal.prove/v1","cases":[{"id":"e","kind":"exploit","request":{"path":"x"},"response":{"status":200}}]}`,
		"both bodies": `{"format":"murk.seal.prove/v1","cases":[{"id":"e","kind":"exploit","request":{"path":"/x","body":"a","body_b64":"YQ=="},"response":{"status":200}}]}`,
		"bad harm":    `{"format":"murk.seal.prove/v1","cases":[{"id":"e","kind":"exploit","harm":"both","request":{"path":"/x"},"response":{"status":200}}]}`,
		"unknown key": `{"format":"murk.seal.prove/v1","cases":[` + good + `],"extra":1}`,
		"tilde id":    `{"format":"murk.seal.prove/v1","cases":[{"id":"e~1","kind":"exploit","request":{"path":"/x"},"response":{"status":200}}]}`,
	}
	for name, raw := range bad {
		if _, err := ParseProveCases([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	pc, err := ParseProveCases([]byte(`{"format":"murk.seal.prove/v1","cases":[` + good + `]}`))
	if err != nil || pc.Cases[0].Request.Method != "GET" {
		t.Fatalf("good: %v", err)
	}
	// Headers accept a string or a list.
	var h ProveHeaders
	if err := json.Unmarshal([]byte(`{"A":"1","B":["2","3"]}`), &h); err != nil || len(h["B"]) != 2 || h["A"][0] != "1" {
		t.Fatalf("headers: %v %v", h, err)
	}
}

func TestProveForbiddenDetection(t *testing.T) {
	cases := []struct {
		body, ctype string
		names       []string
		want        []string
	}{
		{`{"a":{"b":[{"password_hash":"x"}]}}`, "application/json", []string{"password_hash"}, []string{"password_hash"}},
		{`[{"id":1},{"PASSWORD_HASH":"x"}]`, "application/json", []string{"password_hash"}, nil}, // JSON keys are exact
		{`{"\u0072ole":"admin"}`, "application/json", []string{"role"}, []string{"role"}},
		{`{"name":"role"}`, "application/json", []string{"role"}, nil}, // values are not keys
		{"name=a&user%5Brole%5D=admin", "application/x-www-form-urlencoded", []string{"role"}, []string{"role"}},
		{"name=a&bio=role", "application/x-www-form-urlencoded", []string{"role"}, nil},
		{`"a&role=admin"`, "application/x-www-form-urlencoded", []string{"role"}, []string{"role"}},
		{"id,Password_Hash\n1,x", "text/csv", []string{"password_hash"}, []string{"password_hash"}},
		{"", "application/json", []string{"role"}, nil},
	}
	for _, c := range cases {
		got := findForbidden([]byte(c.body), c.ctype, c.names)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%q: got %v want %v", c.body, got, c.want)
		}
	}
	if got := forbiddenNames([]string{"user.roles.[*].name", "password_hash", "password_hash"}); strings.Join(got, ",") != "name,password_hash" {
		t.Fatalf("forbiddenNames: %v", got)
	}
}

func TestProveMutationFamilies(t *testing.T) {
	names := func(c ProveCase) []string {
		var out []string
		for _, v := range generateVariants(c) {
			out = append(out, strings.TrimPrefix(v.origin, "generated:"))
		}
		sort.Strings(out)
		return out
	}
	has := func(list []string, prefix string) bool {
		for _, n := range list {
			if strings.HasPrefix(n, prefix) {
				return true
			}
		}
		return false
	}
	pii := ProveCase{ID: "e", Kind: ProveKindExploit, Request: ProveRequest{Method: "GET", Path: "/api/users/u_2"}, Response: ProveResponse{Status: 200}}
	for _, want := range []string{"path-dot-segment", "path-encoded-dotdot", "path-double-encoded-dotdot", "path-trailing-slash",
		"path-double-slash", "path-inner-double-slash", "path-backslash", "path-percent-encoded-letter", "path-upper-case",
		"path-matrix-param", "path-sibling-id", "query-noise"} {
		if !has(names(pii), want) {
			t.Errorf("GET exploit lacks %s: %v", want, names(pii))
		}
	}
	ma := ProveCase{ID: "e", Kind: ProveKindExploit, Request: ProveRequest{Method: "PATCH", Path: "/api/profile", Body: `{"name":"a","role":"admin"}`,
		Headers: ProveHeaders{"Content-Type": {"application/json"}}}, Response: ProveResponse{Status: 200}, Forbidden: ProveForbidden{Request: []string{"role"}}}
	mv := names(ma)
	for _, want := range []string{"json-dup-key-decoy-first:role", "json-dup-key-decoy-last:role", "json-unicode-escaped-key:role",
		"content-type-text-plain", "content-type-absent", "content-type-form"} {
		if !has(mv, want) {
			t.Errorf("mass-assignment exploit lacks %s: %v", want, mv)
		}
	}
	for _, v := range generateVariants(ma) {
		switch strings.TrimPrefix(v.origin, "generated:") {
		case "json-dup-key-decoy-first:role":
			if v.Request.Body != `{"name":"a","role":"murk-decoy","role":"admin"}` {
				t.Errorf("dup-first body %s", v.Request.Body)
			}
		case "json-dup-key-decoy-last:role":
			if v.Request.Body != `{"name":"a","role":"admin","role":"murk-decoy"}` {
				t.Errorf("dup-last body %s", v.Request.Body)
			}
		case "json-unicode-escaped-key:role":
			if v.Request.Body != `{"name":"a","\u0072ole":"admin"}` {
				t.Errorf("escaped body %q", v.Request.Body)
			}
		case "content-type-form":
			if v.Request.Body != "name=a&role=admin" {
				t.Errorf("form body %s", v.Request.Body)
			}
		}
	}
	ssrf := ProveCase{ID: "e", Kind: ProveKindExploit, Request: ProveRequest{Method: "POST", Path: "/hooks?cb=http://10.0.0.5:8080/x",
		Body: `{"cfg":{"webhook_url":"http://127.0.0.1:9000/admin"}}`}, Response: ProveResponse{Status: 200}}
	sv := names(ssrf)
	for _, want := range []string{"ssrf-json:webhook_url:decimal-ip", "ssrf-json:webhook_url:aws-imds-ipv6", "ssrf-json:webhook_url:gopher-scheme",
		"ssrf-json-dup-key:webhook_url", "ssrf-query:cb:hex-ip", "ssrf-query-dup-param:cb"} {
		if !has(sv, want) {
			t.Errorf("SSRF exploit lacks %s: %v", want, sv)
		}
	}
	for _, v := range generateVariants(ssrf) {
		if v.origin == "generated:ssrf-json:webhook_url:decimal-ip" && v.Request.Body != `{"cfg":{"webhook_url":"http://2130706433:9000/admin"}}` {
			t.Errorf("ssrf decimal body %s", v.Request.Body)
		}
	}
	hdr := ProveCase{ID: "e", Kind: ProveKindExploit, Request: ProveRequest{Method: "GET", Path: "/", Headers: ProveHeaders{"X-Middleware-Subrequest": {"m"}, "Accept": {"*/*"}}}, Response: ProveResponse{Status: 200}}
	if hv := names(hdr); !has(hv, "header-underscore:x-middleware-subrequest") || has(hv, "header-underscore:accept") {
		t.Errorf("header variants: %v", hv)
	}
	// Bounded and unique.
	if len(generateVariants(ssrf)) > proveMaxVariants {
		t.Fatal("variant cap exceeded")
	}
	no := false
	ma.Mutate = &no
	if n := len(expandCases([]ProveCase{ma}, false)); n != 1 {
		t.Fatalf("mutate=false still generated variants: %d", n)
	}
}

func TestProveNeverTouchesTheNetwork(t *testing.T) {
	// The proof proxy's upstream host does not resolve; every case still completes because the
	// stub transport answers in-process.
	b, pc, opts, _ := loadProveFixture(t, filepath.Join("testdata", "prove", "mass-assignment-owner-control"))
	res, err := Prove(context.Background(), b, pc, opts)
	if err != nil || !res.OK {
		t.Fatalf("ok=%v err=%v failures=%+v", res != nil && res.OK, err, res.Failures)
	}
	for _, c := range res.Transcript.Cases {
		if c.Kind == ProveKindBenign && !c.ReachedUpstream {
			t.Fatalf("benign case did not reach the stub upstream: %+v", c)
		}
	}
}
