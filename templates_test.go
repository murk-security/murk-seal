package seal

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Golden hashes of the published template set (templates/manifest.json). A change here means
// every previously generated template bundle stops re-deriving: bump the template version.
var goldenTemplateWasm = map[string]string{
	"strip_response_fields": "964db42766b22d7ecfe91b53d95767ef20711812712dc225e2cd95593de41c7c",
	"strip_request_fields":  "5c55697e5e5dab36c26b62456039b1dc2464243a7830e2cc03b2bf31177a12cc",
	"block_ssrf_url":        "703cc2ca59f635225392c655c3407ed7e115899813d18c3f539ae29397e3426b",
	"block_route":           "616c8a6ab9873a7cf47757673f4aaad32365422a51646c05cec4619751954ae1",
	"block_header":          "1868955d54a371047df585a3cbfa36f9fe32152ac1842ff3f98f11702fc82b77",
}

// goldenPatched pins template+parameters -> Wasm (determinism of `template build`).
var goldenPatched = []struct {
	name   string
	params TemplateParams
	sha    string
}{
	{"strip_response_fields", TemplateParams{Fields: []string{"password_hash", "[*].password_hash"}}, "90c2070b00c012d2c03df8e27a9e0a266336a9a028629297a0419f8eb3d68073"},
	{"strip_request_fields", TemplateParams{Fields: []string{"role", "is_admin"}}, "cf50d63d645f9bcd8c4e75cdeb0ceb56bb5bc1d5c3c69be00a149f5e38d37962"},
	{"block_ssrf_url", TemplateParams{Locators: []string{"json:webhook_url", "query:url"}}, "ad93474081c6bbce4ed539ea6f3403b2b6518f9a60a3220b562b20846d1dcc4d"},
	{"block_route", TemplateParams{Paths: []string{"/.git", "/.env"}}, "03b93d4655bdbd3f4dd008bb7a782b654ea10a814a75210891ff52388bf2865c"},
	{"block_header", TemplateParams{Headers: []string{"x-middleware-subrequest"}}, "55defa638271413c09c914e7c74e389d6bca23d9f4db0f5b3a3d1ffe0bbd4d99"},
}

func TestTemplateGoldenHashes(t *testing.T) {
	m, err := LoadTemplateManifest()
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	if len(m.Templates) != len(goldenTemplateWasm) {
		t.Fatalf("template count %d", len(m.Templates))
	}
	for _, ti := range m.Templates {
		if goldenTemplateWasm[ti.Name] != ti.WasmSHA256 {
			t.Errorf("%s: manifest wasm %s, golden %s", ti.Name, ti.WasmSHA256, goldenTemplateWasm[ti.Name])
		}
		wasm, _, err := templateWasm(ti.Name)
		if err != nil || sha256Hex(wasm) != goldenTemplateWasm[ti.Name] {
			t.Errorf("%s: embedded wasm drifted (%v)", ti.Name, err)
		}
		if _, err := findParamRegion(wasm); err != nil {
			t.Errorf("%s: %v", ti.Name, err)
		}
	}
	for _, g := range goldenPatched {
		w1, _, _, err := PatchTemplate(g.name, g.params)
		if err != nil {
			t.Fatalf("%s: %v", g.name, err)
		}
		w2, _, _, _ := PatchTemplate(g.name, g.params)
		if sha256Hex(w1) != sha256Hex(w2) {
			t.Fatalf("%s: patch not deterministic", g.name)
		}
		if sha256Hex(w1) != g.sha {
			t.Errorf("%s: patched wasm %s, golden %s", g.name, sha256Hex(w1), g.sha)
		}
		if sha256Hex(w1) == goldenTemplateWasm[g.name] {
			t.Errorf("%s: patch did not change the module", g.name)
		}
	}
}

// TestTemplatesReproduceFromSource rebuilds every template with the pinned toolchain and
// checks it reproduces the committed Wasm byte-for-byte (skipped without rustc 1.76.0).
func TestTemplatesReproduceFromSource(t *testing.T) {
	out, err := exec.Command("rustc", "--version").Output()
	if err != nil || !strings.HasPrefix(string(out), "rustc "+TemplateRustcVersion+" ") {
		t.Skipf("needs rustc %s (have %q)", TemplateRustcVersion, strings.TrimSpace(string(out)))
	}
	_, rebuilt, err := RebuildTemplates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rebuilt {
		if !r.Match {
			t.Errorf("%s does not reproduce: rebuilt %s", r.Info.Name, r.Info.WasmSHA256)
		}
	}
}

func TestTemplateParamValidation(t *testing.T) {
	long := strings.Repeat("a", 256)
	many := make([]string, 33)
	for i := range many {
		many[i] = "f" + strings.Repeat("x", i)
	}
	big := make([]string, 0, 30)
	for i := 0; i < 30; i++ {
		big = append(big, strings.Repeat(string(rune('a'+i%26)), 40)+string(rune('A'+i)))
	}
	bad := []struct {
		name string
		tmpl string
		p    TemplateParams
	}{
		{"unknown template", "nope", TemplateParams{Fields: []string{"a"}}},
		{"no params", "strip_request_fields", TemplateParams{}},
		{"wrong kind", "strip_request_fields", TemplateParams{Paths: []string{"/x"}}},
		{"extra kind", "strip_request_fields", TemplateParams{Fields: []string{"a"}, Headers: []string{"x"}}},
		{"too many", "strip_request_fields", TemplateParams{Fields: many}},
		{"entry > 255 bytes", "strip_request_fields", TemplateParams{Fields: []string{long}}},
		{"blob > 1 KiB", "strip_request_fields", TemplateParams{Fields: big}},
		{"space", "strip_request_fields", TemplateParams{Fields: []string{"a b"}}},
		{"non-ascii", "strip_request_fields", TemplateParams{Fields: []string{"rôle"}}},
		{"empty segment", "strip_request_fields", TemplateParams{Fields: []string{"a..b"}}},
		{"numeric segment", "strip_request_fields", TemplateParams{Fields: []string{"items.0.role"}}},
		{"ends in [*]", "strip_response_fields", TemplateParams{Fields: []string{"items.[*]"}}},
		{"duplicate", "strip_request_fields", TemplateParams{Fields: []string{"role", "role"}}},
		{"bad locator", "block_ssrf_url", TemplateParams{Locators: []string{"cookie:url"}}},
		{"locator no name", "block_ssrf_url", TemplateParams{Locators: []string{"query:"}}},
		{"root path", "block_route", TemplateParams{Paths: []string{"/"}}},
		{"relative path", "block_route", TemplateParams{Paths: []string{".git"}}},
		{"essential header", "block_header", TemplateParams{Headers: []string{"Host"}}},
		{"bad header", "block_header", TemplateParams{Headers: []string{"x:y"}}},
	}
	for _, c := range bad {
		if _, _, err := EncodeTemplateParams(c.tmpl, c.p); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
	// Normalisation is visible in the canonical JSON.
	cj, _, err := EncodeTemplateParams("block_route", TemplateParams{Paths: []string{"/.GIT/", "/a//b/../c"}})
	if err != nil || cj != `{"paths":["/.git","/a/c"]}` {
		t.Fatalf("paths canonical: %s %v", cj, err)
	}
	cj, _, err = EncodeTemplateParams("block_header", TemplateParams{Headers: []string{"X-Middleware-Subrequest"}})
	if err != nil || cj != `{"headers":["x-middleware-subrequest"]}` {
		t.Fatalf("headers canonical: %s %v", cj, err)
	}
}

func TestTemplateVerifyRoundTripAndTamper(t *testing.T) {
	b, _, err := BuildTemplateBundle(TemplateBuildOptions{
		Template: "strip_response_fields", Params: TemplateParams{Fields: []string{"[*].password_hash"}},
		ID: "seal-F-1", FindingID: "F-1", Routes: []RouteRule{{Methods: []string{"GET"}, PathPrefix: "/api/users", Match: RouteMatchSegment}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if b.Manifest.Mode != "shadow" || b.Signature != nil || b.Manifest.Tier != 2 || b.Manifest.Limits.MaxFuel != TemplateMaxFuel {
		t.Fatalf("unexpected manifest %+v", b.Manifest)
	}
	rep, err := VerifyTemplateBundle(b)
	if err != nil || !rep.OK || rep.Template != "strip_response_fields" || rep.Params.Fields[0] != "[*].password_hash" {
		t.Fatalf("verify: %+v %v", rep, err)
	}
	// Signing does not affect template verification.
	_, priv, _ := GenerateKeypair()
	signed := *b
	_ = SignBundle(&signed, priv)
	if _, err := VerifyTemplateBundle(&signed); err != nil {
		t.Fatalf("signed: %v", err)
	}

	tamper := func(name string, f func(c *Bundle)) {
		t.Helper()
		raw, _ := json.Marshal(b)
		var c Bundle
		_ = json.Unmarshal(raw, &c)
		f(&c)
		if _, err := VerifyTemplateBundle(&c); err == nil {
			t.Errorf("tamper %q not detected", name)
		}
	}
	reseal := func(c *Bundle) { c.Manifest.SourceSHA256 = sha256Hex([]byte(c.Source)) }
	tamper("params header", func(c *Bundle) {
		c.Source = strings.Replace(c.Source, `"[*].password_hash"`, `"[*].email"`, 1)
		reseal(c)
	})
	tamper("template body", func(c *Bundle) {
		c.Source = strings.Replace(c.Source, "strip_key(PHASE_RESP, p.get(i));", "", 1)
		reseal(c)
	})
	tamper("source without reseal", func(c *Bundle) { c.Source += " " })
	tamper("wasm bytes", func(c *Bundle) {
		w, _ := base64.StdEncoding.DecodeString(c.WasmB64)
		w[len(w)-1] ^= 1
		c.WasmB64 = base64.StdEncoding.EncodeToString(w)
		c.Manifest.WasmSHA256 = sha256Hex(w)
	})
	tamper("manifest wasm sha", func(c *Bundle) { c.Manifest.WasmSHA256 = strings.Repeat("0", 64) })
	tamper("template version", func(c *Bundle) {
		c.Source = strings.Replace(c.Source, "// template_version: 1", "// template_version: 2", 1)
		reseal(c)
	})
	tamper("non-template bundle", func(c *Bundle) { c.Source = "fn main() {}"; reseal(c) })

	// Routes are required.
	if _, _, err := BuildTemplateBundle(TemplateBuildOptions{Template: "block_header", Params: TemplateParams{Headers: []string{"x-a"}}, ID: "s"}); err == nil {
		t.Fatal("route-less template bundle accepted")
	}
}

// ── Behaviour through the real proxy ─────────────────────────────────────────────────────

type tmplRig struct {
	t       *testing.T
	p       *Proxy
	resp    map[string]func(w http.ResponseWriter)
	upBody  []byte
	upCount int
}

func newTmplRig(t *testing.T) *tmplRig {
	rig := &tmplRig{t: t, resp: map[string]func(http.ResponseWriter){}}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rig.upCount++
		rig.upBody = nil
		if r.Body != nil {
			rig.upBody, _ = io.ReadAll(r.Body)
		}
		if f, ok := rig.resp[r.URL.Path]; ok {
			f(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	up, _ := url.Parse("http://target.internal")
	p, err := NewProxy(context.Background(), ProxyConfig{Upstream: up, AllowUnsignedDev: true, Transport: handlerRoundTripper{h: h}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close(context.Background()) })
	rig.p = p
	return rig
}

func (rig *tmplRig) load(name string, params TemplateParams, routes ...RouteRule) {
	rig.t.Helper()
	b, _, err := BuildTemplateBundle(TemplateBuildOptions{Template: name, Params: params, ID: "seal-" + name, Routes: routes})
	if err != nil {
		rig.t.Fatal(err)
	}
	b.Manifest.Mode = "enforce"
	if err := rig.p.LoadBundle(context.Background(), b); err != nil {
		rig.t.Fatal(err)
	}
}

func (rig *tmplRig) do(method, target, ctype, body string, hdr ...string) *httptest.ResponseRecorder {
	var br io.Reader
	if body != "" {
		br = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, "http://proxy.internal"+target, br)
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	rig.p.ServeHTTP(w, r)
	return w
}

func segRoute(method, prefix string) RouteRule {
	var m []string
	if method != "" {
		m = []string{method}
	}
	return RouteRule{Methods: m, PathPrefix: prefix, Match: RouteMatchSegment}
}

func TestTemplateStripResponseFields(t *testing.T) {
	rig := newTmplRig(t)
	rig.load("strip_response_fields", TemplateParams{Fields: []string{"password_hash", "[*].password_hash"}}, segRoute("GET", "/api/users"))
	set := func(path, ctype, body string) {
		rig.resp[path] = func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", ctype)
			_, _ = io.WriteString(w, body)
		}
	}
	set("/api/users/u_2", "application/json", `{"id":"u_2","password_hash":"$2b$x","password_hash":"$dup"}`)
	set("/api/users", "application/json", `[{"id":"u_1","password_hash":"a"},{"id":"u_2","password_hash":"b"}]`)
	set("/api/users/u_3", "application/json", `{"id":"u_3","name":"c"}`)
	set("/api/users/u_2.csv", "text/csv", "id,Password_Hash\nu_2,$2b$x\n")
	set("/api/users/u_2.txt", "text/plain", "id=u_2")

	w := rig.do("GET", "/api/users/u_2", "", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "password_hash") || w.Header().Get(HeaderMutated) == "" {
		t.Fatalf("object: %d %s %v", w.Code, w.Body.String(), w.Header())
	}
	w = rig.do("GET", "/api/users", "", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "password_hash") || !strings.Contains(w.Body.String(), "u_1") {
		t.Fatalf("array: %d %s", w.Code, w.Body.String())
	}
	w = rig.do("GET", "/api/users/u_3", "", "")
	if w.Code != 200 || w.Body.String() != `{"id":"u_3","name":"c"}` || w.Header().Get(HeaderMutated) != "" {
		t.Fatalf("clean response must pass byte-identical: %d %q %v", w.Code, w.Body.String(), w.Header())
	}
	w = rig.do("GET", "/api/users/u_2.csv", "", "")
	if w.Code != 502 || w.Header().Get(HeaderSeal) != "seal-strip_response_fields" || strings.Contains(w.Body.String(), "$2b$") {
		t.Fatalf("non-JSON leak must be denied: %d %s", w.Code, w.Body.String())
	}
	if w := rig.do("GET", "/api/users/u_2.txt", "", ""); w.Code != 200 || w.Body.String() != "id=u_2" {
		t.Fatalf("non-JSON clean: %d %s", w.Code, w.Body.String())
	}
}

func TestTemplateStripRequestFields(t *testing.T) {
	rig := newTmplRig(t)
	rig.load("strip_request_fields", TemplateParams{Fields: []string{"role", "is_admin"}}, segRoute("PATCH", "/api/profile"))
	cases := []struct {
		name, ctype, body string
		status            int
		upstreamHas       string // must not appear upstream when status==200
	}{
		{"json", "application/json", `{"name":"a","role":"admin"}`, 200, "role"},
		{"json dup key", "application/json", `{"name":"a","role":"user","role":"admin"}`, 200, "role"},
		{"json unicode key", "application/json", `{"name":"a","\u0072ole":"admin"}`, 200, "admin"},
		{"json as text/plain", "text/plain", `{"name":"a","role":"admin"}`, 200, "role"},
		{"json no content-type", "", `{"name":"a","is_admin":true}`, 200, "is_admin"},
		{"form", "application/x-www-form-urlencoded", "name=a&role=admin", 403, ""},
		{"form case", "application/x-www-form-urlencoded", "name=a&ROLE=admin", 403, ""},
		{"form bracket", "application/x-www-form-urlencoded", "user%5Brole%5D=admin", 403, ""},
		{"form dot", "application/x-www-form-urlencoded", "user.is_admin=1", 403, ""},
		{"form semicolon", "application/x-www-form-urlencoded", "name=a;role=admin", 403, ""},
		{"form that is also a JSON string", "application/x-www-form-urlencoded", `"a&role=admin"`, 403, ""},
		{"multipart", "multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"role\"\r\n\r\nadmin\r\n--x--", 403, ""},
		{"xml", "application/xml", "<p><role>admin</role></p>", 403, ""},
		{"oversized non-JSON", "text/plain", strings.Repeat("z", 17*1024), 403, ""},
	}
	for _, c := range cases {
		w := rig.do("PATCH", "/api/profile", c.ctype, c.body)
		if w.Code != c.status {
			t.Errorf("%s: status %d want %d (%s)", c.name, w.Code, c.status, w.Body.String())
			continue
		}
		if c.status == 200 && (strings.Contains(string(rig.upBody), c.upstreamHas) || w.Header().Get(HeaderMutated) == "") {
			t.Errorf("%s: upstream got %s (mutated=%q)", c.name, rig.upBody, w.Header().Get(HeaderMutated))
		}
		if c.status != 200 && w.Header().Get(HeaderSeal) == "" {
			t.Errorf("%s: missing marker", c.name)
		}
	}
	// Benign requests pass byte-identical with no marker.
	for _, c := range []struct{ ctype, body string }{
		{"application/json", `{"name":"a","bio":"my role is admin"}`},
		{"application/x-www-form-urlencoded", "name=a&bio=my+role+is+admin"},
		{"", ""},
	} {
		n := rig.upCount
		w := rig.do("PATCH", "/api/profile", c.ctype, c.body)
		if w.Code != 200 || rig.upCount != n+1 || string(rig.upBody) != c.body || w.Header().Get(HeaderMutated) != "" || w.Header().Get(HeaderSeal) != "" {
			t.Errorf("benign %q: %d upstream=%q hdr=%v", c.body, w.Code, rig.upBody, w.Header())
		}
	}
}

func TestTemplateBlockSSRFURL(t *testing.T) {
	rig := newTmplRig(t)
	rig.load("block_ssrf_url", TemplateParams{Locators: []string{"json:webhook_url", "json:hooks.[*].url", "query:url", "form:callback", "header:x-target"}}, segRoute("POST", "/api/webhooks"))
	blocked := []struct{ target, ctype, body string }{
		{"/api/webhooks/test", "application/json", `{"webhook_url":"http://127.0.0.1:8080/admin"}`},
		{"/api/webhooks/test", "application/json", `{"webhook_url":"http://2130706433/"}`},
		{"/api/webhooks/test", "application/json", `{"webhook_url":"http://0x7f000001/"}`},
		{"/api/webhooks/test", "application/json", `{"webhook_url":"http://127.1/"}`},
		{"/api/webhooks/test", "application/json", `{"webhook_url":"http://[::ffff:169.254.169.254]/"}`},
		{"/api/webhooks/test", "application/json", `{"webhook_url":"http://169.254.169.254/latest/meta-data/"}`},
		{"/api/webhooks/test", "application/json", `{"webhook_url":"http://metadata.google.internal/"}`},
		{"/api/webhooks/test", "application/json", `{"webhook_url":"http://127.0.0.1.nip.io/"}`},
		{"/api/webhooks/test", "application/json", `{"webhook_url":"http://good.example@127.0.0.1/"}`},
		{"/api/webhooks/test", "application/json", `{"webhook_url":"file:///etc/passwd"}`},
		{"/api/webhooks/test", "application/json", `{"webhook_url":"https://ok.example/","webhook_url":"http://localhost/"}`},
		{"/api/webhooks/test", "application/json", `{"\u0077ebhook_url":"http://10.0.0.1/"}`},
		{"/api/webhooks/test", "application/json", `{"hooks":[{"url":"https://ok.example/"},{"url":"http://192.168.1.1/"}]}`},
		{"/api/webhooks/test", "application/x-www-form-urlencoded", "webhook_url=http%3A%2F%2F127.0.0.1%2F"},
		{"/api/webhooks/test?url=https://ok.example/&url=http%3A%2F%2F127.0.0.1", "", ""},
		{"/api/webhooks/test?URL=http://[::1]/", "", ""},
		{"/api/webhooks/test", "application/x-www-form-urlencoded", "a=1&callback=gopher%3A%2F%2F127.0.0.1%3A6379%2F_INFO"},
	}
	for _, c := range blocked {
		n := rig.upCount
		w := rig.do("POST", c.target, c.ctype, c.body)
		if w.Code != 403 || w.Header().Get(HeaderSeal) != "seal-block_ssrf_url" || rig.upCount != n {
			t.Errorf("not blocked before upstream: %s %s -> %d", c.target, c.body, w.Code)
		}
	}
	if w := rig.do("POST", "/api/webhooks/test", "", "", "X-Target", "http://169.254.169.254/"); w.Code != 403 {
		t.Errorf("header locator: %d", w.Code)
	}
	for _, c := range []struct{ target, ctype, body string }{
		{"/api/webhooks/test", "application/json", `{"webhook_url":"https://hooks.example.com/x"}`},
		{"/api/webhooks/test", "application/json", `{"webhook_url":""}`},
		{"/api/webhooks/test", "application/json", `{"name":"no url here"}`},
		{"/api/webhooks/test?url=https%3A%2F%2Fhooks.example.com%2F", "", ""},
		{"/api/webhooks/test", "application/x-www-form-urlencoded", "callback=https%3A%2F%2Fhooks.example.com%2F"},
	} {
		if w := rig.do("POST", c.target, c.ctype, c.body); w.Code != 200 || w.Header().Get(HeaderSeal) != "" {
			t.Errorf("benign blocked: %s %s -> %d", c.target, c.body, w.Code)
		}
	}
}

func TestTemplateBlockRouteAndHeader(t *testing.T) {
	rig := newTmplRig(t)
	rig.load("block_route", TemplateParams{Paths: []string{"/.git", "/actuator/env"}}, segRoute("", "/"))
	for _, p := range []string{"/.git", "/.git/config", "/.GIT/config", "/%2egit/config", "/x/../.git/HEAD", "/.git;foo/config",
		"/x/..;/.git/config", "//.git//config", "/actuator/env", "/Actuator/Env/x"} {
		if w := rig.do("GET", p, "", ""); w.Code != 403 || w.Header().Get(HeaderSeal) != "seal-block_route" {
			t.Errorf("route %s not blocked: %d", p, w.Code)
		}
	}
	for _, p := range []string{"/", "/gitlab", "/.github/x", "/api/.gitx", "/actuator", "/actuator/health", "/actuator/envx"} {
		if w := rig.do("GET", p, "", ""); w.Code != 200 {
			t.Errorf("route %s wrongly blocked: %d", p, w.Code)
		}
	}

	rig2 := newTmplRig(t)
	rig2.load("block_header", TemplateParams{Headers: []string{"x-middleware-subrequest"}}, segRoute("", "/"))
	for _, h := range []string{"x-middleware-subrequest", "X-Middleware-Subrequest", "x_middleware_subrequest"} {
		if w := rig2.do("GET", "/admin", "", "", h, "middleware:middleware"); w.Code != 403 || w.Header().Get(HeaderSeal) != "seal-block_header" {
			t.Errorf("header %s not blocked: %d", h, w.Code)
		}
	}
	if w := rig2.do("GET", "/admin", "", "", "X-Middleware-Prefetch", "1"); w.Code != 200 {
		t.Errorf("benign header blocked: %d", w.Code)
	}
}

// TestTemplateUnparameterisedFailsClosed: the raw embedded template (length 0xFFFFFFFF) and a
// corrupted blob both deny every request instead of guarding nothing.
func TestTemplateUnparameterisedFailsClosed(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"strip_request_fields", "strip_response_fields", "block_ssrf_url", "block_route", "block_header"} {
		raw, _, err := templateWasm(name)
		if err != nil {
			t.Fatal(err)
		}
		corrupt, err := patchParamRegion(raw, []byte{1, 3, 4, 'r', 'o', 'l', 'e'}) // claims 3 entries, has 1
		if err != nil {
			t.Fatal(err)
		}
		for label, wasm := range map[string][]byte{"unpatched": raw, "corrupt": corrupt} {
			rig := newTmplRig(t)
			b, _, err := BuildBundle(Manifest{ID: "s", Mode: "enforce", Routes: []RouteRule{segRoute("", "/")}, Limits: templateLimits()}, wasm, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := rig.p.LoadBundle(ctx, b); err != nil {
				t.Fatal(err)
			}
			rig.resp["/x"] = func(w http.ResponseWriter) { _, _ = io.WriteString(w, `{"a":1}`) }
			w := rig.do("POST", "/x", "application/json", `{"a":1}`)
			if w.Code != 403 || !strings.Contains(w.Body.String(), "parameters invalid") {
				t.Errorf("%s %s: %d %s", name, label, w.Code, w.Body.String())
			}
		}
	}
}

// TestTemplateFuelHeadroom checks that scanning a 16 KiB ordinary non-JSON body for 32 keys
// stays well inside TemplateMaxFuel, and that a pathological body built to maximise matching
// work fails closed (denied) rather than passing.
func TestTemplateFuelHeadroom(t *testing.T) {
	keys := make([]string, 32)
	for i := range keys {
		keys[i] = "field_" + strings.Repeat(string(rune('a'+i%26)), 3) + string(rune('a'+i/26))
	}
	rig := newTmplRig(t)
	rig.load("strip_request_fields", TemplateParams{Fields: keys}, segRoute("POST", "/x"))
	words := "lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor fugiat "
	body := strings.Repeat(words, 16*1024/len(words))
	start := time.Now()
	w := rig.do("POST", "/x", "text/plain", body)
	if w.Code != 200 {
		t.Fatalf("ordinary 16 KiB body: %d %s", w.Code, w.Body.String())
	}
	peak := rig.p.Stats().PeakFuel
	t.Logf("16 KiB text x 32 keys: peak fuel %d / %d, %s", peak, TemplateMaxFuel, time.Since(start))
	if peak > TemplateMaxFuel/4 {
		t.Fatalf("fuel headroom too small: %d", peak)
	}
	adversarial := strings.Repeat("field_aa", 16*1024/8)
	if w := rig.do("POST", "/x", "text/plain", adversarial); w.Code != 403 || w.Header().Get(HeaderSeal) == "" {
		t.Fatalf("pathological body must be denied, got %d", w.Code)
	}
}
