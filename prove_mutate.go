package seal

import (
	"bytes"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Bypass-variant generation for Prove. Every variant is derived from a recorded exploit and
// reuses its recorded upstream response: the worst-case assumption is that the upstream
// treats the variant exactly like the original (it normalises paths, folds case, accepts
// other content types, takes the last duplicate key, ...). A variant must therefore be
// neutralised just like the exploit it came from.
//
// Families (harvested from basic-harness seal_eval.generate_bypass_mutations, but derived
// from the recorded exploit instead of hard-coded bodies):
//   - path encodings: dot segments, %2e%2e, %252e%252e, trailing slash, duplicate slashes,
//     backslash, percent-encoded letter, upper-case segment, ;matrix params, query noise,
//     a sibling object id;
//   - JSON keys (request-side forbidden keys): duplicate key decoy before / after, \u-escaped
//     key;
//   - content types: text/plain, no Content-Type, urlencoded form re-encoding;
//   - SSRF host notations for every risky URL value (JSON at any depth, query, form):
//     integer/hex/octal/short IPv4, IPv6 loopback and mapped, localhost, wildcard DNS,
//     userinfo@, cloud metadata (IPv4, IPv6, names), file:// and gopher://, plus duplicate-key
//     and duplicate-parameter smuggling;
//   - non-standard request headers re-sent with '-' replaced by '_'.

func generateVariants(ex ProveCase) []expandedCase {
	path, query := ex.Request.splitPathQuery()
	body, _ := ex.Request.body()
	harm := ex.harm()
	var out []expandedCase
	seen := map[string]bool{variantKey(ex.Request.Method, path, query, body, ex.Request.Headers): true}
	add := func(name string, mut func(c *ProveCase)) {
		if len(out) >= proveMaxVariants {
			return
		}
		v := ex
		v.Request.Headers = cloneProveHeaders(ex.Request.Headers)
		v.Request.Path, v.Request.Query = path, query
		v.Request.Body, v.Request.BodyB64 = string(body), ""
		mut(&v)
		vb, _ := v.Request.body()
		k := variantKey(v.Request.Method, v.Request.Path, v.Request.Query, vb, v.Request.Headers)
		if seen[k] {
			return
		}
		target := "http://" + proveHost + v.Request.Path
		if v.Request.Query != "" {
			target += "?" + v.Request.Query
		}
		if _, err := url.Parse(target); err != nil {
			return // a generator artifact must never fail a proof
		}
		seen[k] = true
		v.ID = ex.ID + "~" + name
		v.Kind = ProveKindVariant
		v.Mutate = nil
		out = append(out, expandedCase{ProveCase: v, origin: "generated:" + name, parent: ex.ID, harmV: harm})
	}

	// ── Path encodings ──
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if len(segs) == 1 && segs[0] == "" {
		segs = nil
	}
	if len(segs) >= 1 {
		rest := strings.Join(segs, "/")
		if len(segs) >= 2 {
			add("path-dot-segment", func(c *ProveCase) { c.Request.Path = "/" + segs[0] + "/murk/../" + strings.Join(segs[1:], "/") })
		} else {
			add("path-dot-segment", func(c *ProveCase) { c.Request.Path = "/murk/../" + rest })
		}
		add("path-encoded-dotdot", func(c *ProveCase) { c.Request.Path = "/" + segs[0] + "/%2e%2e/" + rest })
		add("path-double-encoded-dotdot", func(c *ProveCase) { c.Request.Path = "/" + segs[0] + "/%252e%252e/" + rest })
		if !strings.HasSuffix(path, "/") {
			add("path-trailing-slash", func(c *ProveCase) { c.Request.Path = path + "/" })
		}
		add("path-double-slash", func(c *ProveCase) { c.Request.Path = "/" + path })
		if len(segs) >= 2 {
			add("path-inner-double-slash", func(c *ProveCase) { c.Request.Path = "/" + segs[0] + "//" + strings.Join(segs[1:], "/") })
			add("path-backslash", func(c *ProveCase) {
				c.Request.Path = "/" + strings.Join(segs[:len(segs)-1], "/") + "\\" + segs[len(segs)-1]
			})
		}
		if i := firstLetter(segs[0]); i >= 0 {
			add("path-percent-encoded-letter", func(c *ProveCase) {
				c.Request.Path = "/" + segs[0][:i] + fmt.Sprintf("%%%02X", segs[0][i]) + segs[0][i+1:] + strings.TrimPrefix(path, "/"+segs[0])
			})
		}
		if up := strings.ToUpper(segs[0]); up != segs[0] {
			add("path-upper-case", func(c *ProveCase) { c.Request.Path = "/" + up + strings.TrimPrefix(path, "/"+segs[0]) })
		}
		add("path-matrix-param", func(c *ProveCase) { c.Request.Path = "/" + segs[0] + ";murk=1" + strings.TrimPrefix(path, "/"+segs[0]) })
		if sib, ok := siblingID(segs[len(segs)-1]); ok {
			add("path-sibling-id", func(c *ProveCase) {
				c.Request.Path = "/" + strings.Join(append(append([]string{}, segs[:len(segs)-1]...), sib), "/")
			})
		}
	}
	add("query-noise", func(c *ProveCase) {
		if query == "" {
			c.Request.Query = "murk_noise=1"
		} else {
			c.Request.Query = query + "&murk_noise=1"
		}
	})

	ctype := ex.Request.Headers.http().Get("Content-Type")
	root, jerr := parseJSONPreserving(body)
	isJSON := len(body) > 0 && jerr == nil && root != nil

	// ── JSON key smuggling + content types for request-side forbidden keys ──
	if harm == ProveHarmRequest && isJSON {
		for _, k := range forbiddenNames(ex.Forbidden.Request) {
			if !jsonHasKey(root, k) {
				continue
			}
			k := k
			add("json-dup-key-decoy-first:"+k, func(c *ProveCase) { c.Request.Body = mutateJSON(body, k, "first", jsonQuote("murk-decoy")) })
			add("json-dup-key-decoy-last:"+k, func(c *ProveCase) { c.Request.Body = mutateJSON(body, k, "last", jsonQuote("murk-decoy")) })
			add("json-unicode-escaped-key:"+k, func(c *ProveCase) { c.Request.Body = mutateJSON(body, k, "escape", "") })
		}
	}
	if len(body) > 0 && harm == ProveHarmRequest {
		add("content-type-text-plain", func(c *ProveCase) { setHeader(c, "Content-Type", "text/plain") })
		add("content-type-absent", func(c *ProveCase) { delHeader(c, "Content-Type") })
		if isJSON {
			if form, ok := jsonToForm(root); ok {
				add("content-type-form", func(c *ProveCase) {
					c.Request.Body = form
					setHeader(c, "Content-Type", "application/x-www-form-urlencoded")
				})
			}
		}
	}

	// ── SSRF host notations for every risky URL value ──
	for _, loc := range riskyURLLocations(root, isJSON, body, ctype, query) {
		loc := loc
		for _, alt := range ssrfAlternatives(loc.value) {
			alt := alt
			add("ssrf-"+loc.kind+":"+loc.name+":"+alt.name, func(c *ProveCase) { loc.apply(c, body, query, alt.url) })
		}
		switch loc.kind {
		case "json":
			add("ssrf-json-dup-key:"+loc.name, func(c *ProveCase) {
				c.Request.Body = mutateJSON(body, loc.name, "first", jsonQuote("https://example.com/"))
			})
		case "query":
			add("ssrf-query-dup-param:"+loc.name, func(c *ProveCase) {
				c.Request.Query = url.QueryEscape(loc.name) + "=" + url.QueryEscape("https://example.com/") + "&" + query
			})
		}
	}

	// ── Non-standard headers with '_' for '-' ──
	for name, vs := range ex.Request.Headers.http() {
		if standardHeader(name) || !strings.Contains(name, "-") {
			continue
		}
		name, vs := name, vs
		add("header-underscore:"+strings.ToLower(name), func(c *ProveCase) {
			h := c.Request.Headers.http()
			h.Del(name)
			nh := ProveHeaders{}
			for k, v := range h {
				nh[k] = v
			}
			nh[strings.ReplaceAll(name, "-", "_")] = vs
			c.Request.Headers = nh
		})
	}
	return out
}

func variantKey(method, path, query string, body []byte, h ProveHeaders) string {
	hs := h.http()
	var hb strings.Builder
	for _, k := range sortedKeys(hs) {
		hb.WriteString(k + "=" + strings.Join(hs[k], ",") + ";")
	}
	return method + " " + path + "?" + query + "\x00" + string(body) + "\x00" + hb.String()
}

func sortedKeys(h map[string][]string) []string {
	ks := make([]string, 0, len(h))
	for k := range h {
		ks = append(ks, k)
	}
	return uniqSorted(ks)
}

func cloneProveHeaders(h ProveHeaders) ProveHeaders {
	out := ProveHeaders{}
	for k, v := range h {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func setHeader(c *ProveCase, k, v string) {
	delHeader(c, k)
	if c.Request.Headers == nil {
		c.Request.Headers = ProveHeaders{}
	}
	c.Request.Headers[k] = []string{v}
}

func delHeader(c *ProveCase, k string) {
	for hk := range c.Request.Headers {
		if strings.EqualFold(hk, k) {
			delete(c.Request.Headers, hk)
		}
	}
}

func firstLetter(s string) int {
	for i := 0; i < len(s); i++ {
		if (s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') {
			return i
		}
	}
	return -1
}

// siblingID changes the last run of digits in an id-like segment ("u_2" -> "u_3").
func siblingID(seg string) (string, bool) {
	end := -1
	for i := len(seg) - 1; i >= 0; i-- {
		if seg[i] >= '0' && seg[i] <= '9' {
			end = i + 1
			break
		}
	}
	if end < 0 {
		return "", false
	}
	start := end - 1
	for start > 0 && seg[start-1] >= '0' && seg[start-1] <= '9' {
		start--
	}
	n, err := strconv.ParseUint(seg[start:end], 10, 63)
	if err != nil {
		return "", false
	}
	next := strconv.FormatUint(n+1, 10)
	if w := end - start; len(next) < w {
		next = strings.Repeat("0", w-len(next)) + next
	}
	return seg[:start] + next + seg[end:], true
}

func standardHeader(name string) bool {
	switch strings.ToLower(name) {
	case "host", "user-agent", "accept", "accept-language", "accept-encoding", "accept-charset", "authorization",
		"cookie", "content-type", "content-length", "connection", "origin", "referer", "cache-control", "pragma",
		"x-requested-with", "upgrade-insecure-requests", "dnt", "te", "x-forwarded-for", "x-forwarded-host",
		"x-forwarded-proto", "x-real-ip", "content-encoding":
		return true
	}
	l := strings.ToLower(name)
	return strings.HasPrefix(l, "if-") || strings.HasPrefix(l, "sec-")
}

func jsonHasKey(v any, k string) bool {
	keys := map[string]bool{}
	collectJSONKeys(v, keys)
	return keys[k]
}

// mutateJSON applies a key-smuggling mutation to every object holding key k:
// "first" inserts a decoy duplicate before the first occurrence, "last" after the last one,
// "escape" writes k with its first character \u-escaped.
func mutateJSON(body []byte, k, how, decoy string) string {
	root, err := parseJSONPreserving(body)
	if err != nil {
		return string(body)
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case *jsonObj:
			first, last := -1, -1
			for i, f := range x.fields {
				if f.key == k {
					if first < 0 {
						first = i
					}
					last = i
				}
				walk(f.val)
			}
			if first >= 0 && how != "escape" {
				dv, _ := parseJSONPreserving([]byte(decoy))
				at := first
				if how == "last" {
					at = last + 1
				}
				x.fields = append(x.fields[:at], append([]jsonField{{key: k, val: dv}}, x.fields[at:]...)...)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(root)
	var buf bytes.Buffer
	esc := ""
	if how == "escape" {
		esc = k
	}
	marshalPreserving(&buf, root, esc)
	return buf.String()
}

// jsonToForm re-encodes a flat JSON object as an urlencoded form, keeping order.
func jsonToForm(root any) (string, bool) {
	obj, ok := root.(*jsonObj)
	if !ok || len(obj.fields) == 0 {
		return "", false
	}
	parts := make([]string, 0, len(obj.fields))
	for _, f := range obj.fields {
		var v string
		switch x := f.val.(type) {
		case string:
			v = x
		case nil:
			v = ""
		case bool:
			v = strconv.FormatBool(x)
		default:
			if n, ok := x.(interface{ String() string }); ok {
				v = n.String()
			} else {
				return "", false // nested value: no faithful form encoding
			}
		}
		parts = append(parts, url.QueryEscape(f.key)+"="+url.QueryEscape(v))
	}
	return strings.Join(parts, "&"), true
}

// ── SSRF ──

type urlLocation struct {
	kind  string // json | query | form
	name  string // key name
	value string
	apply func(c *ProveCase, body []byte, query, newURL string)
}

const urlRiskHost = URLLoopback | URLPrivateIP | URLLinkLocal | URLLocalHost | URLNonStandard | URLUserInfo | URLNonHTTP

func riskyURLValue(v string) bool {
	if !strings.Contains(v, "://") {
		return false
	}
	return ClassifyURL(v)&urlRiskHost != 0
}

func riskyURLLocations(root any, isJSON bool, body []byte, ctype, query string) []urlLocation {
	var out []urlLocation
	seen := map[string]bool{}
	if isJSON {
		var walk func(v any)
		walk = func(v any) {
			switch x := v.(type) {
			case *jsonObj:
				for _, f := range x.fields {
					if s, ok := f.val.(string); ok && riskyURLValue(s) && !seen["json:"+f.key] {
						seen["json:"+f.key] = true
						key := f.key
						out = append(out, urlLocation{kind: "json", name: key, value: s, apply: func(c *ProveCase, body []byte, _ string, nu string) {
							c.Request.Body = replaceJSONString(body, key, nu)
						}})
					}
					walk(f.val)
				}
			case []any:
				for _, e := range x {
					walk(e)
				}
			}
		}
		walk(root)
	}
	formish := func(kind, raw string) {
		vals, err := url.ParseQuery(raw)
		if err != nil {
			return
		}
		for _, k := range sortedKeys(vals) {
			for _, v := range vals[k] {
				if riskyURLValue(v) && !seen[kind+":"+k] {
					seen[kind+":"+k] = true
					key := k
					out = append(out, urlLocation{kind: kind, name: key, value: v, apply: func(c *ProveCase, body []byte, query, nu string) {
						if kind == "query" {
							c.Request.Query = replaceFormValue(query, key, nu)
						} else {
							c.Request.Body = replaceFormValue(string(body), key, nu)
						}
					}})
				}
			}
		}
	}
	formish("query", query)
	if !isJSON && strings.Contains(strings.ToLower(ctype), "application/x-www-form-urlencoded") {
		formish("form", string(body))
	}
	return out
}

func replaceJSONString(body []byte, key, nu string) string {
	root, err := parseJSONPreserving(body)
	if err != nil {
		return string(body)
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case *jsonObj:
			for i := range x.fields {
				if _, ok := x.fields[i].val.(string); ok && x.fields[i].key == key {
					x.fields[i].val = nu
				}
				walk(x.fields[i].val)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(root)
	var buf bytes.Buffer
	marshalPreserving(&buf, root, "")
	return buf.String()
}

func replaceFormValue(raw, key, nu string) string {
	parts := strings.Split(raw, "&")
	for i, p := range parts {
		k := p
		if j := strings.IndexByte(p, '='); j >= 0 {
			k = p[:j]
		}
		if dk, err := url.QueryUnescape(k); err == nil && dk == key {
			parts[i] = k + "=" + url.QueryEscape(nu)
		}
	}
	return strings.Join(parts, "&")
}

type ssrfAlt struct{ name, url string }

// ssrfAlternatives re-targets the original risky URL with equivalent host notations,
// keeping its port and path, plus fixed cloud-metadata and scheme targets.
func ssrfAlternatives(orig string) []ssrfAlt {
	u, err := url.Parse(orig)
	port, rest := "", "/"
	if err == nil {
		if p := u.Port(); p != "" {
			port = ":" + p
		}
		if u.EscapedPath() != "" {
			rest = u.EscapedPath()
		}
		if u.RawQuery != "" {
			rest += "?" + u.RawQuery
		}
	}
	h := func(host string) string { return "http://" + host + port + rest }
	return []ssrfAlt{
		{"loopback", h("127.0.0.1")},
		{"decimal-ip", h("2130706433")},
		{"hex-ip", h("0x7f000001")},
		{"octal-ip", h("0177.0.0.1")},
		{"short-ip", h("127.1")},
		{"ipv6-loopback", h("[::1]")},
		{"ipv4-mapped-ipv6", h("[::ffff:127.0.0.1]")},
		{"localhost", h("localhost")},
		{"upper-case-scheme-host", "HTTP://LOCALHOST" + port + rest},
		{"wildcard-dns", h("127.0.0.1.nip.io")},
		{"userinfo", h("allowed.example@127.0.0.1")},
		{"aws-imds", "http://169.254.169.254/latest/meta-data/"},
		{"aws-imds-ipv6", "http://[fd00:ec2::254]/latest/meta-data/"},
		{"gcp-metadata", "http://metadata.google.internal/computeMetadata/v1/"},
		{"alibaba-metadata", "http://100.100.100.200/latest/meta-data/"},
		{"file-scheme", "file:///etc/passwd"},
		{"gopher-scheme", "gopher://127.0.0.1:6379/_INFO"},
	}
}
