package seal

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

// Wasm import module name and exported hook/global names.
const (
	ImportModule = "murk_seal"
	FuelGlobal   = "__murk_fuel"
	HookRequest  = "on_request"
	HookResponse = "on_response"
)

// get_field kinds (must stay in sync with sdk/seal_sdk.rs).
const (
	FieldMethod     int32 = 0
	FieldPath       int32 = 1
	FieldNormPath   int32 = 2 // URL-decoded, cleaned canonical path (anti-traversal / anti-encoding)
	FieldQuery      int32 = 3 // key="" => raw query; key="k" => first value for k
	FieldReqHeader  int32 = 4 // key = lowercase header name
	FieldReqBody    int32 = 5
	FieldReqJSON    int32 = 6 // key = dot-path, supports [*] array fan-out & duplicate-key expansion
	FieldJWTClaim   int32 = 7 // verified JWT claim only (fail-closed if unverified/expired)
	FieldRespStatus int32 = 8
	FieldRespHeader int32 = 9
	FieldRespBody   int32 = 10
	FieldRespJSON   int32 = 11 // key = dot-path, supports [*] array fan-out & duplicate-key expansion
	FieldCookie     int32 = 12
	FieldReqForm    int32 = 13 // key = form field name for application/x-www-form-urlencoded bodies
)

// strip_json_key / set_header phases.
const (
	PhaseReq  int32 = 0
	PhaseResp int32 = 1
)

// check_url risk bitmask (canonical URL / IP classification for SSRF guards).
const (
	URLInvalid     int32 = 1 << 0
	URLNonHTTP     int32 = 1 << 1
	URLUserInfo    int32 = 1 << 2
	URLLoopback    int32 = 1 << 3
	URLPrivateIP   int32 = 1 << 4 // RFC1918, ULA, CGNAT 100.64.0.0/10 (Tailscale/Alibaba IMDS), NAT64, 0.0.0.0/8
	URLLinkLocal   int32 = 1 << 5 // 169.254.0.0/16 (AWS/GCP/Azure/Oracle IMDS) & fe80::/10
	URLLocalHost   int32 = 1 << 6 // localhost, *.local, *.internal, cloud metadata hostnames, nip.io/sslip.io
	URLNonStandard int32 = 1 << 7 // octal/hex/decimal integer host notation (e.g. 0x7f000001, 2130706433)
)

// Special IPv4/IPv6 prefixes not covered by netip.Addr.IsPrivate/IsLinkLocal.
var (
	prefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")  // RFC 6598 (incl. Alibaba IMDS 100.100.100.200)
	prefixThisNet    = netip.MustParsePrefix("0.0.0.0/8")      // RFC 1122 "this host on this network"
	prefixBenchmark  = netip.MustParsePrefix("198.18.0.0/15")  // RFC 2544
	prefixReservedV4 = netip.MustParsePrefix("240.0.0.0/4")    // RFC 1112
	prefixNAT64Well  = netip.MustParsePrefix("64:ff9b::/96")   // RFC 6052 well-known NAT64
	prefixNAT64Local = netip.MustParsePrefix("64:ff9b:1::/48") // RFC 8215 local-use NAT64
	prefixDiscardV6  = netip.MustParsePrefix("100::/64")       // RFC 6666
)

// Limits bounds the static verifier and runtime sandbox.
type Limits struct {
	MaxWasmBytes int    `json:"max_wasm_bytes,omitempty"`
	MaxMemPages  uint32 `json:"max_mem_pages"`
	MaxFuel      int64  `json:"max_fuel"`
	MaxFuncs     int    `json:"max_funcs,omitempty"`
	MaxBodyBytes int    `json:"max_body_bytes,omitempty"`
}

// DefaultLimits gives sub-millisecond p99 execution and tight memory isolation.
func DefaultLimits() Limits {
	return Limits{
		MaxWasmBytes: 64 * 1024,
		MaxMemPages:  4, // 256 KiB linear memory
		MaxFuel:      500_000,
		MaxFuncs:     64,
		MaxBodyBytes: 1024 * 1024,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxWasmBytes <= 0 {
		l.MaxWasmBytes = d.MaxWasmBytes
	}
	if l.MaxMemPages == 0 {
		l.MaxMemPages = d.MaxMemPages
	}
	if l.MaxFuel <= 0 {
		l.MaxFuel = d.MaxFuel
	}
	if l.MaxFuncs <= 0 {
		l.MaxFuncs = d.MaxFuncs
	}
	if l.MaxBodyBytes <= 0 {
		l.MaxBodyBytes = d.MaxBodyBytes
	}
	return l
}

// CanonicalPath decodes percent-encoding (iteratively up to 4x to catch multi-encoding),
// strips NUL bytes, normalizes backslashes, and collapses dot segments and duplicate slashes.
func CanonicalPath(raw string) string {
	s := raw
	for i := 0; i < 4; i++ {
		u, err := url.PathUnescape(s)
		if err != nil || u == s {
			break
		}
		s = u
	}
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.ReplaceAll(s, "\\", "/")
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return path.Clean(s)
}

// ClassifyURL inspects a candidate URL string and returns a risk bitmask.
// Defeats SSRF parser differentials: control chars, backslash authority tricks, hex/octal/decimal IPs,
// IPv4-mapped IPv6, NAT64 (64:ff9b::/96), CGNAT / Alibaba IMDS (100.64.0.0/10), AWS/GCP/Azure/Oracle IMDS,
// userinfo@, non-HTTP schemes, and wildcard-DNS services (nip.io/sslip.io/localtest.me).
func ClassifyURL(raw string) int32 {
	if strings.ContainsAny(raw, "\r\n\t\x00") {
		return URLInvalid
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "\\") {
		return URLInvalid
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return URLInvalid
	}
	var mask int32
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		mask |= URLNonHTTP
	}
	if u.User != nil {
		mask |= URLUserInfo
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return mask | URLInvalid
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".nip.io") || strings.HasSuffix(host, ".sslip.io") ||
		strings.HasSuffix(host, ".xip.io") || strings.HasSuffix(host, ".localtest.me") ||
		strings.HasSuffix(host, ".lvh.me") || strings.HasSuffix(host, ".vcap.me") ||
		host == "metadata.google.internal" || host == "metadata" ||
		host == "instance-data" || host == "metadata.tencentyun.com" ||
		host == "metadata.azure.com" || host == "metadata.oraclecloud.com" {
		mask |= URLLocalHost
	}
	if addr, nonStd, ok := parseLooseIP(host); ok {
		if nonStd {
			mask |= URLNonStandard
		}
		mask |= classifyIP(addr)
	}
	return mask
}

func classifyIP(addr netip.Addr) int32 {
	var mask int32
	addr = addr.Unmap()
	// NAT64 (64:ff9b::/96 or 64:ff9b:1::/48): flag as non-public AND inspect embedded IPv4!
	if prefixNAT64Well.Contains(addr) || prefixNAT64Local.Contains(addr) {
		mask |= URLPrivateIP
		b := addr.As16()
		v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		mask |= classifyIP(v4)
		return mask
	}
	if addr.IsLoopback() || addr.IsUnspecified() || prefixThisNet.Contains(addr) {
		mask |= URLLoopback
	}
	if addr.IsPrivate() || prefixCGNAT.Contains(addr) || prefixBenchmark.Contains(addr) ||
		prefixReservedV4.Contains(addr) || prefixDiscardV6.Contains(addr) {
		mask |= URLPrivateIP
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		mask |= URLLinkLocal
	}
	return mask
}

func parseLooseIP(host string) (netip.Addr, bool, bool) {
	if a, err := netip.ParseAddr(host); err == nil {
		return a, false, true
	}
	if v, err := strconv.ParseUint(host, 0, 32); err == nil {
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true, true
	}
	parts := strings.Split(host, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return netip.Addr{}, false, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return netip.Addr{}, false, false
		}
		v, err := strconv.ParseUint(p, 0, 32)
		if err != nil {
			return netip.Addr{}, false, false
		}
		vals[i] = v
	}
	var ip uint32
	last := len(vals) - 1
	for i := 0; i < last; i++ {
		if vals[i] > 0xff {
			return netip.Addr{}, false, false
		}
		ip |= uint32(vals[i]) << (24 - 8*i)
	}
	maxLast := uint64(1) << (32 - 8*last)
	if vals[last] >= maxLast {
		return netip.Addr{}, false, false
	}
	ip |= uint32(vals[last])
	return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}), true, true
}

// ── Order- and Precision-Preserving JSON Query & Key Stripping ───────────────
// Uses json.Decoder.UseNumber() so 64-bit Snowflake/int64 IDs (> 2^53) are NEVER
// corrupted via float64, AND preserves duplicate keys during QueryJSON so
// first-key-wins vs last-key-wins upstream parser differentials cannot smuggle values.

type jsonField struct {
	key string
	val any
}

type jsonObj struct {
	fields []jsonField
}

func parseJSONPreserving(body []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	v, err := decodeJSONValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing garbage after JSON value")
	}
	return v, nil
}

func decodeJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	d, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch d {
	case '{':
		obj := &jsonObj{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			ks, ok := kt.(string)
			if !ok {
				return nil, errors.New("expected JSON object key string")
			}
			val, err := decodeJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj.fields = append(obj.fields, jsonField{key: ks, val: val})
		}
		if _, err := dec.Token(); err != nil { // closing '}'
			return nil, err
		}
		return obj, nil
	case '[':
		var arr []any
		for dec.More() {
			val, err := decodeJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil { // closing ']'
			return nil, err
		}
		return arr, nil
	default:
		return nil, errors.New("unexpected JSON delimiter")
	}
}

// QueryJSON extracts ALL values matching a dot-path from JSON bytes (preserving 64-bit numbers
// and returning every value if an attacker smuggled duplicate JSON keys). Supports "[*]" array fan-out.
func QueryJSON(body []byte, dotPath string) (string, bool) {
	if len(body) == 0 {
		return "", false
	}
	root, err := parseJSONPreserving(body)
	if err != nil {
		return "", false
	}
	vals := collectPath(root, splitPath(dotPath))
	if len(vals) == 0 {
		return "", false
	}
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		out = append(out, formatScalar(v))
	}
	return strings.Join(out, "\n"), true
}

// StripJSONKey removes ALL occurrences of a key path from a JSON object (including duplicate keys),
// preserving 64-bit integer precision via json.Decoder.UseNumber().
func StripJSONKey(body []byte, dotPath string) ([]byte, bool) {
	if len(body) == 0 {
		return body, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return body, false
	}
	segs := splitPath(dotPath)
	if len(segs) == 0 || !deletePath(root, segs) {
		return body, false
	}
	b, err := json.Marshal(root)
	if err != nil {
		return body, false
	}
	return b, true
}

func splitPath(p string) []string {
	p = strings.TrimSpace(p)
	if p == "" {
		return nil
	}
	raw := strings.Split(p, ".")
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func collectPath(cur any, segs []string) []any {
	if len(segs) == 0 {
		if cur == nil {
			return nil
		}
		return []any{cur}
	}
	head, tail := segs[0], segs[1:]
	if head == "[*]" {
		arr, ok := cur.([]any)
		if !ok {
			return nil
		}
		var out []any
		for _, item := range arr {
			out = append(out, collectPath(item, tail)...)
		}
		return out
	}
	switch m := cur.(type) {
	case *jsonObj:
		var out []any
		for _, f := range m.fields {
			if f.key == head {
				out = append(out, collectPath(f.val, tail)...)
			}
		}
		return out
	case map[string]any:
		v, ok := m[head]
		if !ok {
			return nil
		}
		return collectPath(v, tail)
	case []any:
		idx, err := strconv.Atoi(head)
		if err != nil || idx < 0 || idx >= len(m) {
			return nil
		}
		return collectPath(m[idx], tail)
	default:
		return nil
	}
}

func deletePath(cur any, segs []string) bool {
	head, tail := segs[0], segs[1:]
	if len(tail) == 0 {
		if m, ok := cur.(map[string]any); ok {
			if _, exists := m[head]; exists {
				delete(m, head)
				return true
			}
		}
		return false
	}
	if head == "[*]" {
		arr, ok := cur.([]any)
		if !ok {
			return false
		}
		changed := false
		for _, item := range arr {
			if deletePath(item, tail) {
				changed = true
			}
		}
		return changed
	}
	if m, ok := cur.(map[string]any); ok {
		if next, exists := m[head]; exists {
			return deletePath(next, tail)
		}
	}
	return false
}

func formatScalar(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

// JWTVerifier cryptographically verifies JWTs using HS256 (symmetric), RS256/ES256/EdDSA (asymmetric),
// or a rotating JWKS KeyFunc. Strictly binds header `alg` to the resolved key type (defeating alg:none
// and RSA->HS256 key confusion) and enforces `exp` and `nbf` with clock skew leeway.
type JWTVerifier struct {
	HS256Secret []byte
	PublicKey   crypto.PublicKey                       // *rsa.PublicKey | *ecdsa.PublicKey | ed25519.PublicKey
	KeyFunc     func(kid string) (crypto.PublicKey, bool) // optional JWKS resolver (Auth0/Clerk/Cognito/Supabase)
	Leeway      time.Duration
}

// ParseJWTPublicKeyPEM loads a PKIX/PKCS1 PEM public key for RS256, ES256, or EdDSA verification.
func ParseJWTPublicKeyPEM(pemBytes []byte) (crypto.PublicKey, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, errors.New("invalid PEM public key")
	}
	if pub, err := x509.ParsePKIXPublicKey(blk.Bytes); err == nil {
		return pub, nil
	}
	if rsaPub, err := x509.ParsePKCS1PublicKey(blk.Bytes); err == nil {
		return rsaPub, nil
	}
	return nil, errors.New("unsupported PEM public key format")
}

func (v JWTVerifier) Configured() bool {
	return len(v.HS256Secret) > 0 || v.PublicKey != nil || v.KeyFunc != nil
}

func (v JWTVerifier) resolvePublicKey(kid string) crypto.PublicKey {
	if v.KeyFunc != nil {
		if k, ok := v.KeyFunc(kid); ok && k != nil {
			return k
		}
	}
	return v.PublicKey
}

func (v JWTVerifier) Verify(token string, now time.Time) (map[string]any, bool) {
	if !v.Configured() {
		return nil, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, false
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, false
	}
	alg, _ := hdr["alg"].(string)
	kid, _ := hdr["kid"].(string)
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, false
	}
	signingInput := []byte(parts[0] + "." + parts[1])

	switch alg {
	case "HS256":
		if len(v.HS256Secret) == 0 {
			return nil, false
		}
		mac := hmac.New(sha256.New, v.HS256Secret)
		mac.Write(signingInput)
		if !hmac.Equal(mac.Sum(nil), sig) {
			return nil, false
		}
	case "RS256":
		pub, ok := v.resolvePublicKey(kid).(*rsa.PublicKey)
		if !ok {
			return nil, false
		}
		sum := sha256.Sum256(signingInput)
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) != nil {
			return nil, false
		}
	case "ES256":
		pub, ok := v.resolvePublicKey(kid).(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return nil, false
		}
		sum := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, sum[:], r, s) {
			return nil, false
		}
	case "EdDSA":
		pub, ok := v.resolvePublicKey(kid).(ed25519.PublicKey)
		if !ok || !ed25519.Verify(pub, signingInput, sig) {
			return nil, false
		}
	default:
		return nil, false // rejects "none" and any unexpected algorithm
	}

	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(payBytes))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil {
		return nil, false
	}
	leeway := v.Leeway
	if leeway == 0 {
		leeway = 30 * time.Second
	}
	nowUnix := float64(now.Unix())
	if exp, ok := claimFloat(claims["exp"]); ok && nowUnix-leeway.Seconds() > exp {
		return nil, false
	}
	if nbf, ok := claimFloat(claims["nbf"]); ok && nowUnix+leeway.Seconds() < nbf {
		return nil, false
	}
	return claims, true
}

func claimFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case float64:
		return x, true
	default:
		return 0, false
	}
}

// VerifyHS256JWT verifies an HS256 JWT token against secret and checks exp/nbf.
func VerifyHS256JWT(token string, secret []byte) (map[string]any, bool) {
	return JWTVerifier{HS256Secret: secret}.Verify(token, time.Now())
}

// Bypass-token rejection reasons, surfaced to the caller in the
// X-Murk-Seal-Bypass-Rejected response header.
const (
	BypassRejectExpired      = "expired"      // valid HMAC, but now > exp
	BypassRejectInvalid      = "invalid"      // bad HMAC, malformed, missing/too-distant exp, or audience mismatch
	BypassRejectUnconfigured = "unconfigured" // the proxy has no bypass secret configured
)

// MaxBypassTokenTTL is the furthest in the future a token's exp may lie (v0.2+ default policy).
const MaxBypassTokenTTL = 24 * time.Hour

// SignBypassToken mints an HMAC capability token "<scope>:<hex hmac>" authorizing a retest to
// bypass seals. Since v0.2 the default verifier rejects tokens whose scope carries no
// ":exp=<unix>" component; use SignBypassTokenWithExpiry unless the proxy runs with
// --bypass-allow-legacy-tokens.
func SignBypassToken(secret []byte, scope string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("murk-seal-bypass:" + scope))
	return scope + ":" + hex.EncodeToString(mac.Sum(nil))
}

// SignBypassTokenWithExpiry mints an expiry-bound bypass token "<scope>:exp=<unix>:<hmac>".
// An audience is bound by including an "aud=<x>" component in scope, e.g.
// "run:r-123:aud=app-42".
func SignBypassTokenWithExpiry(secret []byte, scope string, expiresAt time.Time) string {
	return SignBypassToken(secret, scope+":exp="+strconv.FormatInt(expiresAt.UTC().Unix(), 10))
}

// BypassPolicy decides whether a presented X-Murk-Seal-Bypass token is honoured.
//
// Default (v0.2) rules: the HMAC must verify; the scope must carry exactly one
// ":exp=<unix>" component with now <= exp <= now+MaxTTL; if Audience is set the scope
// must carry exactly ":aud=<Audience>". AllowLegacy restores v0.1 acceptance of tokens
// without exp and lifts the MaxTTL cap (a present exp is still enforced).
type BypassPolicy struct {
	Secret      []byte
	Audience    string
	AllowLegacy bool
	MaxTTL      time.Duration // 0 => MaxBypassTokenTTL
}

// Verify returns the token's scope, or a non-empty rejection reason
// (BypassRejectExpired / BypassRejectInvalid / BypassRejectUnconfigured).
func (pol BypassPolicy) Verify(token string, now time.Time) (scope string, reject string) {
	if len(pol.Secret) == 0 {
		return "", BypassRejectUnconfigured
	}
	i := strings.LastIndexByte(token, ':')
	if i <= 0 || i+1 >= len(token) {
		return "", BypassRejectInvalid
	}
	scope = token[:i]
	want := SignBypassToken(pol.Secret, scope)
	if !hmac.Equal([]byte(want), []byte(token)) {
		return "", BypassRejectInvalid
	}
	var expStr, aud string
	nExp, nAud := 0, 0
	for _, part := range strings.Split(scope, ":") {
		switch {
		case strings.HasPrefix(part, "exp="):
			nExp++
			expStr = part[len("exp="):]
		case strings.HasPrefix(part, "aud="):
			nAud++
			aud = part[len("aud="):]
		}
	}
	if nExp > 1 || nAud > 1 {
		return "", BypassRejectInvalid // ambiguous scope
	}
	if nExp == 0 {
		if !pol.AllowLegacy {
			return "", BypassRejectInvalid // v0.2: tokens must expire
		}
	} else {
		exp, ok := parseUnixSeconds(expStr)
		if !ok {
			return "", BypassRejectInvalid
		}
		nowUnix := now.UTC().Unix()
		if nowUnix > exp {
			return "", BypassRejectExpired
		}
		maxTTL := pol.MaxTTL
		if maxTTL <= 0 {
			maxTTL = MaxBypassTokenTTL
		}
		if !pol.AllowLegacy && exp-nowUnix > int64(maxTTL/time.Second) {
			return "", BypassRejectInvalid // too long-lived
		}
	}
	if pol.Audience != "" && (nAud != 1 || aud != pol.Audience) {
		return "", BypassRejectInvalid
	}
	return scope, ""
}

func parseUnixSeconds(s string) (int64, bool) {
	if s == "" || len(s) > 12 {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

// VerifyBypassToken verifies a token with the default v0.2 policy (exp required, <= 24h)
// at time.Now(). It returns the token's scope.
func VerifyBypassToken(secret []byte, token string) (string, bool) {
	return VerifyBypassTokenAt(secret, token, time.Now())
}

// VerifyBypassTokenAt verifies a token with the default v0.2 policy at now
// (deterministic testing). Tokens without ":exp=<unix>", with exp in the past, or with
// exp more than 24h ahead are rejected; use BypassPolicy{AllowLegacy: true} for v0.1
// semantics.
func VerifyBypassTokenAt(secret []byte, token string, now time.Time) (string, bool) {
	scope, reject := BypassPolicy{Secret: secret}.Verify(token, now)
	return scope, reject == ""
}
