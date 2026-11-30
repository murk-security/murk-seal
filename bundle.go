package seal

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"time"
)

const BundleVersion = "murk.seal/v1"

// Route match modes.
const (
	// RouteMatchPrefix (the empty string, v0.1 behaviour) is a byte prefix on CanonicalPath.
	// Because CanonicalPath strips a trailing slash, "/api/users/" also matches "/api/usersX".
	RouteMatchPrefix = ""
	// RouteMatchSegment (v0.2+) is a case-folded prefix on a path-segment boundary:
	// "/api/users" matches "/api/users" and "/api/users/u_1" but not "/api/usersX".
	// Matrix/path parameters (";jsessionid=..") are ignored in every segment.
	// A bundle using it is rejected by v0.1 proxies (its signature cannot verify there), so it
	// fails closed instead of silently running with prefix semantics.
	RouteMatchSegment = "segment"
)

// RouteRule scopes a seal to specific HTTP methods and canonical path prefixes.
type RouteRule struct {
	Methods    []string `json:"methods,omitempty"`     // empty = all methods
	PathPrefix string   `json:"path_prefix,omitempty"` // empty = all paths; matched against CanonicalPath
	Match      string   `json:"match,omitempty"`       // "" (legacy prefix) | "segment"
}

// Validate rejects route rules this version cannot evaluate faithfully.
func (r RouteRule) Validate() error {
	switch r.Match {
	case RouteMatchPrefix, RouteMatchSegment:
	default:
		return fmt.Errorf("unsupported route match mode %q", r.Match)
	}
	if r.PathPrefix != "" && !strings.HasPrefix(r.PathPrefix, "/") {
		return fmt.Errorf("route path_prefix %q must start with /", r.PathPrefix)
	}
	return nil
}

func validateRoutes(routes []RouteRule) error {
	for i, rr := range routes {
		if err := rr.Validate(); err != nil {
			return fmt.Errorf("routes[%d]: %w", i, err)
		}
	}
	return nil
}

// segmentKey case-folds a canonical path and drops ";params" from every segment.
func segmentKey(p string) string {
	p = strings.ToLower(p)
	if strings.IndexByte(p, ';') < 0 {
		return p
	}
	segs := strings.Split(p, "/")
	for i, sg := range segs {
		if j := strings.IndexByte(sg, ';'); j >= 0 {
			segs[i] = sg[:j]
		}
	}
	return path.Clean("/" + strings.Join(segs, "/"))
}

func segmentPrefixMatch(normPath, prefix string) bool {
	pref := segmentKey(CanonicalPath(prefix))
	if pref == "/" {
		return true
	}
	np := segmentKey(normPath)
	return np == pref || strings.HasPrefix(np, pref+"/")
}

func (r RouteRule) Matches(method, normPath string) bool {
	if len(r.Methods) > 0 {
		ok := false
		for _, m := range r.Methods {
			if strings.EqualFold(m, method) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if r.PathPrefix == "" {
		return true
	}
	switch r.Match {
	case RouteMatchPrefix:
		return strings.HasPrefix(normPath, CanonicalPath(r.PathPrefix))
	case RouteMatchSegment:
		return segmentPrefixMatch(normPath, r.PathPrefix)
	default:
		return false // unreachable for loaded bundles: validateRoutes rejects unknown modes
	}
}

// Manifest binds the guard's identity, scope, mode, expiry, and artifact hashes.
type Manifest struct {
	ID           string      `json:"id"`
	FindingID    string      `json:"finding_id"`
	Title        string      `json:"title"`
	Tier         int         `json:"tier"`
	Mode         string      `json:"mode"` // "shadow" | "enforce"
	Routes       []RouteRule `json:"routes"`
	Hooks        []string    `json:"hooks"`
	Limits       Limits      `json:"limits"`
	WasmSHA256   string      `json:"wasm_sha256"`
	SourceSHA256 string      `json:"source_sha256,omitempty"`
	CreatedAt    time.Time   `json:"created_at"`
	ExpiresAt    time.Time   `json:"expires_at"`
}

// ProofReceipt records the live red-vs-blue verification scorecard bundled with a seal.
type ProofReceipt struct {
	ExploitBlocked   bool   `json:"exploit_blocked"`
	BypassRounds     int    `json:"bypass_rounds"`
	BypassAttempts   int    `json:"bypass_attempts"`
	BypassesBlocked  int    `json:"bypasses_blocked"`
	NegativesPassed  int    `json:"negatives_passed"`
	NegativesTotal   int    `json:"negatives_total"`
	PeakFuel         int64  `json:"peak_fuel"`
	TranscriptSHA256 string `json:"transcript_sha256,omitempty"`
}

// Signature holds an Ed25519 signature over canonical bundle/retirement payloads.
type Signature struct {
	Alg    string `json:"alg"`
	KeyID  string `json:"key_id"`
	SigB64 string `json:"sig_b64"`
}

// Bundle is the portable, proof-carrying `.mseal` artifact.
type Bundle struct {
	Version   string        `json:"version"`
	Manifest  Manifest      `json:"manifest"`
	WasmB64   string        `json:"wasm_b64"`
	Source    string        `json:"source,omitempty"`
	Proof     *ProofReceipt `json:"proof,omitempty"`
	Signature *Signature    `json:"signature,omitempty"`
}

// RetirementOrder cryptographically authorizes unloading a seal once the permanent fix is verified.
type RetirementOrder struct {
	Version             string     `json:"version"`
	Action              string     `json:"action"` // "retire"
	SealID              string     `json:"seal_id"`
	FindingID           string     `json:"finding_id"`
	VerifiedCommit      string     `json:"verified_commit,omitempty"`
	RetestReceiptSHA256 string     `json:"retest_receipt_sha256,omitempty"`
	IssuedAt            time.Time  `json:"issued_at"`
	Signature           *Signature `json:"signature,omitempty"`
}

func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func GenerateKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func SaveKeypair(pubPath, privPath string, pub ed25519.PublicKey, priv ed25519.PrivateKey) error {
	if err := os.WriteFile(pubPath, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return err
	}
	return os.WriteFile(privPath, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600)
}

func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("invalid ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid ed25519 private key")
	}
	return ed25519.PrivateKey(b), nil
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// BuildBundle statically verifies rawWasm and constructs an unsigned .mseal Bundle.
func BuildBundle(m Manifest, rawWasm []byte, source string, proof *ProofReceipt) (*Bundle, *VerifyReport, error) {
	m.Limits = m.Limits.withDefaults()
	_, rep, err := VerifyAndMeter(rawWasm, m.Limits)
	if err != nil {
		return nil, nil, err
	}
	if m.Mode == "" {
		m.Mode = "shadow"
	}
	if m.Mode != "shadow" && m.Mode != "enforce" {
		return nil, nil, fmt.Errorf("invalid mode %q (want shadow or enforce)", m.Mode)
	}
	if err := validateRoutes(m.Routes); err != nil {
		return nil, nil, err
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC().Truncate(time.Second)
	}
	if m.ExpiresAt.IsZero() {
		m.ExpiresAt = m.CreatedAt.Add(7 * 24 * time.Hour)
	}
	m.Hooks = rep.Hooks
	m.WasmSHA256 = sha256Hex(rawWasm)
	if source != "" {
		m.SourceSHA256 = sha256Hex([]byte(source))
	}
	return &Bundle{
		Version:  BundleVersion,
		Manifest: m,
		WasmB64:  base64.StdEncoding.EncodeToString(rawWasm),
		Source:   source,
		Proof:    proof,
	}, rep, nil
}

func bundleSignPayload(b *Bundle) ([]byte, error) {
	return json.Marshal(struct {
		Version  string        `json:"version"`
		Manifest Manifest      `json:"manifest"`
		Proof    *ProofReceipt `json:"proof,omitempty"`
	}{b.Version, b.Manifest, b.Proof})
}

func SignBundle(b *Bundle, priv ed25519.PrivateKey) error {
	payload, err := bundleSignPayload(b)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, payload)
	b.Signature = &Signature{
		Alg:    "ed25519",
		KeyID:  KeyID(pub),
		SigB64: base64.StdEncoding.EncodeToString(sig),
	}
	return nil
}

// VerifyBundle enforces zero-trust validation: customer Ed25519 signature, TTL, hashes, and static Wasm verifier.
// Returns the raw Wasm bytes on success.
func VerifyBundle(b *Bundle, pub ed25519.PublicKey, now time.Time) ([]byte, *VerifyReport, error) {
	if b == nil || b.Version != BundleVersion {
		return nil, nil, errors.New("unsupported bundle version")
	}
	if b.Manifest.Mode != "shadow" && b.Manifest.Mode != "enforce" {
		return nil, nil, fmt.Errorf("invalid bundle mode %q", b.Manifest.Mode)
	}
	if b.Signature == nil || b.Signature.Alg != "ed25519" {
		return nil, nil, errors.New("bundle is unsigned (customer ed25519 signature required)")
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, nil, errors.New("trusted operator public key not configured")
	}
	sig, err := base64.StdEncoding.DecodeString(b.Signature.SigB64)
	if err != nil {
		return nil, nil, errors.New("malformed signature base64")
	}
	payload, err := bundleSignPayload(b)
	if err != nil {
		return nil, nil, err
	}
	if !ed25519.Verify(pub, payload, sig) {
		return nil, nil, errors.New("bundle signature verification failed")
	}
	if !b.Manifest.ExpiresAt.IsZero() && now.After(b.Manifest.ExpiresAt) {
		return nil, nil, fmt.Errorf("seal %s expired at %s", b.Manifest.ID, b.Manifest.ExpiresAt.Format(time.RFC3339))
	}
	if err := validateRoutes(b.Manifest.Routes); err != nil {
		return nil, nil, err
	}
	wasm, err := base64.StdEncoding.DecodeString(b.WasmB64)
	if err != nil {
		return nil, nil, errors.New("malformed wasm_b64")
	}
	if sha256Hex(wasm) != b.Manifest.WasmSHA256 {
		return nil, nil, errors.New("wasm_sha256 mismatch (artifact tampered)")
	}
	if b.Manifest.SourceSHA256 != "" && sha256Hex([]byte(b.Source)) != b.Manifest.SourceSHA256 {
		return nil, nil, errors.New("source_sha256 mismatch (source tampered)")
	}
	_, rep, err := VerifyAndMeter(wasm, b.Manifest.Limits)
	if err != nil {
		return nil, nil, fmt.Errorf("static wasm verify failed: %w", err)
	}
	return wasm, rep, nil
}

func retirementSignPayload(o *RetirementOrder) ([]byte, error) {
	return json.Marshal(struct {
		Version             string    `json:"version"`
		Action              string    `json:"action"`
		SealID              string    `json:"seal_id"`
		FindingID           string    `json:"finding_id"`
		VerifiedCommit      string    `json:"verified_commit,omitempty"`
		RetestReceiptSHA256 string    `json:"retest_receipt_sha256,omitempty"`
		IssuedAt            time.Time `json:"issued_at"`
	}{o.Version, o.Action, o.SealID, o.FindingID, o.VerifiedCommit, o.RetestReceiptSHA256, o.IssuedAt})
}

func SignRetirement(o *RetirementOrder, priv ed25519.PrivateKey) error {
	o.Version = BundleVersion
	o.Action = "retire"
	if o.IssuedAt.IsZero() {
		o.IssuedAt = time.Now().UTC().Truncate(time.Second)
	}
	payload, err := retirementSignPayload(o)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	o.Signature = &Signature{
		Alg:    "ed25519",
		KeyID:  KeyID(pub),
		SigB64: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload)),
	}
	return nil
}

func VerifyRetirement(o *RetirementOrder, pub ed25519.PublicKey) error {
	if o == nil || o.Version != BundleVersion || o.Action != "retire" || o.SealID == "" {
		return errors.New("invalid retirement order")
	}
	if o.Signature == nil || o.Signature.Alg != "ed25519" {
		return errors.New("unsigned retirement order")
	}
	sig, err := base64.StdEncoding.DecodeString(o.Signature.SigB64)
	if err != nil {
		return errors.New("malformed retirement signature")
	}
	payload, err := retirementSignPayload(o)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, sig) {
		return errors.New("retirement signature verification failed")
	}
	return nil
}

func ReadBundleFile(path string) (*Bundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

func WriteBundleFile(path string, b *Bundle) error {
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}
