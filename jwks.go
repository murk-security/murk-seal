package seal

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

// JWKSCache fetches and caches rotating public keys (RSA, EC P-256, Ed25519) from a standard
// OIDC JWKS endpoint (Auth0, Clerk, Cognito, Supabase, Okta, Firebase) using pure Go stdlib.
type JWKSCache struct {
	url            string
	client         *http.Client
	ttl            time.Duration
	minRefreshWait time.Duration

	mu          sync.RWMutex
	keys        map[string]crypto.PublicKey
	defaultKey  crypto.PublicKey
	fetchedAt   time.Time
	lastRefresh time.Time
}

func NewJWKSCache(jwksURL string, client *http.Client) *JWKSCache {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &JWKSCache{
		url:            jwksURL,
		client:         client,
		ttl:            5 * time.Minute,
		minRefreshWait: 10 * time.Second, // rate-limits unknown-kid forced refreshes against DoS
		keys:           make(map[string]crypto.PublicKey),
	}
}

// Resolve returns the public key matching kid (refreshing automatically on cache expiry
// or rate-limited unknown-kid rotation).
func (c *JWKSCache) Resolve(kid string) (crypto.PublicKey, bool) {
	now := time.Now()
	c.mu.RLock()
	fresh := !c.fetchedAt.IsZero() && now.Sub(c.fetchedAt) < c.ttl
	if fresh {
		if kid != "" {
			if k, ok := c.keys[kid]; ok {
				c.mu.RUnlock()
				return k, true
			}
		} else if c.defaultKey != nil {
			k := c.defaultKey
			c.mu.RUnlock()
			return k, true
		}
	}
	canRefresh := now.Sub(c.lastRefresh) >= c.minRefreshWait || c.fetchedAt.IsZero()
	c.mu.RUnlock()

	if canRefresh {
		_ = c.Refresh()
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	if kid != "" {
		k, ok := c.keys[kid]
		return k, ok
	}
	return c.defaultKey, c.defaultKey != nil
}

func (c *JWKSCache) Refresh() error {
	c.mu.Lock()
	c.lastRefresh = time.Now()
	c.mu.Unlock()

	resp, err := c.client.Get(c.url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks fetch HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return err
	}
	parsed, defKey, err := parseJWKS(body)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.keys = parsed
	c.defaultKey = defKey
	c.fetchedAt = time.Now()
	c.mu.Unlock()
	return nil
}

type jwkItem struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func parseJWKS(raw []byte) (map[string]crypto.PublicKey, crypto.PublicKey, error) {
	var doc struct {
		Keys []jwkItem `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, err
	}
	out := make(map[string]crypto.PublicKey, len(doc.Keys))
	var first crypto.PublicKey
	for _, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := parseSingleJWK(k)
		if err != nil {
			continue
		}
		if first == nil {
			first = pub
		}
		if k.Kid != "" {
			out[k.Kid] = pub
		}
	}
	if len(out) == 0 && first == nil {
		return nil, nil, errors.New("jwks contained no supported signing keys")
	}
	return out, first, nil
}

func parseSingleJWK(k jwkItem) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil || len(nb) == 0 {
			return nil, errors.New("invalid RSA modulus")
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eb) == 0 || len(eb) > 8 {
			return nil, errors.New("invalid RSA exponent")
		}
		var e int
		for _, b := range eb {
			e = (e << 8) | int(b)
		}
		if e < 3 {
			return nil, errors.New("invalid RSA exponent value")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}, nil

	case "EC":
		if k.Crv != "P-256" {
			return nil, errors.New("only P-256 EC JWK supported")
		}
		xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
		yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil {
			return nil, errors.New("invalid EC coordinates")
		}
		x, y := new(big.Int).SetBytes(xb), new(big.Int).SetBytes(yb)
		if !elliptic.P256().IsOnCurve(x, y) {
			return nil, errors.New("EC point not on P-256")
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil

	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, errors.New("only Ed25519 OKP JWK supported")
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 key")
		}
		return ed25519.PublicKey(xb), nil

	default:
		return nil, fmt.Errorf("unsupported JWK kty %q", k.Kty)
	}
}
