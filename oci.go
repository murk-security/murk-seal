package seal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	OCIManifestMediaType = "application/vnd.oci.image.manifest.v1+json"
	OCIConfigMediaType   = "application/vnd.murk.seal.config.v1+json"
	OCIBundleMediaType   = "application/vnd.murk.seal.bundle.v1+json"
)

type ociDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type ociManifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	ArtifactType  string            `json:"artifactType,omitempty"`
	Config        ociDescriptor     `json:"config"`
	Layers        []ociDescriptor   `json:"layers"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// OCIPush publishes a .mseal bundle as a standard OCI v1.1 artifact (pure net/http, zero deps).
func OCIPush(ctx context.Context, registryURL, repo, tag, bearerToken string, b *Bundle) (string, error) {
	return OCIPushWithClient(ctx, &http.Client{Timeout: 30 * time.Second}, registryURL, repo, tag, bearerToken, b)
}

func OCIPushWithClient(ctx context.Context, client *http.Client, registryURL, repo, tag, bearerToken string, b *Bundle) (string, error) {
	base := strings.TrimRight(registryURL, "/")
	repo = strings.Trim(repo, "/")

	bundleBytes, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	cfgBytes := []byte("{}")

	cfgDigest, err := ociUploadBlob(ctx, client, base, repo, bearerToken, cfgBytes)
	if err != nil {
		return "", fmt.Errorf("upload config blob: %w", err)
	}
	layerDigest, err := ociUploadBlob(ctx, client, base, repo, bearerToken, bundleBytes)
	if err != nil {
		return "", fmt.Errorf("upload bundle blob: %w", err)
	}

	mf := ociManifest{
		SchemaVersion: 2,
		MediaType:     OCIManifestMediaType,
		ArtifactType:  OCIBundleMediaType,
		Config: ociDescriptor{
			MediaType: OCIConfigMediaType,
			Digest:    cfgDigest,
			Size:      int64(len(cfgBytes)),
		},
		Layers: []ociDescriptor{{
			MediaType: OCIBundleMediaType,
			Digest:    layerDigest,
			Size:      int64(len(bundleBytes)),
			Annotations: map[string]string{
				"org.opencontainers.image.title": b.Manifest.ID + ".mseal",
			},
		}},
		Annotations: map[string]string{
			"sh.murk.seal.id":         b.Manifest.ID,
			"sh.murk.seal.finding_id": b.Manifest.FindingID,
			"sh.murk.seal.mode":       b.Manifest.Mode,
			"sh.murk.seal.wasm_sha":   b.Manifest.WasmSHA256,
		},
	}
	mfBytes, err := json.Marshal(mf)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut,
		fmt.Sprintf("%s/v2/%s/manifests/%s", base, repo, tag), bytes.NewReader(mfBytes))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", OCIManifestMediaType)
	resp, err := ociDoWithAuth(ctx, client, req, mfBytes, bearerToken)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("put manifest HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if d := resp.Header.Get("Docker-Content-Digest"); d != "" {
		return d, nil
	}
	return "sha256:" + sha256Hex(mfBytes), nil
}

func ociUploadBlob(ctx context.Context, client *http.Client, base, repo, token string, data []byte) (string, error) {
	digest := "sha256:" + sha256Hex(data)
	// Skip upload if the registry already stores this immutable digest (dedup + faster retries).
	headReq, err := http.NewRequestWithContext(ctx, http.MethodHead,
		fmt.Sprintf("%s/v2/%s/blobs/%s", base, repo, digest), nil)
	if err == nil {
		if hresp, herr := ociDoWithAuth(ctx, client, headReq, nil, token); herr == nil {
			_ = hresp.Body.Close()
			if hresp.StatusCode == http.StatusOK {
				return digest, nil
			}
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		fmt.Sprintf("%s/v2/%s/blobs/uploads/", base, repo), nil)
	if err != nil {
		return "", err
	}
	resp, err := ociDoWithAuth(ctx, client, req, nil, token)
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("init upload HTTP %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", errors.New("registry did not return upload Location header")
	}
	baseURL, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	u, err := baseURL.Parse(loc)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("digest", digest)
	u.RawQuery = q.Encode()

	putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	putReq.Header.Set("Content-Type", "application/octet-stream")
	putReq.ContentLength = int64(len(data))
	putResp, err := ociDoWithAuth(ctx, client, putReq, data, token)
	if err != nil {
		return "", err
	}
	defer putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated && putResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(putResp.Body, 4096))
		return "", fmt.Errorf("put blob HTTP %d: %s", putResp.StatusCode, strings.TrimSpace(string(body)))
	}
	return digest, nil
}

// OCIPull fetches and digest-verifies a .mseal bundle from an OCI Distribution v1.1 registry.
func OCIPull(ctx context.Context, registryURL, repo, ref, bearerToken string) (*Bundle, error) {
	return OCIPullWithClient(ctx, &http.Client{Timeout: 30 * time.Second}, registryURL, repo, ref, bearerToken)
}

func OCIPullWithClient(ctx context.Context, client *http.Client, registryURL, repo, ref, bearerToken string) (*Bundle, error) {
	base := strings.TrimRight(registryURL, "/")
	repo = strings.Trim(repo, "/")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s/v2/%s/manifests/%s", base, repo, ref), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", OCIManifestMediaType)
	resp, err := ociDoWithAuth(ctx, client, req, nil, bearerToken)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("get manifest HTTP %d", resp.StatusCode)
	}
	var mf ociManifest
	if err := json.NewDecoder(resp.Body).Decode(&mf); err != nil {
		return nil, err
	}
	var layer *ociDescriptor
	for i := range mf.Layers {
		if mf.Layers[i].MediaType == OCIBundleMediaType {
			layer = &mf.Layers[i]
			break
		}
	}
	if layer == nil {
		return nil, errors.New("manifest contains no murk.seal bundle layer")
	}

	blobReq, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s/v2/%s/blobs/%s", base, repo, layer.Digest), nil)
	if err != nil {
		return nil, err
	}
	blobResp, err := ociDoWithAuth(ctx, client, blobReq, nil, bearerToken)
	if err != nil {
		return nil, err
	}
	defer blobResp.Body.Close()
	if blobResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("get blob HTTP %d", blobResp.StatusCode)
	}
	blobBytes, err := io.ReadAll(io.LimitReader(blobResp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	if "sha256:"+sha256Hex(blobBytes) != layer.Digest {
		return nil, errors.New("OCI blob digest mismatch")
	}
	var b Bundle
	if err := json.Unmarshal(blobBytes, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

// ociDoWithAuth executes req with direct Bearer auth (Artifact Registry / GHCR) and handles
// standard Docker Registry v2 `401 WWW-Authenticate: Bearer realm="...",service="...",scope="..."`.
func ociDoWithAuth(ctx context.Context, client *http.Client, req *http.Request, body []byte, bearer string) (*http.Response, error) {
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	hdr := resp.Header.Get("WWW-Authenticate")
	if !strings.HasPrefix(strings.ToLower(hdr), "bearer ") {
		return resp, nil
	}
	_ = resp.Body.Close()
	tok, err := exchangeBearerToken(ctx, client, hdr[7:], bearer)
	if err != nil || tok == "" {
		return resp, err
	}
	var br io.Reader
	if body != nil {
		br = bytes.NewReader(body)
	}
	retry, err := http.NewRequestWithContext(ctx, req.Method, req.URL.String(), br)
	if err != nil {
		return nil, err
	}
	retry.Header = req.Header.Clone()
	retry.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		retry.ContentLength = int64(len(body))
	}
	return client.Do(retry)
}

func exchangeBearerToken(ctx context.Context, client *http.Client, params, upstreamToken string) (string, error) {
	kv := map[string]string{}
	for _, part := range strings.Split(params, ",") {
		i := strings.IndexByte(part, '=')
		if i <= 0 {
			continue
		}
		kv[strings.TrimSpace(part[:i])] = strings.Trim(strings.TrimSpace(part[i+1:]), `"`)
	}
	realm := kv["realm"]
	if realm == "" {
		return "", errors.New("WWW-Authenticate missing realm")
	}
	u, err := url.Parse(realm)
	if err != nil {
		return "", err
	}
	q := u.Query()
	if s := kv["service"]; s != "" {
		q.Set("service", s)
	}
	if sc := kv["scope"]; sc != "" {
		q.Set("scope", sc)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	if upstreamToken != "" {
		req.Header.Set("Authorization", "Bearer "+upstreamToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token exchange HTTP %d", resp.StatusCode)
	}
	var out struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.Token != "" {
		return out.Token, nil
	}
	return out.AccessToken, nil
}
