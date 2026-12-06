package seal_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"time"

	seal "github.com/murk-security/murk-seal"
)

func ExampleNewMiddleware() {
	ctx := context.Background()
	engine, err := seal.NewEngine(ctx, seal.DefaultLimits(), nil)
	if err != nil {
		panic(err)
	}
	defer engine.Close(ctx)

	// Load and compile a prebuilt cross-tenant invoice IDOR guard.
	bundle, err := seal.ReadBundleFile(filepath.Join("cmd", "murk-seal", "demo_idor.mseal"))
	if err != nil {
		panic(err)
	}
	rawWasm, err := base64.StdEncoding.DecodeString(bundle.WasmB64)
	if err != nil {
		panic(err)
	}
	compiled, err := engine.Compile(ctx, rawWasm, bundle.Manifest.Limits)
	if err != nil {
		panic(err)
	}
	defer compiled.Close(ctx)

	manifest := bundle.Manifest
	manifest.ExpiresAt = time.Time{}

	type workspaceKey struct{}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/invoices/inv_100", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"inv_100","workspaceId":"ws_alice"}`))
	})
	mux.HandleFunc("/api/invoices/inv_200", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"inv_200","workspaceId":"ws_bob"}`))
	})

	handler := seal.NewMiddleware(seal.MiddlewareConfig{
		Engine: engine,
		Guards: []seal.Guard{{Manifest: manifest, Compiled: compiled}},
		ExtractIdentity: func(ctx context.Context) map[string]any {
			if ws, ok := ctx.Value(workspaceKey{}).(string); ok {
				return map[string]any{"ws_id": ws}
			}
			return nil
		},
	})(mux)

	for _, path := range []string{"/api/invoices/inv_100", "/api/invoices/inv_200"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req = req.WithContext(context.WithValue(req.Context(), workspaceKey{}, "ws_alice"))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		fmt.Printf("%s -> %d\n", path, rec.Code)
	}
	// Output:
	// /api/invoices/inv_100 -> 200
	// /api/invoices/inv_200 -> 404
}
