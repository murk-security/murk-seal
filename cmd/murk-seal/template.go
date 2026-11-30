package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	seal "github.com/murk-security/murk-seal"
)

func cmdTemplate(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: murk-seal template <list|build|verify|rebuild> [flags]")
	}
	switch args[0] {
	case "list":
		return cmdTemplateList(args[1:])
	case "build":
		return cmdTemplateBuild(args[1:])
	case "verify":
		return cmdTemplateVerify(args[1:])
	case "rebuild":
		return cmdTemplateRebuild(args[1:])
	default:
		return fmt.Errorf("unknown template subcommand %q (want list, build, verify or rebuild)", args[0])
	}
}

func cmdTemplateList(args []string) error {
	fs := flag.NewFlagSet("template list", flag.ExitOnError)
	_ = fs.Parse(args)
	m, err := seal.LoadTemplateManifest()
	if err != nil {
		return err
	}
	return printJSON(m)
}

func cmdTemplateBuild(args []string) error {
	fs := flag.NewFlagSet("template build", flag.ExitOnError)
	name := fs.String("template", "", "template name (see `murk-seal template list`)")
	paramsJSON := fs.String("params", "", `parameters as JSON, e.g. {"fields":["[*].password_hash"]}`)
	paramsFile := fs.String("params-file", "", "file holding the parameters JSON")
	id := fs.String("id", "", "seal ID (default seal-<finding>)")
	finding := fs.String("finding", "", "finding ID")
	title := fs.String("title", "", "human title")
	tier := fs.Int("tier", 0, "seal tier (default: 1 for request templates, 2 for response templates)")
	route := fs.String("route", "", "comma-separated routes: METHOD:/prefix (or /prefix); required")
	routeMatch := fs.String("route-match", "segment", "route match mode: segment (default) | prefix")
	ttl := fs.Duration("ttl", 7*24*time.Hour, "expiry TTL")
	out := fs.String("out", "seal.mseal", "output .mseal file (unsigned, shadow mode)")
	_ = fs.Parse(args)
	if *name == "" {
		return errors.New("--template required")
	}
	raw := []byte(*paramsJSON)
	if *paramsFile != "" {
		if *paramsJSON != "" {
			return errors.New("use either --params or --params-file")
		}
		b, err := os.ReadFile(*paramsFile)
		if err != nil {
			return err
		}
		raw = b
	}
	if len(raw) == 0 {
		return errors.New("--params or --params-file required")
	}
	var p seal.TemplateParams
	dec := json.NewDecoder(bytesReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return fmt.Errorf("parse params: %w", err)
	}
	routes, err := parseRoutes(*route, *routeMatch)
	if err != nil {
		return err
	}
	sealID := *id
	if sealID == "" {
		if *finding == "" {
			return errors.New("--id or --finding required")
		}
		sealID = "seal-" + *finding
	}
	b, rep, err := seal.BuildTemplateBundle(seal.TemplateBuildOptions{
		Template: *name, Params: p, ID: sealID, FindingID: *finding, Title: *title, Tier: *tier,
		Routes: routes, TTL: *ttl,
	})
	if err != nil {
		return err
	}
	tv, err := seal.VerifyTemplateBundle(b) // self-check: the bundle re-derives
	if err != nil {
		return fmt.Errorf("self-verify: %w", err)
	}
	if err := seal.WriteBundleFile(*out, b); err != nil {
		return err
	}
	return printJSON(map[string]any{
		"out": *out, "seal_id": sealID, "template": tv.Template, "template_version": tv.TemplateVersion,
		"params": tv.Params, "params_sha256": tv.ParamsSHA256, "wasm_sha256": b.Manifest.WasmSHA256,
		"source_sha256": b.Manifest.SourceSHA256, "mode": b.Manifest.Mode, "routes": b.Manifest.Routes,
		"expires_at": b.Manifest.ExpiresAt, "verify": rep,
	})
}

func cmdTemplateVerify(args []string) error {
	fs := flag.NewFlagSet("template verify", flag.ExitOnError)
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		return errors.New("usage: murk-seal template verify <bundle.mseal>")
	}
	b, err := seal.ReadBundleFile(fs.Arg(0))
	if err != nil {
		return err
	}
	rep, err := seal.VerifyTemplateBundle(b)
	if err != nil {
		return err
	}
	return printJSON(rep)
}

// cmdTemplateRebuild compiles the embedded template sources with the pinned rustc flags and
// compares them with the published Wasm (--check, default) or writes fresh artifacts (--write).
func cmdTemplateRebuild(args []string) error {
	fs := flag.NewFlagSet("template rebuild", flag.ExitOnError)
	write := fs.String("write", "", "write wasm/ and manifest.json into this directory (maintainers)")
	anyRustc := fs.Bool("any-rustc", false, "allow a rustc other than the pinned "+seal.TemplateRustcVersion)
	_ = fs.Parse(args)
	ver, rebuilt, err := seal.RebuildTemplates(context.Background())
	if err != nil {
		return err
	}
	if !*anyRustc && !hasRustcVersion(ver, seal.TemplateRustcVersion) {
		return fmt.Errorf("%s found; templates are pinned to rustc %s (pass --any-rustc to override)", ver, seal.TemplateRustcVersion)
	}
	if *write != "" {
		if err := seal.WriteTemplateArtifacts(*write, ver, rebuilt); err != nil {
			return err
		}
	}
	type row struct {
		Name       string `json:"name"`
		WasmSHA256 string `json:"wasm_sha256"`
		Match      bool   `json:"matches_published"`
	}
	rows := make([]row, 0, len(rebuilt))
	mismatch := 0
	for _, r := range rebuilt {
		rows = append(rows, row{r.Info.Name, r.Info.WasmSHA256, r.Match})
		if !r.Match {
			mismatch++
		}
	}
	if err := printJSON(map[string]any{"rustc": ver, "templates": rows}); err != nil {
		return err
	}
	if mismatch > 0 && *write == "" {
		return fmt.Errorf("%d template(s) do not reproduce the published wasm", mismatch)
	}
	return nil
}

func hasRustcVersion(full, want string) bool {
	// "rustc 1.76.0 (07dca489a 2024-02-04)"
	var v string
	_, _ = fmt.Sscanf(full, "rustc %s", &v)
	return v == want
}
