package machineconfig

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/envregistry"
)

type RuntimeGuideHarness struct {
	ID                       string                `json:"id"`
	Alias                    string                `json:"alias,omitempty"`
	Enabled                  bool                  `json:"enabled"`
	Configured               bool                  `json:"configured"`
	Binary                   string                `json:"binary"`
	BinaryAvailable          bool                  `json:"binary_available"`
	Adapter                  string                `json:"adapter"`
	CredentialStore          string                `json:"credential_store"`
	EffectiveCredentialStore string                `json:"effective_credential_store"`
	AllowedModels            []config.RuntimeModel `json:"allowed_models"`
	Notes                    string                `json:"notes,omitempty"`
}
type RuntimeGuidePayload struct {
	Schema     string                `json:"schema"`
	Configured bool                  `json:"configured"`
	Host       map[string]string     `json:"host"`
	Harnesses  []RuntimeGuideHarness `json:"harnesses"`
	Tiers      map[string][]string   `json:"tiers"`
	Setup      string                `json:"setup"`
}
type RuntimeListPayload struct {
	Schema    string                `json:"schema"`
	Harnesses []RuntimeGuideHarness `json:"harnesses"`
}

func BinaryAvailable(binary string, pathOverride *string) bool {
	if binary == "" {
		return false
	}
	if strings.ContainsRune(binary, os.PathSeparator) || filepath.IsAbs(binary) {
		i, e := os.Stat(binary)
		return e == nil && !i.IsDir() && i.Mode()&0111 != 0
	}
	if pathOverride == nil {
		_, e := exec.LookPath(binary)
		return e == nil
	}
	for _, d := range filepath.SplitList(*pathOverride) {
		if d == "" {
			continue
		}
		i, e := os.Stat(filepath.Join(d, binary))
		if e == nil && !i.IsDir() && i.Mode()&0111 != 0 {
			return true
		}
	}
	return false
}
func BuildRuntimeGuide(cfg *config.Config, all bool, path *string) RuntimeGuidePayload {
	ids := make([]string, 0, len(envregistry.Registry))
	for _, a := range envregistry.Registry {
		ids = append(ids, a.ID)
	}
	sort.Strings(ids)
	p := RuntimeGuidePayload{Schema: "haligward-runtime-guide/v1", Configured: cfg != nil && len(cfg.Runtimes) > 0, Host: map[string]string{"os": runtime.GOOS, "arch": runtime.GOARCH}, Harnesses: []RuntimeGuideHarness{}, Tiers: map[string][]string{}, Setup: "Use runtime set <harness> --enabled --model <spec> to configure local availability."}
	for _, t := range config.RuntimeModelTiers {
		p.Tiers[t] = []string{}
	}
	if cfg == nil {
		return p
	}
	for _, id := range ids {
		rt, ok := cfg.Runtimes[id]
		if !all && (!ok || !rt.Enabled) {
			continue
		}
		a, _ := envregistry.ByID(id)
		bin := rt.Binary
		if bin == "" && len(a.Probe) > 0 {
			bin = a.Probe[0]
		}
		adapter := rt.Adapter
		if adapter == "" {
			adapter = id
		}
		alias := ""
		for k, v := range envregistry.EnvAliases {
			if v == id && (alias == "" || k < alias) {
				alias = k
			}
		}
		store := envregistry.CredentialStoreNative
		if x := MachineFromConfig(cfg).CredentialStore["*"][id]; x != "" {
			store = x
		}
		models := rt.AllowedModels
		if models == nil {
			models = []config.RuntimeModel{}
		}
		h := RuntimeGuideHarness{id, alias, ok && rt.Enabled, ok, bin, BinaryAvailable(bin, path), adapter, string(store), string(a.EffectiveCredentialStore(runtime.GOOS, store)), models, rt.Notes}
		p.Harnesses = append(p.Harnesses, h)
		if h.Enabled {
			for _, m := range models {
				for _, t := range m.Tiers {
					p.Tiers[t] = append(p.Tiers[t], id+":"+m.ID)
				}
			}
		}
	}
	for k := range p.Tiers {
		sort.Strings(p.Tiers[k])
	}
	return p
}
func BuildRuntimeList(cfg *config.Config, enabledOnly bool, path *string) RuntimeListPayload {
	p := BuildRuntimeGuide(cfg, true, path)
	h := p.Harnesses[:0]
	for _, e := range p.Harnesses {
		if e.Configured && (!enabledOnly || e.Enabled) {
			h = append(h, e)
		}
	}
	return RuntimeListPayload{"haligward-runtime-list/v1", h}
}
func FormatRuntimeGuideMarkdown(p RuntimeGuidePayload, cliName string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Haligward Host Runtime Guide\n\nHost: `%s/%s`\n\n", p.Host["os"], p.Host["arch"])
	if !p.Configured {
		fmt.Fprintf(&b, "No harnesses are configured. Run `%s runtime set <harness> --enabled --model <spec>` to add local availability.\n\n", cliName)
	} else if len(p.Harnesses) == 0 {
		fmt.Fprintf(&b, "No harnesses are currently enabled. Run `%s runtime list` or `%s runtime guide --all` to inspect configured entries.\n\n", cliName, cliName)
	}
	if len(p.Harnesses) > 0 {
		b.WriteString("| Harness | Enabled | Binary | Available | Credential store | Models |\n|---|---:|---|---:|---|---|\n")
		notes := []string{}
		for _, h := range p.Harnesses {
			mods := []string{}
			for _, m := range h.AllowedModels {
				meta := []string{}
				if len(m.Tiers) > 0 {
					meta = append(meta, strings.Join(m.Tiers, ","))
				}
				if len(m.Reasoning) > 0 {
					meta = append(meta, "reasoning:"+strings.Join(m.Reasoning, ","))
				}
				x := "`" + m.ID + "`"
				if len(meta) > 0 {
					x += " [" + strings.Join(meta, "; ") + "]"
				}
				mods = append(mods, x)
				if m.Notes != "" {
					notes = append(notes, fmt.Sprintf("- **%s / `%s`:** %s", h.ID, m.ID, m.Notes))
				}
			}
			if len(mods) == 0 {
				mods = []string{"(none)"}
			}
			store := h.CredentialStore
			if store != h.EffectiveCredentialStore {
				store += " -> " + h.EffectiveCredentialStore
			}
			fmt.Fprintf(&b, "| %s | %t | `%s` | %t | %s | %s |\n", h.ID, h.Enabled, h.Binary, h.BinaryAvailable, store, strings.Join(mods, ", "))
			if h.Notes != "" {
				notes = append(notes, "- **"+h.ID+":** "+h.Notes)
			}
		}
		if len(notes) > 0 {
			b.WriteString("\n## Notes\n\n" + strings.Join(notes, "\n") + "\n")
		}
	}
	b.WriteString("\n## Tier routing\n\n")
	for _, t := range config.RuntimeModelTiers {
		x := "(none)"
		if len(p.Tiers[t]) > 0 {
			x = strings.Join(p.Tiers[t], ", ")
		}
		fmt.Fprintf(&b, "- **%s:** %s\n", t, x)
	}
	fmt.Fprintf(&b, "\nManage entries with `%s runtime list`, `set`, `enable`, `disable`, and `unset`.\n", cliName)
	return b.String()
}

func FormatRuntimeListText(p RuntimeListPayload) string {
	var b strings.Builder
	b.WriteString("HARNESS\tENABLED\tBINARY\tAVAILABLE\tMODELS\n")
	for _, e := range p.Harnesses {
		models := make([]string, 0, len(e.AllowedModels))
		for _, m := range e.AllowedModels {
			models = append(models, m.ID)
		}
		fmt.Fprintf(&b, "%s\t%t\t%s\t%t\t%s\n", e.ID, e.Enabled, e.Binary, e.BinaryAvailable, strings.Join(models, ","))
	}
	return b.String()
}

type SetRuntimeOptions struct {
	Enabled         *bool
	Binary          string
	Adapter         string
	CredentialStore string
	Models          []config.RuntimeModel
	ModelsJSON      string
	ClearModels     bool
	Notes           string
	ClearNotes      bool
	RawJSON         string
}

func runtimeEntryMap(rt config.RuntimeHarness) map[string]any {
	raw, _ := json.Marshal(rt)
	m := map[string]any{}
	_ = json.Unmarshal(raw, &m)
	return m
}

func SetRuntime(cfg *config.Config, harness string, opts SetRuntimeOptions) (config.RuntimeHarness, string, error) {
	if cfg == nil {
		return config.RuntimeHarness{}, "", fmt.Errorf("configuration is unavailable")
	}
	id := envregistry.NormalizeEnvID(harness)
	if _, e := envregistry.ByID(id); e != nil {
		return config.RuntimeHarness{}, "", usage("unknown harness %q", harness)
	}
	fieldFlags := opts.Enabled != nil || opts.Binary != "" || opts.Adapter != "" || opts.CredentialStore != "" || len(opts.Models) > 0 || opts.ModelsJSON != "" || opts.ClearModels || opts.Notes != "" || opts.ClearNotes
	if opts.RawJSON == "" && !fieldFlags {
		return config.RuntimeHarness{}, "", usage("runtime set requires at least one field flag or --json")
	}
	rt := cfg.Runtimes[id]
	if opts.RawJSON != "" {
		if fieldFlags {
			return config.RuntimeHarness{}, "", usage("--json cannot be combined with field flags")
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(opts.RawJSON), &raw); err != nil {
			return config.RuntimeHarness{}, "", usage("invalid --json object: %v", err)
		}
		parsed, err := config.Parse(map[string]any{"schema_version": config.SchemaVersion5, "skills_root": ".", "projects": map[string]any{}, "runtimes": map[string]any{id: raw}}, cfg.Path)
		if err != nil {
			return config.RuntimeHarness{}, "", UsageError{err}
		}
		rt = parsed.Runtimes[id]
	} else {
		if opts.Enabled != nil {
			rt.Enabled = *opts.Enabled
		}
		if opts.Binary != "" {
			rt.Binary = opts.Binary
		}
		if opts.Adapter != "" {
			rt.Adapter = opts.Adapter
		}
		if opts.CredentialStore != "" {
			rt.CredentialStore = envregistry.CredentialStoreSelection(opts.CredentialStore)
			if !rt.CredentialStore.Valid() {
				return rt, "", usage("invalid credential store; expected native, file, or keychain")
			}
		}
		if (opts.ClearModels && (len(opts.Models) > 0 || opts.ModelsJSON != "")) || (opts.ModelsJSON != "" && len(opts.Models) > 0) {
			return rt, "", usage("--model, --models-json, and --clear-models are mutually exclusive")
		}
		if opts.ClearModels {
			rt.AllowedModels = nil
		} else if len(opts.Models) > 0 {
			seen := make(map[string]bool, len(opts.Models))
			for _, m := range opts.Models {
				if seen[m.ID] {
					return rt, "", usage("duplicate model id %q", m.ID)
				}
				seen[m.ID] = true
			}
			rt.AllowedModels = opts.Models
		} else if opts.ModelsJSON != "" {
			var rawModels any
			if err := json.Unmarshal([]byte(opts.ModelsJSON), &rawModels); err != nil {
				return rt, "", usage("invalid --models-json value: %v", err)
			}
			entry := runtimeEntryMap(rt)
			entry["allowed_models"] = rawModels
			parsed, err := config.Parse(map[string]any{"schema_version": config.SchemaVersion5, "skills_root": ".", "projects": map[string]any{}, "runtimes": map[string]any{id: entry}}, cfg.Path)
			if err != nil {
				return rt, "", UsageError{err}
			}
			rt = parsed.Runtimes[id]
		}
		if opts.ClearNotes && opts.Notes != "" {
			return rt, "", usage("--notes and --clear-notes cannot be combined")
		}
		if opts.ClearNotes {
			rt.Notes = ""
		} else if opts.Notes != "" {
			rt.Notes = opts.Notes
		}
	}
	obj, e := config.ReadRaw(cfg.Path)
	if e != nil {
		return rt, "", e
	}
	schema, _ := obj["schema_version"].(float64)
	if schema != float64(config.SchemaVersion5) && schema != float64(config.SchemaVersion7) && schema != float64(config.StartupVerificationSchemaVersion) && schema != float64(config.SchemaVersion12) {
		config.PromoteSchemaPreservingPosture(obj, config.SchemaVersion5, cfg.EffectiveSecurityPosture())
	}
	r, _ := obj["runtimes"].(map[string]any)
	if r == nil {
		r = map[string]any{}
		obj["runtimes"] = r
	}
	r[id] = runtimeEntryMap(rt)
	if rt.CredentialStore != "" {
		env, _ := obj["environments"].(map[string]any)
		if env == nil {
			env = map[string]any{}
			obj["environments"] = env
		}
		cs, _ := env["credential_store"].(map[string]any)
		if cs == nil {
			cs = map[string]any{}
			env["credential_store"] = cs
		}
		d, _ := cs[envregistry.CredentialStoreDefaultProfile].(map[string]any)
		if d == nil {
			d = map[string]any{}
			cs[envregistry.CredentialStoreDefaultProfile] = d
		}
		d[id] = string(rt.CredentialStore)
	}
	updated, e := config.WriteRaw(cfg.Path, obj)
	if e != nil {
		return rt, "", e
	}
	return updated.Runtimes[id], id, nil
}
func ToggleRuntime(cfg *config.Config, harness string, enabled bool) (config.RuntimeHarness, string, error) {
	return SetRuntime(cfg, harness, SetRuntimeOptions{Enabled: &enabled})
}
func UnsetRuntime(cfg *config.Config, harness string) (string, error) {
	id := envregistry.NormalizeEnvID(harness)
	if _, e := envregistry.ByID(id); e != nil {
		return "", usage("unknown harness %q", harness)
	}
	obj, e := config.ReadRaw(cfg.Path)
	if e != nil {
		return "", e
	}
	r, _ := obj["runtimes"].(map[string]any)
	if _, ok := r[id]; !ok {
		return "", fmt.Errorf("runtime %q is not configured", id)
	}
	delete(r, id)
	if len(r) == 0 {
		delete(obj, "runtimes")
	}
	_, e = config.WriteRaw(cfg.Path, obj)
	return id, e
}
