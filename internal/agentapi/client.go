package agentapi

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/relux-works/curator-rs/internal/agentquery"
	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/envprofile"
	"github.com/relux-works/curator-rs/internal/envregistry"
	"github.com/relux-works/curator-rs/internal/machineconfig"
)

// ClientOptions configures the everyday haligward Agent-Facing API schema.
type ClientOptions struct {
	Config               *config.Config
	ConfigPath           string
	PathOverride         *string
	SanctuarySessionsDir string
}

var (
	runtimeDefaultCols     = []string{"id", "enabled", "binary", "binary_available", "effective_credential_store", "models", "tiers"}
	tierDefaultCols        = []string{"tier", "targets"}
	profileDefaultCols     = []string{"name", "current", "source_kind", "lock_hash", "scoped_for"}
	environmentDefaultCols = []string{"profile", "harness", "exists", "credential_store", "effective_credential_store", "isolation", "home"}
	sessionDefaultCols     = []string{"execution", "adapter", "mode", "model", "reasoning", "input_state", "goal_state", "active"}
)

func NewClientSchema(o ClientOptions) *agentquery.Schema[map[string]any] {
	s := agentquery.NewSchema[map[string]any]()
	allFields := strings.Fields(
		"id alias enabled configured binary binary_available adapter credential_store effective_credential_store models allowed_models tiers notes " +
			"name current source_kind lock_hash scoped_for " +
			"profile harness home exists isolation " +
			"execution mode vendor model reasoning input_state goal_state active " +
			"tier targets",
	)
	for _, f := range allFields {
		key := f
		s.Field(key, func(m map[string]any) any { return m[key] })
	}
	s.Preset("minimal", "id", "enabled", "binary_available", "models")
	s.Preset("overview", runtimeDefaultCols...)
	s.Preset("full", "id", "alias", "enabled", "configured", "binary", "binary_available", "adapter", "credential_store", "effective_credential_store", "allowed_models", "tiers", "notes")

	s.OperationWithMetadata("runtimes", func(ctx agentquery.OperationContext[map[string]any]) (any, error) {
		allRaw, hasAll := argVal(ctx.Statement.Args, "all")
		enabledRaw, hasEnabled := argVal(ctx.Statement.Args, "enabled")
		all := hasAll && parseBool(allRaw)
		if hasEnabled && !parseBool(enabledRaw) {
			all = true
		}
		rows := buildRuntimeRows(o.Config, all, o.PathOverride, ctx.Statement.Args)
		return projectRows(ctx, rows, runtimeDefaultCols), nil
	}, agentquery.OperationMetadata{
		Description: "Inspect host-configured harnesses, local binary availability, models, tiers, and effective credential stores.",
		Parameters: []agentquery.ParameterDef{
			{Name: "enabled", Type: "bool", Optional: true, Description: "Filter by enabled state"},
			{Name: "harness", Type: "string", Optional: true, Description: "Filter by canonical harness ID or CLI alias"},
			{Name: "tier", Type: "string", Optional: true, Description: "Filter harnesses serving a model tier"},
			{Name: "available", Type: "bool", Optional: true, Description: "Filter by binary availability on PATH"},
			{Name: "all", Type: "bool", Optional: true, Description: "Include disabled and unconfigured registered harnesses"},
		},
		Examples: []string{`runtimes()`, `runtimes() { minimal }`, `runtimes(tier=lead) { id binary models }`, `runtimes(all=true) { id enabled binary_available }`},
	})

	s.OperationWithMetadata("tiers", func(ctx agentquery.OperationContext[map[string]any]) (any, error) {
		guide := machineconfig.BuildRuntimeGuide(o.Config, false, o.PathOverride)
		wantTier, hasTier := argOrPos(ctx.Statement.Args, "tier", 0)
		rows := make([]map[string]any, 0, len(config.RuntimeModelTiers))
		for _, tier := range config.RuntimeModelTiers {
			if hasTier && tier != wantTier {
				continue
			}
			rows = append(rows, map[string]any{"tier": tier, "targets": guide.Tiers[tier]})
		}
		return projectRows(ctx, rows, tierDefaultCols), nil
	}, agentquery.OperationMetadata{
		Description: "Show enabled model tier routing across locally enabled harnesses.",
		Parameters:  []agentquery.ParameterDef{{Name: "tier", Type: "string", Optional: true, Description: "Filter to a specific tier"}},
		Examples:    []string{`tiers()`, `tiers(tier=flagship)`},
	})

	s.OperationWithMetadata("profiles", func(ctx agentquery.OperationContext[map[string]any]) (any, error) {
		if o.Config == nil {
			return []map[string]any{}, nil
		}
		infos, err := envprofile.List(o.Config.Home())
		if err != nil {
			return nil, err
		}
		wantName, hasName := argOrPos(ctx.Statement.Args, "name", 0)
		rows := make([]map[string]any, 0, len(infos))
		for _, info := range infos {
			if hasName && info.Name != wantName {
				continue
			}
			scoped := info.ScopedFor
			if scoped == nil {
				scoped = []string{}
			}
			rows = append(rows, map[string]any{
				"name":        info.Name,
				"current":     info.Current,
				"source_kind": info.Source.Kind,
				"lock_hash":   info.LockHash,
				"scoped_for":  scoped,
			})
		}
		return projectRows(ctx, rows, profileDefaultCols), nil
	}, agentquery.OperationMetadata{
		Description: "List installed profiles and active profile markers.",
		Parameters:  []agentquery.ParameterDef{{Name: "name", Type: "string", Optional: true, Description: "Filter to a single profile name"}},
		Examples:    []string{`profiles()`, `profiles() { name current }`},
	})

	s.OperationWithMetadata("environments", func(ctx agentquery.OperationContext[map[string]any]) (any, error) {
		if o.Config == nil {
			return []map[string]any{}, nil
		}
		infos, err := envprofile.List(o.Config.Home())
		if err != nil {
			return nil, err
		}
		wantProf, hasProf := argVal(ctx.Statement.Args, "profile")
		wantHarness, hasHarness := argVal(ctx.Statement.Args, "harness")
		if hasHarness {
			wantHarness = envregistry.NormalizeEnvID(wantHarness)
		}
		machine := machineconfig.MachineFromConfig(o.Config)
		ids := sortedRegistryIDs()
		rows := []map[string]any{}
		for _, info := range infos {
			if hasProf && info.Name != wantProf {
				continue
			}
			for _, id := range ids {
				if hasHarness && id != wantHarness {
					continue
				}
				homeDir := envprofile.ManagedHomeDir(o.Config.Home(), info.Name, id)
				_, statErr := os.Stat(homeDir)
				exists := statErr == nil
				if !exists && !hasProf && !hasHarness {
					continue
				}
				adapter, _ := envregistry.ByID(id)
				sel, _ := machine.CredentialStoreFor(info.Name, id)
				iso := ""
				if pMap := machine.Isolation[info.Name]; pMap != nil && pMap[id] != "" {
					iso = pMap[id]
				} else if dMap := machine.Isolation[envregistry.CredentialStoreDefaultProfile]; dMap != nil && dMap[id] != "" {
					iso = dMap[id]
				}
				rows = append(rows, map[string]any{
					"profile":                    info.Name,
					"harness":                    id,
					"home":                       homeDir,
					"exists":                     exists,
					"credential_store":           string(sel),
					"effective_credential_store": string(adapter.EffectiveCredentialStore(runtime.GOOS, sel)),
					"isolation":                  iso,
				})
			}
		}
		return projectRows(ctx, rows, environmentDefaultCols), nil
	}, agentquery.OperationMetadata{
		Description: "Inspect materialized managed environment homes, effective credential stores, and isolation.",
		Parameters: []agentquery.ParameterDef{
			{Name: "profile", Type: "string", Optional: true, Description: "Filter by profile name"},
			{Name: "harness", Type: "string", Optional: true, Description: "Filter by canonical harness ID or alias"},
		},
		Examples: []string{`environments()`, `environments(profile=default) { profile harness exists effective_credential_store }`},
	})

	s.OperationWithMetadata("sessions", func(ctx agentquery.OperationContext[map[string]any]) (any, error) {
		rows, err := readSanctuarySessions(o.SanctuarySessionsDir, ctx.Statement.Args)
		if err != nil {
			return nil, err
		}
		return projectRows(ctx, rows, sessionDefaultCols), nil
	}, agentquery.OperationMetadata{
		Description: "Read non-secret metadata for local supervised sessions (if present).",
		Parameters:  []agentquery.ParameterDef{{Name: "active", Type: "bool", Optional: true, Description: "Filter to active sessions"}},
		Examples:    []string{`sessions()`, `sessions(active=true) { execution model goal_state }`},
	})

	s.OperationWithMetadata("summary", func(agentquery.OperationContext[map[string]any]) (any, error) {
		rt := machineconfig.BuildRuntimeGuide(o.Config, false, o.PathOverride)
		profilesCount := 0
		currentProfile := ""
		schemaVersion := 0
		posture := ""
		if o.Config != nil {
			schemaVersion = o.Config.Schema
			posture = o.Config.EffectiveSecurityPosture()
			if infos, err := envprofile.List(o.Config.Home()); err == nil {
				profilesCount = len(infos)
				for _, info := range infos {
					if info.Current {
						currentProfile = info.Name
						break
					}
				}
			}
		}
		sessRows, _ := readSanctuarySessions(o.SanctuarySessionsDir, nil)
		return map[string]any{
			"host":             fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
			"config_path":      o.ConfigPath,
			"config_exists":    o.Config != nil,
			"schema_version":   schemaVersion,
			"security_posture": posture,
			"enabled_runtimes": len(rt.Harnesses),
			"profiles_count":   profilesCount,
			"current_profile":  currentProfile,
			"sessions_count":   len(sessRows),
		}, nil
	}, agentquery.OperationMetadata{
		Description: "Summarize host platform, config posture, enabled runtimes, installed profiles, and sessions.",
		Examples:    []string{`summary()`},
	})

	s.MutationWithMetadata("use_profile", func(ctx agentquery.MutationContext[map[string]any]) (any, error) {
		if o.Config == nil {
			return nil, fmt.Errorf("machine configuration is unavailable")
		}
		profile := ctx.ArgMap["profile"]
		if profile == "" {
			profile = ctx.PositionalArg()
		}
		clearScope := parseBool(ctx.ArgMap["clear"])
		envID := envregistry.NormalizeEnvID(ctx.ArgMap["env"])
		if !clearScope && profile == "" {
			return nil, fmt.Errorf("profile is required unless clear=true")
		}
		if ctx.DryRun {
			return map[string]any{"dry_run": true, "operation": "use_profile", "profile": profile, "env": envID, "clear": clearScope}, nil
		}
		entries, err := envprofile.Use(o.Config.Home(), profile, envID, "", clearScope)
		if err != nil {
			return nil, err
		}
		return map[string]any{"profile": profile, "env": envID, "clear": clearScope, "entries": len(entries)}, nil
	}, agentquery.MutationMetadata{
		Description: "Activate or clear a profile pointer for everyday work.",
		Parameters: []agentquery.ParameterDef{
			{Name: "profile", Type: "string", Required: false, Description: "Profile name (positional or named)"},
			{Name: "env", Type: "string", Required: false, Description: "Optional environment ID or alias scope"},
			{Name: "clear", Type: "bool", Required: false, Description: "Clear active selection when true"},
		},
		Destructive: false,
		Idempotent:  true,
		Examples:    []string{`use_profile(profile=default)`, `use_profile(clear=true)`},
	})

	registerClientGuides(s, o)
	return s
}

func buildRuntimeRows(cfg *config.Config, all bool, pathOverride *string, args []agentquery.Arg) []map[string]any {
	guide := machineconfig.BuildRuntimeGuide(cfg, all, pathOverride)
	rows := make([]map[string]any, 0, len(guide.Harnesses))
	for _, h := range guide.Harnesses {
		if v, ok := argVal(args, "harness"); ok && envregistry.NormalizeEnvID(v) != h.ID {
			continue
		}
		if v, ok := argVal(args, "enabled"); ok && parseBool(v) != h.Enabled {
			continue
		}
		if v, ok := argVal(args, "available"); ok && parseBool(v) != h.BinaryAvailable {
			continue
		}
		tierSet := map[string]bool{}
		models := make([]string, 0, len(h.AllowedModels))
		for _, m := range h.AllowedModels {
			models = append(models, m.ID)
			for _, t := range m.Tiers {
				tierSet[t] = true
			}
		}
		if wantTier, ok := argVal(args, "tier"); ok && !tierSet[wantTier] {
			continue
		}
		tiers := make([]string, 0, len(tierSet))
		for _, canonical := range config.RuntimeModelTiers {
			if tierSet[canonical] {
				tiers = append(tiers, canonical)
			}
		}
		rows = append(rows, map[string]any{
			"id":                         h.ID,
			"alias":                      h.Alias,
			"enabled":                    h.Enabled,
			"configured":                 h.Configured,
			"binary":                     h.Binary,
			"binary_available":           h.BinaryAvailable,
			"adapter":                    h.Adapter,
			"credential_store":           h.CredentialStore,
			"effective_credential_store": h.EffectiveCredentialStore,
			"models":                     models,
			"allowed_models":             h.AllowedModels,
			"tiers":                      tiers,
			"notes":                      h.Notes,
		})
	}
	return rows
}

func sortedRegistryIDs() []string {
	ids := make([]string, 0, len(envregistry.Registry))
	for _, a := range envregistry.Registry {
		ids = append(ids, a.ID)
	}
	sort.Strings(ids)
	return ids
}

func readSanctuarySessions(dir string, args []agentquery.Arg) ([]map[string]any, error) {
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return []map[string]any{}, nil
		}
		dir = filepath.Join(home, ".haligward", "sanctuary", "sessions")
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			dir = filepath.Join(home, ".archon", "sanctuary", "sessions")
		}
	}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return []map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	wantActiveRaw, hasActive := argVal(args, "active")
	wantActive := parseBool(wantActiveRaw)
	rows := []map[string]any{}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name(), "state.json"))
		if err != nil {
			continue
		}
		var state struct {
			Execution       string `json:"execution"`
			Adapter         string `json:"adapter"`
			Mode            string `json:"mode"`
			InputState      string `json:"input_state"`
			StopRequested   bool   `json:"stop_requested"`
			SecurityStopped bool   `json:"security_stopped"`
			Selection       struct {
				Vendor    string `json:"vendor"`
				Model     string `json:"model"`
				Reasoning string `json:"reasoning"`
			} `json:"selection"`
			Goal struct {
				State string `json:"state"`
			} `json:"goal"`
		}
		if json.Unmarshal(raw, &state) != nil {
			continue
		}
		execName := state.Execution
		if execName == "" {
			execName = entry.Name()
		}
		active := !state.StopRequested && !state.SecurityStopped
		if hasActive && active != wantActive {
			continue
		}
		rows = append(rows, map[string]any{
			"execution":   execName,
			"adapter":     state.Adapter,
			"mode":        state.Mode,
			"vendor":      state.Selection.Vendor,
			"model":       state.Selection.Model,
			"reasoning":   state.Selection.Reasoning,
			"input_state": state.InputState,
			"goal_state":  state.Goal.State,
			"active":      active,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i]["execution"].(string) < rows[j]["execution"].(string) })
	return rows, nil
}
