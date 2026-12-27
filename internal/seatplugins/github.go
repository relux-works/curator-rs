package seatplugins

import (
	"context"
	"fmt"
	"strings"

	"github.com/relux-works/curator-rs/internal/seatprobe"
)

const GitHubPluginName = "github"

// GitHubPlugin provisions zero-secret GitHub HTTPS proxy configuration +
// host-side sign.sock commit signing (ZERO Deploy Keys, ZERO SSH private keys,
// ZERO real tokens inside seat homes). Revoke also cleans up any legacy Gate-4
// deploy keys persisted in .curator-seat-plugins.json.
type GitHubPlugin struct {
	rt Runtime
}

// NewGitHubPlugin creates a GitHub SeatPlugin backed by rt.
func NewGitHubPlugin(rt Runtime) *GitHubPlugin {
	return &GitHubPlugin{rt: rt.normalized()}
}

func (*GitHubPlugin) Name() string { return GitHubPluginName }

func (*GitHubPlugin) Enabled(cfg seatprobe.SeatConfig) bool {
	return cfg.Plugins != nil && cfg.Plugins.GitHub != nil && len(cfg.Plugins.GitHub.Repos) > 0
}

func ghRepoSpec(host, repo string) string {
	h := strings.TrimSpace(host)
	r := strings.TrimSpace(repo)
	if h == "" || strings.EqualFold(h, "github.com") {
		return r
	}
	return h + "/" + r
}

func (p *GitHubPlugin) Plan(cfg seatprobe.SeatConfig) PluginReport {
	cfg = cfg.WithDefaults()
	if !p.Enabled(cfg) {
		return PluginReport{Plugin: GitHubPluginName, Action: "plan", OK: true, Steps: []PluginStep{}}
	}
	rep, _ := provisionZeroSecretGitHost(context.Background(), p.rt, cfg, GitHubPluginName, *cfg.Plugins.GitHub, false)
	return rep
}

func (p *GitHubPlugin) Provision(ctx context.Context, cfg seatprobe.SeatConfig, apply bool) (PluginReport, error) {
	cfg = cfg.WithDefaults()
	if !p.Enabled(cfg) {
		return PluginReport{Plugin: GitHubPluginName, Action: "provision", Applied: apply, OK: true, Steps: []PluginStep{}}, nil
	}
	rep, err := provisionZeroSecretGitHost(ctx, p.rt, cfg, GitHubPluginName, *cfg.Plugins.GitHub, apply)
	if !apply {
		rep.Action = "provision"
	}
	return rep, err
}

func (p *GitHubPlugin) Verify(ctx context.Context, cfg seatprobe.SeatConfig) (PluginReport, error) {
	cfg = cfg.WithDefaults()
	if !p.Enabled(cfg) {
		return PluginReport{Plugin: GitHubPluginName, Action: "verify", OK: true}, nil
	}
	return verifyGitHostAsSeat(ctx, p.rt, cfg, GitHubPluginName, *cfg.Plugins.GitHub)
}

func (p *GitHubPlugin) Revoke(ctx context.Context, cfg seatprobe.SeatConfig, apply bool) (PluginReport, error) {
	cfg = cfg.WithDefaults()
	state, lerr := LoadPluginState(cfg.Home, cfg.User, p.rt.ReadFile)
	if lerr != nil {
		rep := PluginReport{Plugin: GitHubPluginName, Action: "revoke", Applied: apply, OK: false, Error: lerr.Error(), Steps: []PluginStep{}}
		return rep, lerr
	}
	return p.revokeWithState(ctx, cfg, apply, &state)
}

func (p *GitHubPlugin) revokeWithState(ctx context.Context, cfg seatprobe.SeatConfig, apply bool, state *PluginState) (PluginReport, error) {
	cfg = cfg.WithDefaults()
	rep := PluginReport{
		Plugin:  GitHubPluginName,
		Action:  "revoke",
		Applied: apply,
		OK:      true,
		Steps:   []PluginStep{},
	}
	records := state.Plugins[GitHubPluginName].DeployKeys
	if len(records) == 0 {
		rep.Steps = append(rep.Steps, PluginStep{
			Name:   "zero_secret_revoke",
			Status: "skipped",
			Detail: "zero-secret proxy mode holds no on-seat deploy keys (revoke host proxy rule / token)",
		})
		return rep, nil
	}

	for _, rec := range records {
		if rec.KeyID == "" {
			continue
		}
		if verr := validateDeployKeyRecord(rec); verr != nil {
			rep.OK = false
			rep.Error = verr.Error()
			return rep, verr
		}
	}

	if !apply {
		for _, rec := range records {
			rep.Steps = append(rep.Steps, PluginStep{
				Name:    "legacy_deploy_key_delete:" + rec.Repo,
				Status:  "planned",
				Command: []string{"gh", "repo", "deploy-key", "delete", "-R", ghRepoSpec(rec.Host, rec.Repo), "--", rec.KeyID},
			})
		}
		return rep, nil
	}

	var remaining []DeployKeyRecord
	for _, rec := range records {
		if rec.KeyID == "" {
			continue
		}
		spec, res := p.rt.RunAsOperator(ctx, "gh", "repo", "deploy-key", "delete", "-R", ghRepoSpec(rec.Host, rec.Repo), "--", rec.KeyID)
		if res.ExitCode != 0 {
			combined := strings.ToLower(res.Stderr + res.Stdout)
			if strings.Contains(combined, "404") || strings.Contains(combined, "not found") {
				rep.Steps = append(rep.Steps, PluginStep{Name: "legacy_deploy_key_delete:" + rec.Repo, Status: "skipped", Detail: "already deleted"})
				continue
			}
			rep.OK = false
			rep.Error = fmt.Sprintf("gh deploy-key delete %s (%s) failed: %s", rec.Repo, rec.KeyID, seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 240))
			rep.Steps = append(rep.Steps, PluginStep{Name: "legacy_deploy_key_delete:" + rec.Repo, Status: "error", Command: append([]string{spec.Binary}, spec.Args...), Detail: rep.Error})
			remaining = append(remaining, rec)
			continue
		}
		rep.Steps = append(rep.Steps, PluginStep{Name: "legacy_deploy_key_delete:" + rec.Repo, Status: "revoked", Command: append([]string{spec.Binary}, spec.Args...), Detail: "key_id=" + rec.KeyID})
	}

	entry := state.Plugins[GitHubPluginName]
	entry.DeployKeys = remaining
	state.Plugins[GitHubPluginName] = entry
	if serr := SavePluginStateFor(cfg.Home, cfg.User, *state); serr != nil {
		rep.OK = false
		if rep.Error == "" {
			rep.Error = fmt.Sprintf("saving plugin state: %v", serr)
		}
		rep.Steps = append(rep.Steps, PluginStep{Name: "plugin_state_save", Status: "error", Detail: serr.Error()})
		return rep, serr
	}

	if !rep.OK {
		return rep, fmt.Errorf("%s", rep.Error)
	}
	return rep, nil
}
