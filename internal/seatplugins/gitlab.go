package seatplugins

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/relux-works/curator-rs/internal/seatprobe"
)

const GitLabPluginName = "gitlab"

// GitLabPlugin provisions zero-secret GitLab HTTPS proxy configuration +
// host-side sign.sock commit signing (ZERO Deploy Keys, ZERO SSH private keys,
// ZERO real tokens inside seat homes). Revoke also cleans up any legacy Gate-4
// deploy keys persisted in .curator-seat-plugins.json.
type GitLabPlugin struct {
	rt Runtime
}

// NewGitLabPlugin creates a GitLab SeatPlugin backed by rt.
func NewGitLabPlugin(rt Runtime) *GitLabPlugin {
	return &GitLabPlugin{rt: rt.normalized()}
}

func (*GitLabPlugin) Name() string { return GitLabPluginName }

func (*GitLabPlugin) Enabled(cfg seatprobe.SeatConfig) bool {
	return cfg.Plugins != nil && cfg.Plugins.GitLab != nil && len(cfg.Plugins.GitLab.Repos) > 0
}

func gitlabProjectDeployKeysEndpoint(repo string) string {
	return fmt.Sprintf("projects/%s/deploy_keys", url.PathEscape(strings.TrimSpace(repo)))
}

func (p *GitLabPlugin) Plan(cfg seatprobe.SeatConfig) PluginReport {
	cfg = cfg.WithDefaults()
	if !p.Enabled(cfg) {
		return PluginReport{Plugin: GitLabPluginName, Action: "plan", OK: true, Steps: []PluginStep{}}
	}
	rep, _ := provisionZeroSecretGitHost(context.Background(), p.rt, cfg, GitLabPluginName, *cfg.Plugins.GitLab, false)
	return rep
}

func (p *GitLabPlugin) Provision(ctx context.Context, cfg seatprobe.SeatConfig, apply bool) (PluginReport, error) {
	cfg = cfg.WithDefaults()
	if !p.Enabled(cfg) {
		return PluginReport{Plugin: GitLabPluginName, Action: "provision", Applied: apply, OK: true, Steps: []PluginStep{}}, nil
	}
	rep, err := provisionZeroSecretGitHost(ctx, p.rt, cfg, GitLabPluginName, *cfg.Plugins.GitLab, apply)
	if !apply {
		rep.Action = "provision"
	}
	return rep, err
}

func (p *GitLabPlugin) Verify(ctx context.Context, cfg seatprobe.SeatConfig) (PluginReport, error) {
	cfg = cfg.WithDefaults()
	if !p.Enabled(cfg) {
		return PluginReport{Plugin: GitLabPluginName, Action: "verify", OK: true}, nil
	}
	return verifyGitHostAsSeat(ctx, p.rt, cfg, GitLabPluginName, *cfg.Plugins.GitLab)
}

func (p *GitLabPlugin) Revoke(ctx context.Context, cfg seatprobe.SeatConfig, apply bool) (PluginReport, error) {
	cfg = cfg.WithDefaults()
	state, lerr := LoadPluginState(cfg.Home, cfg.User, p.rt.ReadFile)
	if lerr != nil {
		rep := PluginReport{Plugin: GitLabPluginName, Action: "revoke", Applied: apply, OK: false, Error: lerr.Error(), Steps: []PluginStep{}}
		return rep, lerr
	}
	return p.revokeWithState(ctx, cfg, apply, &state)
}

func (p *GitLabPlugin) revokeWithState(ctx context.Context, cfg seatprobe.SeatConfig, apply bool, state *PluginState) (PluginReport, error) {
	cfg = cfg.WithDefaults()
	rep := PluginReport{
		Plugin:  GitLabPluginName,
		Action:  "revoke",
		Applied: apply,
		OK:      true,
		Steps:   []PluginStep{},
	}
	records := state.Plugins[GitLabPluginName].DeployKeys
	if len(records) == 0 {
		rep.Steps = append(rep.Steps, PluginStep{
			Name:   "zero_secret_revoke",
			Status: "skipped",
			Detail: "zero-secret proxy mode holds no on-seat deploy keys (revoke host proxy token)",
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
			endpoint := fmt.Sprintf("%s/%s", gitlabProjectDeployKeysEndpoint(rec.Repo), rec.KeyID)
			rep.Steps = append(rep.Steps, PluginStep{
				Name:    "legacy_deploy_key_delete:" + rec.Repo,
				Status:  "planned",
				Command: []string{"glab", "api", "--hostname", rec.Host, "--method", "DELETE", "--", endpoint},
			})
		}
		return rep, nil
	}

	var remaining []DeployKeyRecord
	for _, rec := range records {
		if rec.KeyID == "" {
			continue
		}
		endpoint := fmt.Sprintf("%s/%s", gitlabProjectDeployKeysEndpoint(rec.Repo), rec.KeyID)
		spec, res := p.rt.RunAsOperator(ctx, "glab", "api", "--hostname", rec.Host, "--method", "DELETE", "--", endpoint)
		if res.ExitCode != 0 {
			combined := strings.ToLower(res.Stderr + res.Stdout)
			if strings.Contains(combined, "404") || strings.Contains(combined, "not found") {
				rep.Steps = append(rep.Steps, PluginStep{Name: "legacy_deploy_key_delete:" + rec.Repo, Status: "skipped", Detail: "already deleted"})
				continue
			}
			rep.OK = false
			rep.Error = fmt.Sprintf("glab deploy_key delete %s (%s) failed: %s", rec.Repo, rec.KeyID, seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 240))
			rep.Steps = append(rep.Steps, PluginStep{Name: "legacy_deploy_key_delete:" + rec.Repo, Status: "error", Command: append([]string{spec.Binary}, spec.Args...), Detail: rep.Error})
			remaining = append(remaining, rec)
			continue
		}
		rep.Steps = append(rep.Steps, PluginStep{Name: "legacy_deploy_key_delete:" + rec.Repo, Status: "revoked", Command: append([]string{spec.Binary}, spec.Args...), Detail: "key_id=" + rec.KeyID})
	}

	entry := state.Plugins[GitLabPluginName]
	entry.DeployKeys = remaining
	state.Plugins[GitLabPluginName] = entry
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
