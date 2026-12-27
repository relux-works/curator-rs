package seatplugins

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/relux-works/curator-rs/internal/seatprobe"
)

func httpsRepoURL(host, repo string) string {
	return fmt.Sprintf("https://%s/%s.git", strings.TrimSpace(host), strings.Trim(strings.TrimSpace(repo), "/"))
}

func repoCloneTarget(seatHome, cloneDir, repo string) string {
	return filepath.Join(filepath.Clean(seatHome), filepath.FromSlash(cloneDir), filepath.FromSlash(repo))
}

func zeroSecretOptsForSeat(cfg seatprobe.SeatConfig, host string, apply bool, rt Runtime) seatprobe.ZeroSecretOptions {
	opts := seatprobe.ZeroSecretOptions{
		SeatName: cfg.Seat,
		SeatUser: cfg.User,
		SeatHome: cfg.Home,
		GitHosts: []string{host},
		Apply:    apply,
		GetEUID:  rt.GetEUID,
	}
	if cfg.ZeroSecret != nil {
		opts.ProxyURL = cfg.ZeroSecret.ProxyURL
		opts.CABundlePath = cfg.ZeroSecret.CABundlePath
		opts.SignSocket = cfg.ZeroSecret.SignSocket
		opts.SigningPubKey = cfg.ZeroSecret.SigningPubKey
		opts.GitUserName = cfg.ZeroSecret.GitUserName
		opts.GitUserEmail = cfg.ZeroSecret.GitUserEmail
	}
	return opts
}

func seatProxyGitEnv(cfg seatprobe.SeatConfig) []string {
	var env []string
	if cfg.ZeroSecret != nil {
		if cfg.ZeroSecret.ProxyURL != "" {
			env = append(env, "HTTPS_PROXY="+cfg.ZeroSecret.ProxyURL, "HTTP_PROXY="+cfg.ZeroSecret.ProxyURL)
		}
		if cfg.ZeroSecret.CABundlePath != "" {
			env = append(env, "SSL_CERT_FILE="+cfg.ZeroSecret.CABundlePath, "GIT_SSL_CAINFO="+cfg.ZeroSecret.CABundlePath)
		}
		if cfg.ZeroSecret.SignSocket != "" {
			env = append(env, "SSH_AUTH_SOCK="+cfg.ZeroSecret.SignSocket)
		}
	}
	env = append(env,
		"GH_TOKEN=hwproxy_dummy_gh",
		"GITLAB_TOKEN=hwproxy_dummy_gl",
		"AXILOOM_TOKEN=hwproxy_dummy_axiloom",
	)
	return env
}

// provisionZeroSecretGitHost configures zero-secret HTTPS proxy + sign.sock
// git settings inside cfg.Home (ZERO SSH private keys, ZERO Deploy Keys,
// ZERO real tokens on seat disk) and optionally clones/fetches repos over HTTPS.
func provisionZeroSecretGitHost(ctx context.Context, rt Runtime, cfg seatprobe.SeatConfig, pluginName string, pcfg seatprobe.GitHostPluginConfig, apply bool) (PluginReport, error) {
	rep := PluginReport{
		Plugin:  pluginName,
		Action:  "provision",
		Applied: apply,
		OK:      true,
		Steps:   []PluginStep{},
	}
	if !apply {
		rep.Action = "plan"
	}

	zsRep, err := seatprobe.ProvisionZeroSecret(zeroSecretOptsForSeat(cfg, pcfg.Host, apply, rt))
	if err != nil {
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}
	for _, st := range zsRep.Steps {
		rep.Steps = append(rep.Steps, PluginStep{
			Name:    st.Name,
			Status:  st.Status,
			Command: st.Command,
			Detail:  st.Detail,
		})
	}

	for _, repo := range pcfg.Repos {
		if !pcfg.Clone {
			continue
		}
		if !apply {
			rep.Steps = append(rep.Steps, PluginStep{
				Name:    "git_clone:" + repo,
				Status:  "planned",
				Command: []string{"git", "clone", httpsRepoURL(pcfg.Host, repo), repoCloneTarget(cfg.Home, pcfg.CloneDir, repo)},
				Detail:  fmt.Sprintf("zero-secret HTTPS clone via curator-proxy (access=%s)", pcfg.Access),
			})
			continue
		}
		if cerr := cloneOrFetchRepoHTTPSAsSeat(ctx, rt, cfg, pcfg.Host, repo, pcfg.CloneDir, &rep.Steps); cerr != nil {
			rep.OK = false
			rep.Error = cerr.Error()
			return rep, cerr
		}
	}

	if apply {
		if lerr := checkLegacyUnmigratedPluginState(cfg.Home, cfg.User); lerr != nil {
			rep.OK = false
			rep.Error = lerr.Error()
			rep.Steps = append(rep.Steps, PluginStep{Name: "plugin_state_save", Status: "error", Detail: rep.Error})
			return rep, lerr
		}
		state, serr := LoadPluginState(cfg.Home, cfg.User, rt.ReadFile)
		if serr != nil {
			rep.OK = false
			rep.Error = fmt.Sprintf("loading plugin state: %v", serr)
			rep.Steps = append(rep.Steps, PluginStep{Name: "plugin_state_save", Status: "error", Detail: rep.Error})
			return rep, serr
		}
		entry := state.Plugins[pluginName]
		entry.KeyPath = zsRep.PubKeyPath
		state.Plugins[pluginName] = entry
		if werr := SavePluginStateFor(cfg.Home, cfg.User, state); werr != nil {
			rep.OK = false
			rep.Error = fmt.Sprintf("saving plugin state: %v", werr)
			rep.Steps = append(rep.Steps, PluginStep{Name: "plugin_state_save", Status: "error", Detail: rep.Error})
			return rep, werr
		}
	}
	return rep, nil
}

func cloneOrFetchRepoHTTPSAsSeat(ctx context.Context, rt Runtime, cfg seatprobe.SeatConfig, host, repo, cloneDir string, steps *[]PluginStep) error {
	target := repoCloneTarget(cfg.Home, cloneDir, repo)
	remoteURL := httpsRepoURL(host, repo)
	env := seatProxyGitEnv(cfg)

	_, checkRes, _ := rt.RunAsSeat(ctx, cfg, env, "/bin/sh", "-c", `test -d "$1/.git"`, "_", target)
	if checkRes.ExitCode == 0 {
		spec, res, rerr := rt.RunAsSeat(ctx, cfg, env, "git", "-C", target, "fetch", "--prune", "origin")
		if rerr != nil || res.ExitCode != 0 {
			detail := seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 240)
			if rerr != nil {
				detail = rerr.Error()
			}
			*steps = append(*steps, PluginStep{Name: "git_fetch:" + repo, Status: "error", Command: append([]string{spec.Binary}, spec.Args...), Detail: detail})
			return fmt.Errorf("git fetch %s failed: %s", repo, detail)
		}
		*steps = append(*steps, PluginStep{Name: "git_fetch:" + repo, Status: "applied", Command: append([]string{spec.Binary}, spec.Args...), Detail: target})
		return nil
	}

	parent := filepath.Dir(target)
	_, mkRes, mkErr := rt.RunAsSeat(ctx, cfg, env, "mkdir", "-p", parent)
	if mkErr != nil || mkRes.ExitCode != 0 {
		detail := seatprobe.TruncateExcerpt(mkRes.Stderr+mkRes.Stdout, 200)
		if mkErr != nil {
			detail = mkErr.Error()
		}
		*steps = append(*steps, PluginStep{Name: "git_clone:" + repo, Status: "error", Detail: "mkdir failed: " + detail})
		return fmt.Errorf("mkdir %s failed: %s", parent, detail)
	}

	spec, res, rerr := rt.RunAsSeat(ctx, cfg, env, "git", "clone", remoteURL, target)
	if rerr != nil || res.ExitCode != 0 {
		detail := seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 240)
		if rerr != nil {
			detail = rerr.Error()
		}
		*steps = append(*steps, PluginStep{Name: "git_clone:" + repo, Status: "error", Command: append([]string{spec.Binary}, spec.Args...), Detail: detail})
		return fmt.Errorf("git clone %s failed: %s", repo, detail)
	}
	*steps = append(*steps, PluginStep{Name: "git_clone:" + repo, Status: "applied", Command: append([]string{spec.Binary}, spec.Args...), Detail: target})
	return nil
}

func verifyGitHostAsSeat(ctx context.Context, rt Runtime, cfg seatprobe.SeatConfig, pluginName string, pcfg seatprobe.GitHostPluginConfig) (PluginReport, error) {
	rep := PluginReport{
		Plugin: pluginName,
		Action: "verify",
		OK:     true,
		Steps:  []PluginStep{},
	}
	failStep := func(name string, cmd []string, detail string) {
		rep.OK = false
		if rep.Error == "" {
			rep.Error = fmt.Sprintf("%s: %s", name, detail)
		}
		rep.Steps = append(rep.Steps, PluginStep{Name: name, Status: "fail", Command: cmd, Detail: detail})
	}

	// 1. Zero-secret check: verify zero private keys or real tokens exist inside seat home.
	if findings, serr := seatprobe.ScanSeatForSecrets(cfg.Home); serr != nil {
		failStep("zero_secrets_in_seat", nil, fmt.Sprintf("secret scan failed: %v", serr))
	} else if len(findings) > 0 {
		failStep("zero_secrets_in_seat", nil, fmt.Sprintf("found %d prohibited secret(s) in seat home", len(findings)))
	} else {
		rep.Steps = append(rep.Steps, PluginStep{Name: "zero_secrets_in_seat", Status: "pass", Detail: "0 private keys / real tokens in seat home"})
	}

	// 2. Verify .gitconfig configures insteadOf https:// and dummy credential helper.
	gitCfgPath := filepath.Join(filepath.Clean(cfg.Home), ".gitconfig")
	env := seatProxyGitEnv(cfg)
	_, cfgRes, cerr := rt.RunAsSeat(ctx, cfg, env, "/bin/sh", "-c", `grep -q "insteadOf = git@$2:" "$1" && grep -q "hwproxy_dummy_git" "$1"`, "_", gitCfgPath, pcfg.Host)
	if cerr != nil || cfgRes.ExitCode != 0 {
		failStep("zero_secret_gitconfig", nil, fmt.Sprintf("%s missing insteadOf/hwproxy_dummy_git for %s", gitCfgPath, pcfg.Host))
	} else {
		rep.Steps = append(rep.Steps, PluginStep{Name: "zero_secret_gitconfig", Status: "pass", Detail: fmt.Sprintf("%s configured for HTTPS proxy (%s)", gitCfgPath, pcfg.Host)})
	}

	// 3. Verify HTTPS proxy access via `git ls-remote` AS seat user for every configured repo.
	for _, repo := range pcfg.Repos {
		remoteURL := httpsRepoURL(pcfg.Host, repo)
		spec, res, rerr := rt.RunAsSeat(ctx, cfg, env, "git", "ls-remote", remoteURL, "HEAD")
		cmd := append([]string{spec.Binary}, spec.Args...)
		if rerr != nil || res.ExitCode != 0 {
			detail := seatprobe.TruncateExcerpt(res.Stderr+res.Stdout, 240)
			if rerr != nil {
				detail = rerr.Error()
			}
			failStep("git_ls_remote:"+repo, cmd, fmt.Sprintf("exit=%d %s", res.ExitCode, detail))
		} else {
			rep.Steps = append(rep.Steps, PluginStep{
				Name:    "git_ls_remote:" + repo,
				Status:  "pass",
				Command: cmd,
				Detail:  seatprobe.TruncateExcerpt(res.Stdout, 120),
			})
		}

		if pcfg.Clone {
			target := repoCloneTarget(cfg.Home, pcfg.CloneDir, repo)
			fspec, fres, ferr := rt.RunAsSeat(ctx, cfg, env, "git", "-C", target, "ls-remote", "--exit-code", "origin", "HEAD")
			fcmd := append([]string{fspec.Binary}, fspec.Args...)
			if ferr != nil || fres.ExitCode != 0 {
				detail := seatprobe.TruncateExcerpt(fres.Stderr+fres.Stdout, 240)
				if ferr != nil {
					detail = ferr.Error()
				}
				failStep("git_clone_check:"+repo, fcmd, fmt.Sprintf("exit=%d %s", fres.ExitCode, detail))
			} else {
				rep.Steps = append(rep.Steps, PluginStep{
					Name:    "git_clone_check:" + repo,
					Status:  "pass",
					Command: fcmd,
					Detail:  target,
				})
			}
		}
	}

	if !rep.OK {
		return rep, fmt.Errorf("seatplugins(%s): %s", pluginName, rep.Error)
	}
	return rep, nil
}
