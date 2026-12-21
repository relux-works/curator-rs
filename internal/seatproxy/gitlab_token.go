package seatproxy

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// CommandRunner executes a host-side CLI command (injectable for tests).
type CommandRunner func(ctx context.Context, binary string, args ...string) (stdout string, stderr string, err error)

func defaultCommandRunner(ctx context.Context, binary string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, binary, args...) // #nosec G204 -- explicit validated argv without shell
	var outBuf, errBuf strings.Builder
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

// GitLabScopedTokenConfig configures host-side scoped Project/Group Access Token
// minting & revocation via `glab token create` / `glab token revoke`.
type GitLabScopedTokenConfig struct {
	Host      string        // e.g. "gitlab.com"
	Repo      string        // e.g. "group/project" (project token) or "" if Group is set
	Group     string        // optional group path for group access token
	TokenName string        // unique descriptive name e.g. "curator-seat-<seat>"
	Scope     string        // e.g. "read_repository,read_api" or "write_repository,api"
	Role      string        // e.g. "developer" or "reporter"
	Duration  string        // e.g. "24h"
	Run       CommandRunner // optional override for hermetic testing
}

// NewGitLabScopedTokenSource creates a DynamicTokenSource that mints a narrow
// GitLab Project/Group Access Token on first use in host RAM and revokes it on
// Revoke(ctx) (leaving zero real tokens in the seat).
func NewGitLabScopedTokenSource(cfg GitLabScopedTokenConfig) (*DynamicTokenSource, error) {
	if strings.TrimSpace(cfg.Repo) == "" && strings.TrimSpace(cfg.Group) == "" {
		return nil, errors.New("seatproxy: gitlab scoped token requires repo or group")
	}
	name := strings.TrimSpace(cfg.TokenName)
	if name == "" {
		return nil, errors.New("seatproxy: gitlab scoped token requires token_name")
	}
	scope := strings.TrimSpace(cfg.Scope)
	if scope == "" {
		scope = "read_repository,read_api"
	}
	role := strings.TrimSpace(cfg.Role)
	if role == "" {
		role = "reporter"
	}
	dur := strings.TrimSpace(cfg.Duration)
	if dur == "" {
		dur = "24h"
	}
	run := cfg.Run
	if run == nil {
		run = defaultCommandRunner
	}

	baseArgs := func(subcmd string) []string {
		args := []string{"token", subcmd}
		if strings.TrimSpace(cfg.Repo) != "" {
			repoArg := strings.TrimSpace(cfg.Repo)
			if h := strings.TrimSpace(cfg.Host); h != "" && !strings.EqualFold(h, "gitlab.com") {
				repoArg = h + "/" + repoArg
			}
			args = append(args, "--repo", repoArg)
		} else {
			args = append(args, "--group", strings.TrimSpace(cfg.Group))
		}
		return args
	}

	mintFn := func(ctx context.Context) (string, error) {
		args := append(baseArgs("create"), "--scope", scope, "--access-level", role, "--duration", dur, name)
		stdout, stderr, err := run(ctx, "glab", args...)
		if err != nil {
			return "", fmt.Errorf("seatproxy: glab token create failed: %w (%s)", err, strings.TrimSpace(stderr))
		}
		tok := strings.TrimSpace(stdout)
		if tok == "" {
			return "", errors.New("seatproxy: glab token create returned empty output")
		}
		// glab prints the raw token on the last non-empty line.
		lines := strings.Split(tok, "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			if l := strings.TrimSpace(lines[i]); l != "" {
				return l, nil
			}
		}
		return tok, nil
	}

	revokeFn := func(ctx context.Context, _ string) error {
		args := append(baseArgs("revoke"), name)
		_, stderr, err := run(ctx, "glab", args...)
		if err != nil {
			return fmt.Errorf("seatproxy: glab token revoke failed: %w (%s)", err, strings.TrimSpace(stderr))
		}
		return nil
	}

	return NewDynamicTokenSource("gitlab_scoped:"+name, mintFn, revokeFn)
}
