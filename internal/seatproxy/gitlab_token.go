package seatproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

const maxGlabOutputBytes = 256 * 1024

type limitedWriter struct {
	buf bytes.Buffer
	max int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	origLen := len(p)
	if rem := w.max - w.buf.Len(); rem > 0 {
		if len(p) > rem {
			p = p[:rem]
		}
		_, _ = w.buf.Write(p)
	}
	return origLen, nil
}

func validGlabArg(s string) bool {
	if s == "" || len(s) > 256 || strings.HasPrefix(s, "-") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

// CommandRunner executes a host-side CLI command (injectable for tests).
type CommandRunner func(ctx context.Context, binary string, args ...string) (stdout string, stderr string, err error)

func defaultCommandRunner(ctx context.Context, binary string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, binary, args...) // #nosec G204 -- explicit validated argv without shell
	outBuf := &limitedWriter{max: maxGlabOutputBytes}
	errBuf := &limitedWriter{max: maxGlabOutputBytes}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf
	err := cmd.Run()
	return outBuf.buf.String(), errBuf.buf.String(), err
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
	repo := strings.TrimSpace(cfg.Repo)
	group := strings.TrimSpace(cfg.Group)
	host := strings.TrimSpace(cfg.Host)
	if repo == "" && group == "" {
		return nil, errors.New("seatproxy: gitlab scoped token requires repo or group")
	}
	if repo != "" && !validGlabArg(repo) {
		return nil, errors.New("seatproxy: invalid gitlab repo argument")
	}
	if group != "" && !validGlabArg(group) {
		return nil, errors.New("seatproxy: invalid gitlab group argument")
	}
	if host != "" && !validGlabArg(host) {
		return nil, errors.New("seatproxy: invalid gitlab host argument")
	}
	name := strings.TrimSpace(cfg.TokenName)
	if !validGlabArg(name) {
		return nil, errors.New("seatproxy: invalid gitlab token_name argument")
	}
	scope := strings.TrimSpace(cfg.Scope)
	if scope == "" {
		scope = "read_repository,read_api"
	} else if !validGlabArg(scope) {
		return nil, errors.New("seatproxy: invalid gitlab scope argument")
	}
	role := strings.TrimSpace(cfg.Role)
	if role == "" {
		role = "reporter"
	} else if !validGlabArg(role) {
		return nil, errors.New("seatproxy: invalid gitlab role argument")
	}
	dur := strings.TrimSpace(cfg.Duration)
	if dur == "" {
		dur = "24h"
	} else if !validGlabArg(dur) {
		return nil, errors.New("seatproxy: invalid gitlab duration argument")
	}
	run := cfg.Run
	if run == nil {
		run = defaultCommandRunner
	}

	baseArgs := func(subcmd string) []string {
		args := []string{"token", subcmd}
		if repo != "" {
			repoArg := repo
			if host != "" && !strings.EqualFold(host, "gitlab.com") {
				repoArg = host + "/" + repoArg
			}
			args = append(args, "--repo", repoArg)
		} else {
			args = append(args, "--group", group)
		}
		return args
	}

	mintFn := func(ctx context.Context) (string, error) {
		args := append(baseArgs("create"), "--scope", scope, "--access-level", role, "--duration", dur, "--", name)
		stdout, _, err := run(ctx, "glab", args...)
		if err != nil {
			return "", fmt.Errorf("seatproxy: glab token create failed: %w", err)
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
		args := append(baseArgs("revoke"), "--", name)
		_, _, err := run(ctx, "glab", args...)
		if err != nil {
			return fmt.Errorf("seatproxy: glab token revoke failed: %w", err)
		}
		return nil
	}

	return NewDynamicTokenSource("gitlab_scoped:"+name, mintFn, revokeFn)
}
