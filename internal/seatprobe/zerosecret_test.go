package seatprobe

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProvisionZeroSecretAndScanClean(t *testing.T) {
	seatHome := filepath.Join(t.TempDir(), "fleettest")
	if err := os.MkdirAll(filepath.Join(seatHome, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Seed a legacy private key to verify ProvisionZeroSecret purges it!
	legacyPriv := filepath.Join(seatHome, ".ssh", "haligward_github_ed25519")
	if err := os.WriteFile(legacyPriv, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nlegacy\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	pubLine := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestPublicKeyOnly haligward-test"
	rep, err := ProvisionZeroSecret(ZeroSecretOptions{
		SeatName:      "fleettest",
		SeatUser:      "hw-fleettest",
		SeatHome:      seatHome,
		ProxyURL:      "http://127.0.0.1:41234",
		CABundlePath:  "/opt/curator/run/fleettest/ca-bundle.pem",
		SignSocket:    "/opt/curator/run/fleettest/sign.sock",
		SigningPubKey: pubLine,
		GitHosts:      []string{"github.com", "gitlab.example.test"},
		Apply:         true,
		GetEUID:       func() int { return 501 },
	})
	if err != nil || !rep.OK {
		t.Fatalf("ProvisionZeroSecret failed: err=%v rep=%+v", err, rep)
	}

	// Legacy private key MUST be gone!
	if _, err := os.Stat(legacyPriv); !os.IsNotExist(err) {
		t.Fatalf("expected legacy private key to be removed, stat err=%v", err)
	}
	// Signing pubkey MUST be 0444 read-only!
	pubInfo, err := os.Stat(rep.PubKeyPath)
	if err != nil || pubInfo.Mode().Perm() != 0o444 {
		t.Fatalf("expected 0444 signing pubkey, stat err=%v mode=%v", err, pubInfo.Mode())
	}
	// .gitconfig MUST configure insteadOf, dummy cred helper, and SSH signing!
	gitCfg, err := os.ReadFile(rep.GitConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"format = ssh",
		"gpgsign = true",
		"signingkey = " + rep.PubKeyPath,
		"proxy = http://127.0.0.1:41234",
		"sslCAInfo = /opt/curator/run/fleettest/ca-bundle.pem",
		"password=hwproxy_dummy_git",
		`[url "https://github.com/"]`,
		"insteadOf = git@github.com:",
		`[url "https://gitlab.example.test/"]`,
	} {
		if !strings.Contains(string(gitCfg), want) {
			t.Fatalf(".gitconfig missing %q:\n%s", want, string(gitCfg))
		}
	}
	// .zshenv MUST export SSH_AUTH_SOCK and dummy macros.
	zshenv, err := os.ReadFile(rep.ZshenvPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`SSH_AUTH_SOCK="/opt/curator/run/fleettest/sign.sock"`,
		`GH_TOKEN="hwproxy_dummy_gh"`,
		`GITLAB_TOKEN="hwproxy_dummy_gl"`,
		`AXILOOM_TOKEN="hwproxy_dummy_axiloom"`,
	} {
		if !strings.Contains(string(zshenv), want) {
			t.Fatalf(".zshenv missing %q:\n%s", want, string(zshenv))
		}
	}

	// Dummy HWPROXY files MUST pass zero_secrets_in_seat!
	dummyJWT := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"hwproxy-dummy-seat","exp":4070908800}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte("invalid-dummy-sig"))
	if err := os.WriteFile(filepath.Join(seatHome, "dummy.json"), []byte(`{"a":"sk-ant-oat01-HWPROXY-1234567890","b":"ya29.HWPROXY_1234567890","jwt":"`+dummyJWT+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := ScanSeatForSecrets(seatHome)
	if err != nil {
		t.Fatalf("ScanSeatForSecrets: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings in clean zero-secret seat, got %+v", findings)
	}
}

func TestScanSeatForSecretsDetectsPrivateKeysAndRealTokens(t *testing.T) {
	realJWT := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"real-user-123","exp":4070908800}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte("real-signature-bytes"))

	cases := []struct {
		name     string
		content  string
		wantKind string
	}{
		{"openssh_priv", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n", "private_key_pem"},
		{"github_pat", "token=ghp_1234567890abcdefghij\n", "github_real_token"},
		{"gitlab_pat", "token=glpat-1234567890abcdefghij\n", "gitlab_real_token"},
		{"provider_oauth", "tok=sk-ant-oat01-REAL_LEAKED_TOKEN_123456\n", "provider_oauth_token"},
		{"google_oauth", "tok=ya29.a0REAL_GOOGLE_TOKEN_123456\n", "google_oauth_token"},
		{"real_jwt", `{"access_token":"` + realJWT + `"}`, "real_jwt_token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "leak.txt"), []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			findings, err := ScanSeatForSecrets(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) == 0 || findings[0].Kind != tc.wantKind {
				t.Fatalf("expected finding %q, got %+v", tc.wantKind, findings)
			}
		})
	}
}
