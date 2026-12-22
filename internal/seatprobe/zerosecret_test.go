package seatprobe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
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
	if err := os.WriteFile(filepath.Join(seatHome, "dummy.json"), []byte(`{"a":"sk-ant-oat01-HWPROXY-1234567890","b":"ya29.HWPROXY_1234567890","r":"1//HWPROXY_REFRESH_0123456789abcdef0123456789abcdef01234567","jwt":"`+dummyJWT+`"}`), 0o600); err != nil {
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
		name      string
		content   string
		wantKind  string
		validJSON bool
	}{
		{"openssh_priv", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n", "private_key_pem", false},
		{"github_pat", "token=ghp_1234567890abcdefghij\n", "github_real_token", false},
		{"gitlab_pat", "token=glpat-1234567890abcdefghij\n", "gitlab_real_token", false},
		{"provider_oauth", "tok=sk-ant-oat01-REAL_LEAKED_TOKEN_123456\n", "provider_oauth_token", false},
		{"google_oauth", "tok=ya29.a0REAL_GOOGLE_TOKEN_123456\n", "google_oauth_token", false},
		{"google_refresh_json_45plus", `{"refresh_token":"1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4Y5Z6-_abcd"}`, "google_refresh_token", true},
		{"google_refresh_json_escaped_solidus", `{"refresh_token":"1\/\/0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4Y5Z6-_abcd"}`, "google_refresh_token", true},
		{"google_refresh_json_unicode_solidus", `{"refresh_token":"1\u002f\u002f0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4"}`, "google_refresh_token", true},
		{"google_refresh_nested_json_escaped_solidus", `{"body":"{\"refresh_token\":\"1\\/\\/0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4\"}"}`, "google_refresh_token", true},
		{"google_refresh_jsonl_escaped_solidus", "{\"ok\":true}\n{\"refresh_token\":\"1\\/\\/0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4\"}\n", "google_refresh_token", false},
		{"google_refresh_start_of_file_min32", "1//04abcdefghijklmnopqrstuvwxyz01234", "google_refresh_token", false},
		{"google_refresh_env_assignment", "GOOGLE_REFRESH_TOKEN=1//09AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcd\n", "google_refresh_token", false},
		{"google_refresh_pipe_delimiter", "field|1//09AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcd|end\n", "google_refresh_token", false},
		{"google_refresh_form_feed_delimiter", "page\f1//09AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcd\n", "google_refresh_token", false},
		{"google_refresh_json_escaped_newline", `{"text":"leaked:\n1//0gAbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcd"}`, "google_refresh_token", true},
		{"google_refresh_json_after_huge_number", `{"big":1e400,"refresh_token":"1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4"}`, "google_refresh_token", true},
		{"google_refresh_after_dummy_macro", `{"dummy":"1//HWPROXY_REFRESH_0123456789abcdef0123456789abcdef01234567","leak":"1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4"}`, "google_refresh_token", true},
		{"google_refresh_sentence_period", "leaked token 1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4.", "google_refresh_token", false},
		{"real_jwt", `{"access_token":"` + realJWT + `"}`, "real_jwt_token", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.validJSON && !json.Valid([]byte(tc.content)) {
				t.Fatalf("test fixture %s is not valid JSON: %s", tc.name, tc.content)
			}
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

func TestScanSeatForSecretsIgnoresBenignGoogleRefreshLookalikes(t *testing.T) {
	cases := []struct {
		name      string
		content   string
		validJSON bool
	}{
		{"dummy_proxy_refresh_macro", `{"refresh_token":"1//HWPROXY_REFRESH_0123456789abcdef0123456789abcdef01234567"}`, true},
		{"dummy_curator_proxy_refresh_macro", `{"refresh_token":"1//CURATOR_PROXY_0123456789abcdef0123456789abcdef01234567"}`, true},
		{"dummy_proxy_refresh_macro_escaped_solidus", `{"refresh_token":"1\/\/HWPROXY_REFRESH_0123456789abcdef0123456789abcdef01234567"}`, true},
		{"short_path_snippet", "see 1//short_path in transcript\n", false},
		{"below_min_length_31_after_zero", "tok=1//0123456789abcdef0123456789abcdef\n", false},
		{"empirical_mid_base64_65char_7nK", `{"blob":"QmFzZTY0UGF5bG9hZEFBQUFBav1//7nK9xLmPqRsTuVwXyZ0123456789abcdef0123456789abcdef0123456789"}`, true},
		{"empirical_mid_base64_65char_0g", `{"blob":"QmFzZTY0UGF5bG9hZEFBQUFBav1//0gK9xLmPqRsTuVwXyZ0123456789abcdef0123456789abcdef0123456789"}`, true},
		{"non_zero_after_double_slash_65char", `{"blob":"1//7nK9xLmPqRsTuVwXyZ0123456789abcdef0123456789abcdef0123456789abcd"}`, true},
		{"url_with_double_slash_short", "visit http://example.invalid/1//abcd1234 for details\n", false},
		{"url_with_double_slash_long", "visit http://example.invalid/1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4\n", false},
		{"url_json_escaped_solidus", `{"url":"http:\/\/example.invalid\/1\/\/0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4"}`, true},
		{"version_prefix_url", "https://example.invalid/v1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4\n", false},
		{"ip_double_slash", "http://127.0.0.1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4\n", false},
		{"trailing_path_segment", `{"path":"1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4/nested"}`, true},
		{"trailing_escaped_solidus_json", `{"path":"1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4\/nested"}`, true},
		{"both_escaped_solidus_json", `{"path":"1\/\/0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4\/nested"}`, true},
		{"trailing_escaped_solidus_raw", `path=1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4\/nested`, false},
		{"trailing_file_extension", `{"file":"1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4.json"}`, true},
		{"dotted_body_segments", `{"ref":"1//0gA1B2C3D4E5F6G7H8.I9J0K1L2M3N4O5P6Q7R8S9T0"}`, true},
		{"even_backslashes_literal_n", `{"path":"C:\\n1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4"}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.validJSON && !json.Valid([]byte(tc.content)) {
				t.Fatalf("test fixture %s is not valid JSON: %s", tc.name, tc.content)
			}
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "msg.json"), []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			findings, err := ScanSeatForSecrets(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != 0 {
				t.Fatalf("expected 0 findings for %s, got %+v", tc.name, findings)
			}
		})
	}
}

func TestScanSeatForSecretsLargeFileStreamingAndReadErrors(t *testing.T) {
	// 1. Oversized (>512 KiB) raw file with token straddling a 64 KiB chunk boundary is caught.
	dir := t.TempDir()
	padding := strings.Repeat("a", secretScanChunkBytes*9-10)
	token := ` "1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4" `
	payload := padding + token + strings.Repeat("b", 1024)
	if len(payload) <= secretScanDirectMaxBytes {
		t.Fatalf("expected payload > %d bytes, got %d", secretScanDirectMaxBytes, len(payload))
	}
	if err := os.WriteFile(filepath.Join(dir, "large.txt"), []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := ScanSeatForSecrets(dir)
	if err != nil {
		t.Fatalf("ScanSeatForSecrets large file: %v", err)
	}
	if len(findings) != 1 || findings[0].Kind != "google_refresh_token" {
		t.Fatalf("expected google_refresh_token in >512KiB file, got %+v", findings)
	}

	// 2. Oversized (>512 KiB) raw file where a benign path `1//.../nested` has its disqualifying
	// trailing `/` right across the 64 KiB chunk boundary must NOT false-positive.
	negDir := t.TempDir()
	benignPrefix := `1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4`
	leadPad := strings.Repeat("x", secretScanChunkBytes*9-len(benignPrefix)-1) + " "
	negPayload := leadPad + benignPrefix + "/nested" + strings.Repeat("y", 1024)
	if err := os.WriteFile(filepath.Join(negDir, "large_path.txt"), []byte(negPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	if negFindings, err := ScanSeatForSecrets(negDir); err != nil || len(negFindings) != 0 {
		t.Fatalf("expected 0 findings for chunk-boundary path, err=%v findings=%+v", err, negFindings)
	}

	// 3. Oversized (>512 KiB) single JSON document preserves RFC 8259 decoding (\u002f + 1e400).
	jsonDir := t.TempDir()
	bigJSON := `{"big":1e400,"pad":"` + strings.Repeat("z", secretScanDirectMaxBytes+1024) + `","refresh_token":"1\u002f\u002f0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4"}`
	if !json.Valid([]byte(bigJSON)) {
		t.Fatal("oversized JSON fixture invalid")
	}
	if err := os.WriteFile(filepath.Join(jsonDir, "large.json"), []byte(bigJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if jf, err := ScanSeatForSecrets(jsonDir); err != nil || len(jf) != 1 || jf[0].Kind != "google_refresh_token" {
		t.Fatalf("expected google_refresh_token in oversized JSON, err=%v findings=%+v", err, jf)
	}

	// 3b. Oversized (>512 KiB) multiline JSON beginning with >512 whitespace bytes and mixed literal/Unicode solidus is caught.
	wsJSONDir := t.TempDir()
	wsJSON := strings.Repeat(" \n", 512) + "{\n  \"pad\": \"" + strings.Repeat("w", secretScanDirectMaxBytes+1024) + "\",\n  \"rt\": \"1/\\u002f0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4\"\n}\n"
	if !json.Valid([]byte(wsJSON)) {
		t.Fatal("leading-whitespace JSON fixture invalid")
	}
	if err := os.WriteFile(filepath.Join(wsJSONDir, "ws_large.json"), []byte(wsJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if wf, err := ScanSeatForSecrets(wsJSONDir); err != nil || len(wf) != 1 || wf[0].Kind != "google_refresh_token" {
		t.Fatalf("expected google_refresh_token in leading-whitespace oversized JSON, err=%v findings=%+v", err, wf)
	}

	// 3c. Oversized (>512 KiB) streaming non-dummy JWT with >4096-byte payload crossing a chunk boundary is caught.
	jwtDir := t.TempDir()
	jwtHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	jwtPay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"real-user","pad":"` + strings.Repeat("j", secretScanOverlapBytes+1024) + `"}`))
	bigJWT := jwtHdr + "." + jwtPay + ".sig_1234567890"
	jwtPad := strings.Repeat("a", secretScanChunkBytes*9-len(jwtHdr)-secretScanOverlapBytes-100) + " "
	if err := os.WriteFile(filepath.Join(jwtDir, "big_jwt.txt"), []byte(jwtPad+bigJWT+" "+strings.Repeat("b", 1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	if jwf, err := ScanSeatForSecrets(jwtDir); err != nil || len(jwf) != 1 || jwf[0].Kind != "real_jwt_token" {
		t.Fatalf("expected real_jwt_token for >overlap chunk-straddling JWT, err=%v findings=%+v", err, jwf)
	}

	// 3d. Adjacent cleanly decoded JSON lines in mixed logs coalesce into a single byteRange,
	// while exceeding maxRetainedJSONRanges disjoint intervals fails closed with an explicit error.
	if found, ranges, err := scanMixedLogJSONForGoogleRefresh(strings.NewReader("INFO hdr\n{}\n{}\n{}\n{}\n")); err != nil || found || len(ranges) != 1 {
		t.Fatalf("expected adjacent JSON lines to coalesce to 1 range, err=%v found=%v ranges=%+v", err, found, ranges)
	}
	var excessDisjoint strings.Builder
	for i := 0; i <= maxRetainedJSONRanges; i++ {
		excessDisjoint.WriteString("x\n{}\n")
	}
	if _, _, err := scanMixedLogJSONForGoogleRefresh(strings.NewReader(excessDisjoint.String())); err == nil {
		t.Fatal("expected fail-closed error when mixed log exceeds maxRetainedJSONRanges disjoint intervals")
	}

	// 3e. JWT header/payload overflowing 64 KiB (before first '.', inside truncated dummy payload
	// without second '.', or starting inside overlap and terminating mid-window) fails closed.
	jwtHdrOvfDir := t.TempDir()
	longHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","pad":"` + strings.Repeat("h", maxStreamingJWTBytes) + `"}`))
	if err := os.WriteFile(filepath.Join(jwtHdrOvfDir, "hdr_ovf.txt"), []byte(strings.Repeat("a", secretScanChunkBytes*9)+" "+longHdr+".payload.sig\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if hf, err := ScanSeatForSecrets(jwtHdrOvfDir); err != nil || len(hf) != 1 || hf[0].Kind != "real_jwt_token" {
		t.Fatalf("expected real_jwt_token on >64KiB JWT header overflow, err=%v findings=%+v", err, hf)
	}
	jwtSepOvfDir := t.TempDir()
	truncDummyPay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"hwproxy-dummy-seat","pad":"` + strings.Repeat("x", maxStreamingJWTBytes) + `"}`))
	sepOvf := jwtHdr + "." + truncDummyPay + ".sig"
	if err := os.WriteFile(filepath.Join(jwtSepOvfDir, "sep_ovf.txt"), []byte(strings.Repeat("a", secretScanChunkBytes*9)+" "+sepOvf+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if sf, err := ScanSeatForSecrets(jwtSepOvfDir); err != nil || len(sf) != 1 || sf[0].Kind != "real_jwt_token" {
		t.Fatalf("expected real_jwt_token on >64KiB truncated dummy-marker payload without second '.', err=%v findings=%+v", err, sf)
	}
	// Candidate >64 KiB starting inside the 4 KiB overlap and terminating mid-window (< len(window)).
	jwtMidWinDir := t.TempDir()
	midWinPad := strings.Repeat("a", secretScanChunkBytes*9-2000) + " "
	midWinTok := jwtHdr + "." + strings.Repeat("A", maxStreamingJWTBytes+200) + " " + strings.Repeat("b", 1024)
	if err := os.WriteFile(filepath.Join(jwtMidWinDir, "mid_win.txt"), []byte(midWinPad+midWinTok), 0o600); err != nil {
		t.Fatal(err)
	}
	if mwf, err := ScanSeatForSecrets(jwtMidWinDir); err != nil || len(mwf) != 1 || mwf[0].Kind != "real_jwt_token" {
		t.Fatalf("expected real_jwt_token on >64KiB JWT terminating mid-window, err=%v findings=%+v", err, mwf)
	}

	// 3f. Oversized single JSON string OR standalone numeric scalar (>4 MiB) fails closed with
	// errJSONScalarBudgetExceeded, and deeply nested/unfinished containers honor depth bounds.
	scalarOvfDir := t.TempDir()
	bigScalar := `{"huge":"` + strings.Repeat("s", maxJSONScalarBytes+1024) + `"}`
	if err := os.WriteFile(filepath.Join(scalarOvfDir, "huge_scalar.json"), []byte(bigScalar), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanSeatForSecrets(scalarOvfDir); !errors.Is(err, errJSONScalarBudgetExceeded) {
		t.Fatalf("expected errJSONScalarBudgetExceeded on >4MiB JSON scalar, got %v", err)
	}
	numOvfDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(numOvfDir, "huge_num.json"), []byte(strings.Repeat("9", maxJSONScalarBytes+1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanSeatForSecrets(numOvfDir); !errors.Is(err, errJSONScalarBudgetExceeded) {
		t.Fatalf("expected errJSONScalarBudgetExceeded on >4MiB standalone JSON number, got %v", err)
	}
	unclosedDir := t.TempDir()
	var unclosedBuf strings.Builder
	for i := 0; i < maxRetainedJSONRanges+5; i++ {
		unclosedBuf.WriteString("[\nplain\n")
	}
	if err := os.WriteFile(filepath.Join(unclosedDir, "unclosed.log"), []byte(unclosedBuf.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if uf, err := ScanSeatForSecrets(unclosedDir); err != nil || len(uf) != 0 {
		t.Fatalf("expected unfinished '[' lines not to exhaust retained JSON ranges, err=%v findings=%+v", err, uf)
	}
	deepDir := t.TempDir()
	deepJSON := strings.Repeat("[", maxJSONContainerDepth+5) + strings.Repeat("]", maxJSONContainerDepth+5) + strings.Repeat(" ", secretScanDirectMaxBytes)
	if err := os.WriteFile(filepath.Join(deepDir, "deep.json"), []byte(deepJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanSeatForSecrets(deepDir); !errors.Is(err, errJSONDepthBudgetExceeded) {
		t.Fatalf("expected errJSONDepthBudgetExceeded on >%d nested JSON containers, got %v", maxJSONContainerDepth, err)
	}

	// 4. Oversized (>512 KiB) non-JSON file with a real token right at EOF (where final POSIX Read returns (n, nil) then (0, io.EOF)) MUST be caught.
	eofDir := t.TempDir()
	eofTok := `1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4`
	eofPayload := strings.Repeat("a", secretScanChunkBytes*9-len(eofTok)-1) + " " + eofTok
	if err := os.WriteFile(filepath.Join(eofDir, "eof_tok.txt"), []byte(eofPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	if ef, err := ScanSeatForSecrets(eofDir); err != nil || len(ef) != 1 || ef[0].Kind != "google_refresh_token" {
		t.Fatalf("expected google_refresh_token at exact EOF of >512KiB file, err=%v findings=%+v", err, ef)
	}

	// 5. Oversized (>512 KiB) non-JSON file where benign `v1//...` lands right at chunk overlap start MUST NOT false-positive on pos==0.
	bofDir := t.TempDir()
	bofPayload := strings.Repeat("a", secretScanChunkBytes-secretScanOverlapBytes-1) + "v" + eofTok + strings.Repeat("b", secretScanChunkBytes*9)
	if err := os.WriteFile(filepath.Join(bofDir, "overlap_bof.txt"), []byte(bofPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	if bf, err := ScanSeatForSecrets(bofDir); err != nil || len(bf) != 0 {
		t.Fatalf("expected 0 findings for overlap-start v1// lookalike, err=%v findings=%+v", err, bf)
	}

	// 6. Oversized (>512 KiB) mixed text + >64 KiB JSON line with nested escaped JSON (1\\/\\/0g...) is caught.
	mixedDir := t.TempDir()
	mixedPayload := "INFO log header\n" + `{"pad":"` + strings.Repeat("m", secretScanDirectMaxBytes+1024) + `","body":"{\"refresh_token\":\"1\\/\\/0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4\"}"}` + "\n"
	if err := os.WriteFile(filepath.Join(mixedDir, "mixed.log"), []byte(mixedPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	if mf, err := ScanSeatForSecrets(mixedDir); err != nil || len(mf) != 1 || mf[0].Kind != "google_refresh_token" {
		t.Fatalf("expected google_refresh_token in oversized mixed nested-JSON log, err=%v findings=%+v", err, mf)
	}

	// 6b. Oversized (>512 KiB) mixed text + >64 KiB JSON line with escaped `.json` suffix (\u002ejson)
	// MUST preserve decoded JSON negative semantics (0 false positive from raw chunk rescan).
	mixedNegDir := t.TempDir()
	mixedNegPayload := "INFO log header\n" + `{"pad":"` + strings.Repeat("m", secretScanDirectMaxBytes+1024) + `","file":"1//0gA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4\u002ejson"}` + "\n"
	if err := os.WriteFile(filepath.Join(mixedNegDir, "mixed_neg.log"), []byte(mixedNegPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	if mnf, err := ScanSeatForSecrets(mixedNegDir); err != nil || len(mnf) != 0 {
		t.Fatalf("expected 0 findings for mixed-log JSON \\u002ejson negative, err=%v findings=%+v", err, mnf)
	}

	// 7. Candidate longer than overlap (>4096 chars) ending at a non-final chunk boundary MUST defer
	// trailing-boundary verification to the next chunk (ignoring /nested, catching clean end).
	longNegDir := t.TempDir()
	longBody := "1//0" + strings.Repeat("a", secretScanOverlapBytes+1024)
	longPad := strings.Repeat("p", secretScanChunkBytes*9-len(longBody)-1) + " "
	if err := os.WriteFile(filepath.Join(longNegDir, "long_neg.txt"), []byte(longPad+longBody+"/nested"+strings.Repeat("q", 1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	if lf, err := ScanSeatForSecrets(longNegDir); err != nil || len(lf) != 0 {
		t.Fatalf("expected 0 findings for >overlap candidate followed by /nested, err=%v findings=%+v", err, lf)
	}
	longPosDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(longPosDir, "long_pos.txt"), []byte(longPad+longBody+" "+strings.Repeat("q", 1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	if lf, err := ScanSeatForSecrets(longPosDir); err != nil || len(lf) != 1 || lf[0].Kind != "google_refresh_token" {
		t.Fatalf("expected google_refresh_token for >overlap candidate with clean trailing boundary, err=%v findings=%+v", err, lf)
	}

	// 8. Missing, symlink, and non-directory scan roots MUST fail closed (never report clean).
	if _, err := ScanSeatForSecrets(filepath.Join(t.TempDir(), "missing-seat-home")); err == nil {
		t.Fatal("expected error on missing scan root")
	}
	realRoot := t.TempDir()
	linkRoot := filepath.Join(t.TempDir(), "symlink-seat-home")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanSeatForSecrets(linkRoot); err == nil {
		t.Fatal("expected error on symlink scan root")
	}
	fileRoot := filepath.Join(t.TempDir(), "file-seat-home")
	if err := os.WriteFile(fileRoot, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanSeatForSecrets(fileRoot); err == nil {
		t.Fatal("expected error on file scan root")
	}

	// 9. Unreadable files must fail closed with an error rather than reporting clean (0 findings).
	if os.Geteuid() != 0 {
		unreadableDir := t.TempDir()
		unreadable := filepath.Join(unreadableDir, "secret.json")
		if err := os.WriteFile(unreadable, []byte(`{"ok":true}`), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })
		_, err := ScanSeatForSecrets(unreadableDir)
		if err == nil || !errors.Is(err, os.ErrPermission) {
			t.Fatalf("expected permission error on unreadable file, got %v", err)
		}
	}
}

type fakeScanRunner struct {
	fn func(ctx context.Context, spec ExecSpec) ExecResult
}

func (f fakeScanRunner) Run(ctx context.Context, spec ExecSpec) ExecResult {
	return f.fn(ctx, spec)
}

func TestCheckIsolationFailsClosedOnPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires non-root to trigger EACCES")
	}
	seatHome := t.TempDir()
	secretFile := filepath.Join(seatHome, "secret.json")
	if err := os.WriteFile(secretFile, []byte(`{"ok":true}`), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(secretFile, 0o600) })

	sudoCalls := 0
	runner := fakeScanRunner{fn: func(_ context.Context, spec ExecSpec) ExecResult {
		joined := strings.Join(spec.Args, " ")
		if strings.Contains(joined, "id -u") {
			return ExecResult{ExitCode: 0, Stdout: "555\n" + seatHome + "\n"}
		}
		sudoCalls++
		return ExecResult{ExitCode: 0}
	}}
	rep, err := CheckIsolation(context.Background(), CheckIsolationOptions{
		User:         "hw-test",
		SeatHome:     seatHome,
		OperatorHome: "/nonexistent-operator",
		OperatorUID:  99999,
		Runner:       runner,
		LookupUser: func(string) UserAccount {
			return UserAccount{Exists: true, Username: "hw-test", UID: 555, GID: 20, HomeDir: seatHome}
		},
		PathExists: func(string) bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	if sudoCalls != 0 {
		t.Fatalf("expected 0 seat-side scanner invocations under HW-SEAT2-006, got %d", sudoCalls)
	}
	var foundCheck *IsolationCheck
	for i := range rep.Checks {
		if rep.Checks[i].Name == "zero_secrets_in_seat" {
			foundCheck = &rep.Checks[i]
		}
	}
	if foundCheck == nil || foundCheck.Status != "fail" || !strings.Contains(foundCheck.Detail, "sudo/root") {
		t.Fatalf("expected fail-closed zero_secrets_in_seat with sudo/root guidance, got %+v", foundCheck)
	}
}
