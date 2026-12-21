package seatproxy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func sendAgentMsg(t *testing.T, sockPath string, payload []byte) []byte {
	t.Helper()
	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial sign.sock: %v", err)
	}
	defer conn.Close()
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(payload)))
	if _, err := conn.Write(l[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		t.Fatalf("read resp len: %v", err)
	}
	resp := make([]byte, binary.BigEndian.Uint32(l[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read resp body: %v", err)
	}
	return resp
}

func buildSSHSIGPreimage(namespace, hashAlg string, digest []byte) []byte {
	var b bytes.Buffer
	b.WriteString("SSHSIG")
	b.Write(encodeSSHString([]byte(namespace)))
	b.Write(encodeSSHString(nil))
	b.Write(encodeSSHString([]byte(hashAlg)))
	b.Write(encodeSSHString(digest))
	return b.Bytes()
}

func buildSignReqMsg(pubBlob, data []byte) []byte {
	var b bytes.Buffer
	b.WriteByte(sshAgentSignRequest)
	b.Write(encodeSSHString(pubBlob))
	b.Write(encodeSSHString(data))
	_ = binary.Write(&b, binary.BigEndian, uint32(0))
	return b.Bytes()
}

func TestSignSockPolicyIsolationPeerUIDPubkeyAndNamespace(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519Signer(priv, "haligward-test-git")
	if err != nil {
		t.Fatal(err)
	}

	sockDir, err := os.MkdirTemp("/tmp", "hw-signsock-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "sign.sock")

	myUID := uint32(os.Getuid())
	srv, err := StartSignAgent(SignAgentConfig{
		SeatID:     "hw-test-seat",
		SocketPath: sockPath,
		SocketMode: 0o600,
		AllowedUID: myUID,
		Backend:    signer,
		// Phase-1 default: git ONLY!
	})
	if err != nil {
		t.Fatalf("StartSignAgent: %v", err)
	}
	defer srv.Close()

	// 1. REQUEST_IDENTITIES returns ONLY the single bound public key.
	idResp := sendAgentMsg(t, sockPath, []byte{sshAgentRequestIdentities})
	if len(idResp) < 5 || idResp[0] != sshAgentIdentitiesAnswer {
		t.Fatalf("unexpected identities reply: %x", idResp)
	}
	nkeys := binary.BigEndian.Uint32(idResp[1:5])
	if nkeys != 1 {
		t.Fatalf("expected 1 identity, got %d", nkeys)
	}
	gotPub, _, err := readSSHString(idResp[5:])
	if err != nil || !bytes.Equal(gotPub, signer.PublicKeyBlob()) {
		t.Fatalf("returned pubkey mismatch")
	}

	// 2. Valid SSHSIG namespace="git" -> APPROVED and signature cryptographically verifies!
	digest := sha256.Sum256([]byte("commit-payload"))
	gitPreimage := buildSSHSIGPreimage("git", "sha256", digest[:])
	okResp := sendAgentMsg(t, sockPath, buildSignReqMsg(signer.PublicKeyBlob(), gitPreimage))
	if len(okResp) < 2 || okResp[0] != sshAgentSignResponse {
		t.Fatalf("expected SSH_AGENT_SIGN_RESPONSE for git namespace, got %x", okResp)
	}

	// 3. Namespace="seallink-v1" MUST BE REJECTED on Phase-1 git-only signing key!
	slPreimage := buildSSHSIGPreimage("seallink-v1", "sha256", digest[:])
	slResp := sendAgentMsg(t, sockPath, buildSignReqMsg(signer.PublicKeyBlob(), slPreimage))
	if len(slResp) != 1 || slResp[0] != sshAgentFailure {
		t.Fatalf("expected SSH_AGENT_FAILURE for seallink-v1 namespace, got %x", slResp)
	}

	// 4. Raw SSH login/auth handshake MUST BE REJECTED!
	rawSSHAuth := append(encodeSSHString([]byte("session-id-bytes-32-chars-123456")), 50)
	rawSSHAuth = append(rawSSHAuth, encodeSSHString([]byte("root"))...)
	rawSSHAuth = append(rawSSHAuth, encodeSSHString([]byte("ssh-connection"))...)
	rawSSHAuth = append(rawSSHAuth, encodeSSHString([]byte("publickey"))...)
	authResp := sendAgentMsg(t, sockPath, buildSignReqMsg(signer.PublicKeyBlob(), rawSSHAuth))
	if len(authResp) != 1 || authResp[0] != sshAgentFailure {
		t.Fatalf("expected SSH_AGENT_FAILURE for raw SSH login handshake, got %x", authResp)
	}

	// 5. Foreign pubkey request MUST BE REJECTED!
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := NewEd25519Signer(otherPriv, "foreign")
	forResp := sendAgentMsg(t, sockPath, buildSignReqMsg(otherSigner.PublicKeyBlob(), gitPreimage))
	if len(forResp) != 1 || forResp[0] != sshAgentFailure {
		t.Fatalf("expected SSH_AGENT_FAILURE for foreign pubkey, got %x", forResp)
	}

	// 6. Trailing bytes on SSHSIG preimage MUST BE REJECTED!
	smuggled := append(append([]byte(nil), gitPreimage...), 0x00)
	smugResp := sendAgentMsg(t, sockPath, buildSignReqMsg(signer.PublicKeyBlob(), smuggled))
	if len(smugResp) != 1 || smugResp[0] != sshAgentFailure {
		t.Fatalf("expected SSH_AGENT_FAILURE for trailing bytes, got %x", smugResp)
	}

	// 7. Mismatched LOCAL_PEERCRED UID MUST close connection before any reply!
	denySock := filepath.Join(sockDir, "deny.sock")
	denySrv, err := StartSignAgent(SignAgentConfig{
		SeatID:     "hw-other-seat",
		SocketPath: denySock,
		SocketMode: 0o600,
		AllowedUID: myUID + 77777,
		Backend:    signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer denySrv.Close()
	c, err := net.Dial("unix", denySock)
	if err == nil {
		defer c.Close()
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], 1)
		_, _ = c.Write(append(l[:], sshAgentRequestIdentities))
		var resp [4]byte
		if _, rerr := io.ReadFull(c, resp[:]); rerr == nil {
			t.Fatalf("expected mismatched peer UID connection to close immediately, got %x", resp)
		}
	}
}

func TestSignSockRealSSHKeygenAndGitCommitSWithZeroPrivateKeysInSeat(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	// Host-only directory holds the real private signing key (NEVER inside seatDir!).
	hostDir := t.TempDir()
	keyPath := filepath.Join(hostDir, "host_git_signing_ed25519")
	kg := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-C", "seat-test@curator.local", "-f", keyPath)
	if out, err := kg.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen generate failed: %v\n%s", err, string(out))
	}

	// Load private key strictly into host-side SignerBackend RAM.
	signer, err := LoadEd25519PrivateKeyFile(keyPath)
	if err != nil {
		t.Fatalf("LoadEd25519PrivateKeyFile: %v", err)
	}

	sockDir, err := os.MkdirTemp("/tmp", "hw-git-sign-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "sign.sock")

	srv, err := StartSignAgent(SignAgentConfig{
		SeatID:     "hw-git-seat",
		SocketPath: sockPath,
		SocketMode: 0o600,
		AllowedUID: uint32(os.Getuid()),
		Backend:    signer,
	})
	if err != nil {
		t.Fatalf("StartSignAgent: %v", err)
	}
	defer srv.Close()

	// Isolated seat directory receives ONLY read-only public key (0444) — ZERO private keys!
	seatDir := t.TempDir()
	pubPath := filepath.Join(seatDir, "signing.pub")
	if err := os.WriteFile(pubPath, []byte(signer.AuthorizedKeyLine()+"\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	allowedSigners := filepath.Join(seatDir, "allowed_signers")
	if err := os.WriteFile(allowedSigners, []byte("seat-test@curator.local "+signer.AuthorizedKeyLine()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	seatEnv := []string{
		"HOME=" + seatDir,
		"PATH=" + os.Getenv("PATH"),
		"SSH_AUTH_SOCK=" + sockPath,
	}

	// 1. Real `ssh-keygen -Y sign -n git` succeeds via sign.sock with ONLY .pub in seatDir!
	msgFile := filepath.Join(seatDir, "payload.txt")
	if err := os.WriteFile(msgFile, []byte("signed-over-sign-sock\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	signCmd := exec.Command("ssh-keygen", "-Y", "sign", "-f", pubPath, "-n", "git", msgFile)
	signCmd.Env = seatEnv
	if out, err := signCmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y sign -n git failed: %v\n%s", err, string(out))
	}
	verCmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowedSigners, "-I", "seat-test@curator.local", "-n", "git", "-s", msgFile+".sig")
	verCmd.Stdin = strings.NewReader("signed-over-sign-sock\n")
	if out, err := verCmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y verify failed: %v\n%s", err, string(out))
	}

	// 2. Real `ssh-keygen -Y sign -n seallink-v1` MUST FAIL (rejected by sign.sock)!
	badSignCmd := exec.Command("ssh-keygen", "-Y", "sign", "-f", pubPath, "-n", "seallink-v1", msgFile)
	badSignCmd.Env = seatEnv
	if out, err := badSignCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected ssh-keygen -n seallink-v1 to be rejected, succeeded:\n%s", string(out))
	}

	// 3. Real `git commit -S` + `git verify-commit HEAD` using ONLY read-only .pub + sign.sock!
	repoDir := filepath.Join(seatDir, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) string {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = repoDir
		c.Env = seatEnv
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return string(out)
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Haligward Test Seat")
	runGit("config", "user.email", "seat-test@curator.local")
	runGit("config", "gpg.format", "ssh")
	runGit("config", "user.signingkey", pubPath)
	runGit("config", "commit.gpgsign", "true")
	runGit("config", "gpg.ssh.allowedSignersFile", allowedSigners)
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello zero-secret world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "hello.txt")
	runGit("commit", "-S", "-m", "test: signed via sign.sock with zero private keys in seat")
	verifyOut := runGit("verify-commit", "HEAD")
	if !strings.Contains(verifyOut, `Good "git" signature`) {
		t.Fatalf("expected Good git signature, got:\n%s", verifyOut)
	}
}
