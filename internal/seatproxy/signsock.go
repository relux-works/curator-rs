package seatproxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// OpenSSH ssh-agent protocol message numbers (draft-miller-ssh-agent).
const (
	sshAgentFailure           byte = 5
	sshAgentRequestIdentities byte = 11
	sshAgentIdentitiesAnswer  byte = 12
	sshAgentSignRequest       byte = 13
	sshAgentSignResponse      byte = 14

	maxAgentMsgBytes = 64 * 1024
)

// SignerBackend is the narrow host-side signing seam behind sign.sock.
// Phase 1 binds an operator-supplied Ed25519 host signing key (git-only
// namespace). Phase 2 swaps in the full SealLink Keyholder daemon (per-seat
// sets.auth + seallink-v1 + L0-L2 ceilings) with zero changes inside any seat.
type SignerBackend interface {
	KeyType() string
	PublicKeyBlob() []byte
	AuthorizedKeyLine() string
	Comment() string
	Sign(ctx context.Context, data []byte, flags uint32) ([]byte, error)
}

// Ed25519Signer implements SignerBackend strictly in host RAM.
type Ed25519Signer struct {
	priv    ed25519.PrivateKey
	pub     ed25519.PublicKey
	pubBlob []byte
	comment string
}

// NewEd25519Signer constructs an in-memory Ed25519 SignerBackend.
func NewEd25519Signer(priv ed25519.PrivateKey, comment string) (*Ed25519Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("seatproxy: invalid ed25519 private key length %d", len(priv))
	}
	pub := priv.Public().(ed25519.PublicKey)
	blob := encodeSSHString([]byte("ssh-ed25519"))
	blob = append(blob, encodeSSHString(pub)...)
	privCopy := make(ed25519.PrivateKey, len(priv))
	copy(privCopy, priv)
	return &Ed25519Signer{
		priv:    privCopy,
		pub:     pub,
		pubBlob: blob,
		comment: strings.TrimSpace(comment),
	}, nil
}

// LoadEd25519PrivateKeyFile loads an unencrypted Ed25519 private key strictly
// from an explicit regular 0600 non-symlink file (supports OpenSSH
// openssh-key-v1 and PKCS#8 PEM). NEVER scrapes ~/.ssh or touches Keychain.
func LoadEd25519PrivateKeyFile(path string) (*Ed25519Signer, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil, errors.New("seatproxy: signing key file path required")
	}
	raw, _, err := readBoundedFile(p, true)
	if err != nil {
		return nil, fmt.Errorf("seatproxy: reading signing key %s: %w", p, err)
	}
	return ParseEd25519PrivateKeyPEM(raw)
}

// ParseEd25519PrivateKeyPEM parses an unencrypted OpenSSH or PKCS#8 Ed25519 key.
func ParseEd25519PrivateKeyPEM(pemBytes []byte) (*Ed25519Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("seatproxy: invalid PEM block in signing key")
	}
	switch block.Type {
	case "OPENSSH PRIVATE KEY":
		priv, comment, err := parseOpenSSHEd25519PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		return NewEd25519Signer(priv, comment)
	case "PRIVATE KEY":
		anyKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("seatproxy: parsing PKCS#8 private key: %w", err)
		}
		edPriv, ok := anyKey.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("seatproxy: PKCS#8 signing key is not ed25519")
		}
		return NewEd25519Signer(edPriv, "curator-sign")
	default:
		return nil, fmt.Errorf("seatproxy: unsupported signing key PEM type %q", block.Type)
	}
}

func (s *Ed25519Signer) KeyType() string { return "ssh-ed25519" }

func (s *Ed25519Signer) PublicKeyBlob() []byte {
	out := make([]byte, len(s.pubBlob))
	copy(out, s.pubBlob)
	return out
}

func (s *Ed25519Signer) AuthorizedKeyLine() string {
	b64 := base64.StdEncoding.EncodeToString(s.pubBlob)
	if s.comment != "" {
		return "ssh-ed25519 " + b64 + " " + s.comment
	}
	return "ssh-ed25519 " + b64
}

func (s *Ed25519Signer) Comment() string { return s.comment }

func (s *Ed25519Signer) Sign(_ context.Context, data []byte, _ uint32) ([]byte, error) {
	sig := ed25519.Sign(s.priv, data)
	out := encodeSSHString([]byte("ssh-ed25519"))
	out = append(out, encodeSSHString(sig)...)
	return out, nil
}

// SSHSIGPreimage is the strictly parsed OpenSSH PROTOCOL.sshsig signing blob.
type SSHSIGPreimage struct {
	Namespace     string
	HashAlgorithm string
	MessageHash   []byte
}

// ParseSSHSIGPreimage strictly validates an OpenSSH PROTOCOL.sshsig preimage:
//
//	byte[6] "SSHSIG" || string namespace || string "" || string hash_alg || string H(message)
//
// Rejects raw SSH login handshakes, arbitrary blobs, non-empty reserved fields,
// unsupported hash algorithms, wrong digest lengths, and trailing bytes.
func ParseSSHSIGPreimage(data []byte) (SSHSIGPreimage, error) {
	const magic = "SSHSIG"
	if len(data) < len(magic) || string(data[:len(magic)]) != magic {
		return SSHSIGPreimage{}, errors.New("not an SSHSIG preimage (missing SSHSIG magic)")
	}
	rest := data[len(magic):]

	nsBytes, rest, err := readSSHString(rest)
	if err != nil {
		return SSHSIGPreimage{}, fmt.Errorf("malformed SSHSIG namespace: %w", err)
	}
	ns := string(nsBytes)
	if ns == "" || len(ns) > 128 {
		return SSHSIGPreimage{}, errors.New("invalid SSHSIG namespace length")
	}
	for i := 0; i < len(ns); i++ {
		c := ns[i]
		if c <= 0x20 || c >= 0x7f {
			return SSHSIGPreimage{}, errors.New("invalid non-printable character in SSHSIG namespace")
		}
	}

	reserved, rest, err := readSSHString(rest)
	if err != nil {
		return SSHSIGPreimage{}, fmt.Errorf("malformed SSHSIG reserved field: %w", err)
	}
	if len(reserved) != 0 {
		return SSHSIGPreimage{}, errors.New("non-empty SSHSIG reserved field rejected")
	}

	algBytes, rest, err := readSSHString(rest)
	if err != nil {
		return SSHSIGPreimage{}, fmt.Errorf("malformed SSHSIG hash_algorithm: %w", err)
	}
	alg := string(algBytes)
	var wantHashLen int
	switch alg {
	case "sha256":
		wantHashLen = 32
	case "sha512":
		wantHashLen = 64
	default:
		return SSHSIGPreimage{}, fmt.Errorf("unsupported SSHSIG hash algorithm %q", alg)
	}

	hashBytes, rest, err := readSSHString(rest)
	if err != nil {
		return SSHSIGPreimage{}, fmt.Errorf("malformed SSHSIG message hash: %w", err)
	}
	if len(hashBytes) != wantHashLen {
		return SSHSIGPreimage{}, fmt.Errorf("invalid %s digest length %d (want %d)", alg, len(hashBytes), wantHashLen)
	}
	if len(rest) != 0 {
		return SSHSIGPreimage{}, fmt.Errorf("unexpected %d trailing bytes in SSHSIG preimage", len(rest))
	}

	return SSHSIGPreimage{
		Namespace:     ns,
		HashAlgorithm: alg,
		MessageHash:   hashBytes,
	}, nil
}

// SignAgentConfig configures the host-side OpenSSH ssh-agent socket (sign.sock).
type SignAgentConfig struct {
	SeatID            string
	SocketPath        string
	SocketMode        os.FileMode
	AllowedUID        uint32
	Backend           SignerBackend
	AllowedNamespaces []string // defaults to ["git"] in Phase 1 (blocks seallink-v1 and SSH login)
	AuditSink         func(AuditEvent)
	PeerUIDFunc       func(*net.UnixConn) (uint32, error) // injectable for tests; defaults to kernel LOCAL_PEERCRED/SO_PEERCRED
}

// SignAgentServer serves OpenSSH ssh-agent over sign.sock with strict kernel
// LOCAL_PEERCRED UID enforcement, (seat_uid, pubkey) binding, and PROTOCOL.sshsig
// namespace filtering.
type SignAgentServer struct {
	cfg        SignAgentConfig
	namespaces map[string]bool
	peerUIDFn  func(*net.UnixConn) (uint32, error)

	ctx       context.Context
	cancel    context.CancelFunc
	ln        net.Listener
	sockDev   uint64
	sockIno   uint64
	connSem   chan struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once

	mu     sync.Mutex
	events auditRing
}

// StartSignAgent starts listening on cfg.SocketPath.
func StartSignAgent(cfg SignAgentConfig) (*SignAgentServer, error) {
	sockPath := strings.TrimSpace(cfg.SocketPath)
	if sockPath == "" {
		return nil, errors.New("seatproxy: sign.sock socket path required")
	}
	if cfg.Backend == nil {
		return nil, errors.New("seatproxy: sign.sock requires non-nil SignerBackend")
	}
	mode := cfg.SocketMode
	if mode == 0 {
		mode = 0o660
	}
	nsList := cfg.AllowedNamespaces
	if len(nsList) == 0 {
		// Phase-1 hard default: git signing ONLY (explicitly rejects seallink-v1 and SSH auth).
		nsList = []string{"git"}
	}
	nsMap := make(map[string]bool, len(nsList))
	for _, n := range nsList {
		if trimmed := strings.TrimSpace(n); trimmed != "" {
			nsMap[trimmed] = true
		}
	}
	peerFn := cfg.PeerUIDFunc
	if peerFn == nil {
		peerFn = peerUID
	}

	if err := ensureSafeSocketParentDir(sockPath); err != nil {
		return nil, fmt.Errorf("seatproxy: sign.sock parent dir: %w", err)
	}
	unlock, err := acquireSocketPathLock(sockPath)
	if err != nil {
		return nil, err
	}
	if err := prepareSocketPath(sockPath); err != nil {
		unlock()
		return nil, fmt.Errorf("seatproxy: prepare sign.sock %s: %w", sockPath, err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		unlock()
		return nil, fmt.Errorf("seatproxy: listen sign.sock %s: %w", sockPath, err)
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	sockDev, sockIno, err := chmodVerifiedSocket(sockPath, mode)
	unlock()
	if err != nil {
		_ = ln.Close()
		removeVerifiedSocket(sockPath, sockDev, sockIno)
		return nil, fmt.Errorf("seatproxy: chmod sign.sock %s: %w", sockPath, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &SignAgentServer{
		cfg:        cfg,
		namespaces: nsMap,
		peerUIDFn:  peerFn,
		ctx:        ctx,
		cancel:     cancel,
		ln:         ln,
		sockDev:    sockDev,
		sockIno:    sockIno,
		connSem:    make(chan struct{}, 128),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Close shuts down the sign.sock listener and removes the socket file.
func (s *SignAgentServer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.cancel()
		err = s.ln.Close()
		s.wg.Wait()
		if cerr := removeVerifiedSocket(s.cfg.SocketPath, s.sockDev, s.sockIno); cerr != nil && err == nil {
			err = cerr
		}
	})
	return err
}

// AuditEvents returns a snapshot of recorded sign.sock audit events.
func (s *SignAgentServer) AuditEvents() []AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.events.snapshot()
}

func (s *SignAgentServer) recordAudit(ev AuditEvent) {
	ev.Timestamp = time.Now().UTC()
	ev.Mode = "sign_sock"
	ev.SeatID = s.cfg.SeatID
	ev.Provider = "sign_sock"
	ev.Method = truncateAuditField(ev.Method)
	ev.Host = truncateAuditField(ev.Host)
	ev.Path = truncateAuditField(ev.Path)
	ev.Error = truncateAuditField(ev.Error)
	s.mu.Lock()
	s.events.push(ev)
	sink := s.cfg.AuditSink
	s.mu.Unlock()
	if sink != nil {
		sink(ev)
	}
}

func (s *SignAgentServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		uc, ok := conn.(*net.UnixConn)
		if !ok {
			_ = conn.Close()
			continue
		}
		uid, perr := s.peerUIDFn(uc)
		if perr != nil || uid != s.cfg.AllowedUID {
			s.recordAudit(AuditEvent{
				Action:   "sign_peer_uid_denied",
				Decision: string(DecisionDenyPolicy),
				Status:   403,
				Error:    fmt.Sprintf("peer_uid=%d allowed_uid=%d", uid, s.cfg.AllowedUID),
			})
			_ = uc.Close()
			continue
		}
		select {
		case s.connSem <- struct{}{}:
		default:
			_ = uc.Close()
			continue
		}
		s.wg.Add(1)
		go func(c *net.UnixConn) {
			defer func() { <-s.connSem }()
			defer s.wg.Done()
			defer c.Close()
			s.handleConn(c)
		}(uc)
	}
}

func (s *SignAgentServer) handleConn(conn *net.UnixConn) {
	stopCancel := context.AfterFunc(s.ctx, func() { _ = conn.Close() })
	defer stopCancel()

	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		var lenBuf [4]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := binary.BigEndian.Uint32(lenBuf[:])
		if msgLen == 0 || msgLen > maxAgentMsgBytes {
			return
		}
		payload := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}
		resp := s.handleMessage(payload)
		var outLen [4]byte
		binary.BigEndian.PutUint32(outLen[:], uint32(len(resp)))
		_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := conn.Write(outLen[:]); err != nil {
			return
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

func (s *SignAgentServer) handleMessage(payload []byte) []byte {
	msgType := payload[0]
	body := payload[1:]

	switch msgType {
	case sshAgentRequestIdentities:
		// Return ONLY the single public key bound to this (seat_uid, pubkey).
		pubBlob := s.cfg.Backend.PublicKeyBlob()
		var out bytes.Buffer
		out.WriteByte(sshAgentIdentitiesAnswer)
		_ = binary.Write(&out, binary.BigEndian, uint32(1))
		out.Write(encodeSSHString(pubBlob))
		out.Write(encodeSSHString([]byte(s.cfg.Backend.Comment())))
		return out.Bytes()

	case sshAgentSignRequest:
		return s.handleSignRequest(body)

	default:
		s.recordAudit(AuditEvent{
			Action:   "sign_opcode_denied",
			Decision: string(DecisionDenyPolicy),
			Status:   403,
			Error:    fmt.Sprintf("unsupported_opcode=%d", msgType),
		})
		return []byte{sshAgentFailure}
	}
}

func (s *SignAgentServer) handleSignRequest(body []byte) []byte {
	keyBlob, rest, err := readSSHString(body)
	if err != nil {
		s.recordAudit(AuditEvent{Action: "sign_denied", Decision: string(DecisionDenyPolicy), Status: 400, Error: "malformed_key_blob"})
		return []byte{sshAgentFailure}
	}
	data, rest, err := readSSHString(rest)
	if err != nil {
		s.recordAudit(AuditEvent{Action: "sign_denied", Decision: string(DecisionDenyPolicy), Status: 400, Error: "malformed_sign_data"})
		return []byte{sshAgentFailure}
	}
	if len(rest) != 4 {
		s.recordAudit(AuditEvent{Action: "sign_denied", Decision: string(DecisionDenyPolicy), Status: 400, Error: "malformed_sign_flags"})
		return []byte{sshAgentFailure}
	}
	flags := binary.BigEndian.Uint32(rest)

	// 1. Strict (seat_uid, allowed_pubkey) binding: reject any foreign pubkey.
	if !bytes.Equal(keyBlob, s.cfg.Backend.PublicKeyBlob()) {
		s.recordAudit(AuditEvent{Action: "sign_denied", Decision: string(DecisionDenyPolicy), Status: 403, Error: "foreign_pubkey_denied"})
		return []byte{sshAgentFailure}
	}

	// 2. Strict PROTOCOL.sshsig preimage validation (rejects raw SSH login/auth & malformed blobs).
	preimage, perr := ParseSSHSIGPreimage(data)
	if perr != nil {
		s.recordAudit(AuditEvent{Action: "sign_denied", Decision: string(DecisionDenyPolicy), Status: 403, Error: "invalid_sshsig:" + perr.Error()})
		return []byte{sshAgentFailure}
	}

	// 3. Strict namespace allowlist (Phase 1: "git" ONLY; rejects "seallink-v1", etc.).
	if !s.namespaces[preimage.Namespace] {
		s.recordAudit(AuditEvent{
			Action:   "sign_denied",
			Path:     preimage.Namespace,
			Decision: string(DecisionDenyPolicy),
			Status:   403,
			Error:    "namespace_denied:" + preimage.Namespace,
		})
		return []byte{sshAgentFailure}
	}

	sigBlob, serr := s.cfg.Backend.Sign(s.ctx, data, flags)
	if serr != nil {
		s.recordAudit(AuditEvent{Action: "sign_error", Path: preimage.Namespace, Decision: string(DecisionDenyPolicy), Status: 500, Error: serr.Error()})
		return []byte{sshAgentFailure}
	}

	s.recordAudit(AuditEvent{
		Action:   "sign_approved",
		Path:     preimage.Namespace,
		Injected: true,
		Decision: string(DecisionAllowInject),
		Status:   200,
	})
	var out bytes.Buffer
	out.WriteByte(sshAgentSignResponse)
	out.Write(encodeSSHString(sigBlob))
	return out.Bytes()
}

// --- Minimal zero-dependency OpenSSH wire & openssh-key-v1 Ed25519 helpers ---

func encodeSSHString(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out[:4], uint32(len(b)))
	copy(out[4:], b)
	return out
}

func readSSHString(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, io.ErrUnexpectedEOF
	}
	n := binary.BigEndian.Uint32(b[:4])
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, io.ErrUnexpectedEOF
	}
	return b[4 : 4+n], b[4+n:], nil
}

func readUint32(b []byte) (uint32, []byte, error) {
	if len(b) < 4 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	return binary.BigEndian.Uint32(b[:4]), b[4:], nil
}

func parseOpenSSHEd25519PrivateKey(raw []byte) (ed25519.PrivateKey, string, error) {
	const authMagic = "openssh-key-v1\x00"
	if len(raw) < len(authMagic) || string(raw[:len(authMagic)]) != authMagic {
		return nil, "", errors.New("seatproxy: invalid openssh-key-v1 magic")
	}
	rest := raw[len(authMagic):]
	cipherName, rest, err := readSSHString(rest)
	if err != nil {
		return nil, "", err
	}
	kdfName, rest, err := readSSHString(rest)
	if err != nil {
		return nil, "", err
	}
	_, rest, err = readSSHString(rest) // kdfoptions
	if err != nil {
		return nil, "", err
	}
	if string(cipherName) != "none" || string(kdfName) != "none" {
		return nil, "", fmt.Errorf("seatproxy: encrypted openssh keys unsupported (cipher=%q kdf=%q)", string(cipherName), string(kdfName))
	}
	numKeys, rest, err := readUint32(rest)
	if err != nil || numKeys != 1 {
		return nil, "", fmt.Errorf("seatproxy: expected 1 key in openssh file, got %d", numKeys)
	}
	_, rest, err = readSSHString(rest) // public key section
	if err != nil {
		return nil, "", err
	}
	privSection, _, err := readSSHString(rest)
	if err != nil {
		return nil, "", err
	}
	check1, privRest, err := readUint32(privSection)
	if err != nil {
		return nil, "", err
	}
	check2, privRest, err := readUint32(privRest)
	if err != nil || check1 != check2 {
		return nil, "", errors.New("seatproxy: openssh private key checkint mismatch")
	}
	keyType, privRest, err := readSSHString(privRest)
	if err != nil {
		return nil, "", err
	}
	if string(keyType) != "ssh-ed25519" {
		return nil, "", fmt.Errorf("seatproxy: unsupported openssh key type %q (want ssh-ed25519)", string(keyType))
	}
	pubBytes, privRest, err := readSSHString(privRest)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, "", errors.New("seatproxy: invalid ed25519 public key in openssh file")
	}
	privBytes, privRest, err := readSSHString(privRest)
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		return nil, "", errors.New("seatproxy: invalid ed25519 private key in openssh file")
	}
	if !bytes.Equal(privBytes[32:], pubBytes) {
		return nil, "", errors.New("seatproxy: ed25519 public/private mismatch in openssh file")
	}
	commentBytes, privRest, err := readSSHString(privRest)
	if err != nil {
		return nil, "", err
	}
	for i, pad := range privRest {
		if pad != byte(i+1) {
			return nil, "", errors.New("seatproxy: invalid openssh private key padding")
		}
	}
	return ed25519.PrivateKey(privBytes), string(commentBytes), nil
}
