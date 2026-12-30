package seatmail

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// PeerEndpoint describes a resolved seat identity, verification public key,
// and available transport addresses (e.g. "sanctuary-ipc": "/opt/curator/run/<seat>/host.sock").
type PeerEndpoint struct {
	SeatID     string            `json:"seat_id"`
	PublicKey  ed25519.PublicKey `json:"public_key,omitempty"`
	Transports map[string]string `json:"transports,omitempty"`
}

// Resolver looks up peer public keys and transport endpoints by seat ID.
// Phase 1 uses StaticResolver (or local shadow tables); Phase 2 plugs in
// seallink-manifest/1 (:9106) and Namecoin.
type Resolver interface {
	Resolve(ctx context.Context, seatID string) (PeerEndpoint, error)
}

// StaticResolver is a thread-safe in-memory Resolver.
type StaticResolver struct {
	mu    sync.RWMutex
	peers map[string]PeerEndpoint
}

// NewStaticResolver initializes an empty StaticResolver.
func NewStaticResolver() *StaticResolver {
	return &StaticResolver{peers: map[string]PeerEndpoint{}}
}

// Register adds or updates a peer endpoint.
func (r *StaticResolver) Register(ep PeerEndpoint) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.peers[ep.SeatID] = ep
}

func (r *StaticResolver) Resolve(_ context.Context, seatID string) (PeerEndpoint, error) {
	r.mu.RLock()
	ep, ok := r.peers[seatID]
	r.mu.RUnlock()
	if !ok {
		return PeerEndpoint{}, fmt.Errorf("%w: %s", ErrPeerNotFound, seatID)
	}
	return ep, nil
}

// CipherPlugin is the optional confidentiality layer orthogonal to Envelope
// signing ("none" is the default auditable signed-plaintext mode; E2EE plugins
// wrap/unwrap Message.Body transparently).
type CipherPlugin interface {
	Name() string
	Encrypt(ctx context.Context, peer PeerEndpoint, plaintext []byte) ([]byte, error)
	Decrypt(ctx context.Context, peer PeerEndpoint, ciphertext []byte) ([]byte, error)
}

// NoneCipher is the default zero-overhead signed-plaintext CipherPlugin.
type NoneCipher struct{}

func (NoneCipher) Name() string { return "none" }
func (NoneCipher) Encrypt(_ context.Context, _ PeerEndpoint, plaintext []byte) ([]byte, error) {
	return plaintext, nil
}
func (NoneCipher) Decrypt(_ context.Context, _ PeerEndpoint, ciphertext []byte) ([]byte, error) {
	return ciphertext, nil
}

// Transport delivers a canonical signed Message over one concrete channel
// (e.g., sanctuary-ipc, voxloom, matrix, nostr).
type Transport interface {
	Name() string
	Send(ctx context.Context, peer PeerEndpoint, msg Message) error
}

// SanctuaryIPCTransport delivers canonical signed seatmail Messages over a
// peer's Curator Host Unix domain socket (host.sock) using the standard
// newline-delimited JSON `enqueue` RPC.
type SanctuaryIPCTransport struct {
	Timeout time.Duration
}

// NewSanctuaryIPCTransport creates a Sanctuary Unix IPC Transport adapter.
func NewSanctuaryIPCTransport(timeout time.Duration) *SanctuaryIPCTransport {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &SanctuaryIPCTransport{Timeout: timeout}
}

func (*SanctuaryIPCTransport) Name() string { return "sanctuary-ipc" }

func (t *SanctuaryIPCTransport) Send(ctx context.Context, peer PeerEndpoint, msg Message) error {
	sockPath := strings.TrimSpace(peer.Transports["sanctuary-ipc"])
	if sockPath == "" {
		return fmt.Errorf("seatmail(sanctuary-ipc): peer %q has no sanctuary-ipc socket address", peer.SeatID)
	}
	msgRaw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	reqPayload := map[string]any{
		"op":        "enqueue",
		"execution": peer.SeatID,
		"notice": map[string]any{
			"id":        "seatmail-" + msg.Envelope.Nonce,
			"reference": msg.Envelope.Op,
			"prompt":    string(msgRaw),
		},
	}
	reqBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return err
	}
	reqBytes = append(reqBytes, '\n')

	dialer := &net.Dialer{Timeout: t.Timeout}
	conn, err := dialer.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return fmt.Errorf("seatmail(sanctuary-ipc): dial %s: %w", sockPath, err)
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(t.Timeout))
	}
	if _, err := conn.Write(reqBytes); err != nil {
		return fmt.Errorf("seatmail(sanctuary-ipc): write %s: %w", sockPath, err)
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("seatmail(sanctuary-ipc): read response from %s: %w", sockPath, err)
	}
	var resp struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("seatmail(sanctuary-ipc): decode response: %w", err)
	}
	if resp.Code != "ok" {
		return fmt.Errorf("seatmail(sanctuary-ipc): peer rejected message (code=%q)", resp.Code)
	}
	return nil
}

// Router dispatches a signed Message through the first registered Transport
// matching a peer's resolved transport table.
type Router struct {
	Resolver   Resolver
	Transports []Transport
}

// Send resolves toSeatID and transmits msg via the first matching transport.
func (r *Router) Send(ctx context.Context, msg Message) error {
	if r.Resolver == nil {
		return errors.New("seatmail: router requires Resolver")
	}
	peer, err := r.Resolver.Resolve(ctx, msg.Envelope.To)
	if err != nil {
		return err
	}
	for _, tr := range r.Transports {
		if addr := strings.TrimSpace(peer.Transports[tr.Name()]); addr != "" {
			return tr.Send(ctx, peer, msg)
		}
	}
	return fmt.Errorf("seatmail: no compatible transport for peer %q", peer.SeatID)
}
