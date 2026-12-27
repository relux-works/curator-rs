package seatproxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/relux-works/curator-rs/internal/harnessregistry"
)

// Health response headers identify the running proxy and its readiness receipt.
const (
	HealthHeaderInstance        = "X-Curator-Proxy-Instance"
	HealthHeaderConfigSHA256    = "X-Curator-Proxy-Config-SHA256"
	HealthHeaderArtifactsSHA256 = "X-Curator-Proxy-Artifacts-SHA256"
)

type healthIdentity struct {
	instanceID, configSHA256, artifactsSHA256 string
}

// AuditEvent records one sanitized proxy decision. It MUST NEVER contain
// secret values or raw authorization headers.
type AuditEvent struct {
	Timestamp time.Time `json:"timestamp"`
	SeatID    string    `json:"seat_id,omitempty"`
	Mode      string    `json:"mode"` // "mode_a" | "mode_b" | "unix_auth" | "sign_sock"
	Action    string    `json:"action"`
	Provider  string    `json:"provider,omitempty"`
	Harness   string    `json:"harness,omitempty"`
	Method    string    `json:"method,omitempty"`
	Host      string    `json:"host,omitempty"`
	Path      string    `json:"path,omitempty"`
	Injected  bool      `json:"injected"`
	Decision  string    `json:"decision,omitempty"`
	Status    int       `json:"status,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// BrokerConfig configures a host-side zero-secret credential-injecting proxy.
// Each Broker instance is strictly bound to one SeatID (never resolved from
// untrusted client headers).
type BrokerConfig struct {
	SeatID           string
	Bindings         []*SecretBinding
	CapabilityRules  []CredentialRule
	CATTL            time.Duration
	PassthroughPorts []int
	LookupIPAddr     func(context.Context, string) ([]net.IPAddr, error)
	CA               *EphemeralCA

	// BlockNonAllowlisted denies CONNECT requests to non-allowlisted hosts with
	// HTTP 403 instead of transparent TCP passthrough.
	BlockNonAllowlisted bool

	// UpstreamDialContext optionally overrides upstream dialing (used by tests).
	// When nil, defaults to standard OS net.Dialer (NO interface pinning, so all
	// egress honors the host's active VPN/utun routing table).
	UpstreamDialContext func(ctx context.Context, network, addr string) (net.Conn, error)

	// UpstreamTLSConfig optionally overrides upstream TLS verification (tests).
	UpstreamTLSConfig *tls.Config

	// AuditSink receives sanitized audit events when non-nil.
	AuditSink func(AuditEvent)

	// WarningSink optionally receives sanitized non-secret operational warnings
	// (e.g. credential hot-reload parse failure while retaining cached RAM token).
	WarningSink io.Writer
}

// Broker runs Mode A (BASE_URL reverse proxy) and Mode B (selective HTTPS MITM
// forward proxy with ephemeral CA + pure TCP passthrough on non-allowlisted
// hosts). Real credentials exist strictly in host RAM inside Bindings.
type Broker struct {
	health                  atomic.Pointer[healthIdentity]
	allowedPassthroughPorts map[int]struct{}
	lookupIPAddr            func(context.Context, string) ([]net.IPAddr, error)
	cfg                     BrokerConfig
	ca                      *EphemeralCA
	dialContext             func(ctx context.Context, network, addr string) (net.Conn, error)
	transport               *http.Transport
	wsTransport             *http.Transport

	ctx       context.Context
	cancel    context.CancelFunc
	tunnelSem chan struct{}

	mu        sync.Mutex
	tcpSrv    *http.Server
	tcpLn     net.Listener
	unixSrv   *http.Server
	unixLn    net.Listener
	unixPath  string
	unixDev   uint64
	unixIno   uint64
	events    auditRing
	closeOnce sync.Once
}

// NewBroker constructs a Broker holding real credentials strictly in RAM.
func NewBroker(cfg BrokerConfig) (*Broker, error) {
	if err := validateModeAMounts(cfg.CapabilityRules, cfg.Bindings); err != nil {
		return nil, err
	}
	ports := cfg.PassthroughPorts
	if len(ports) == 0 {
		ports = DefaultPassthroughPorts()
	}
	allowed := make(map[int]struct{}, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("seatproxy: invalid passthrough port %d", port)
		}
		allowed[port] = struct{}{}
	}
	lookup := cfg.LookupIPAddr
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	ca := cfg.CA
	if ca == nil {
		var err error
		ca, err = NewEphemeralCAWithOptions(EphemeralCAOptions{CATTL: cfg.CATTL})
		if err != nil {
			return nil, err
		}
	}
	dialFn := cfg.UpstreamDialContext
	if dialFn == nil {
		// Default OS routing with zero interface pinning so host VPN/utun routing
		// governs all upstream egress naturally.
		d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		dialFn = d.DialContext
	}
	var tlsCfg *tls.Config
	if cfg.UpstreamTLSConfig != nil {
		tlsCfg = cfg.UpstreamTLSConfig.Clone()
	}
	h2Transport := &http.Transport{
		DialContext:           dialFn,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		// Never chain onto ambient HTTPS_PROXY from host env (prevents loops).
		Proxy: nil,
	}
	var wsTLS *tls.Config
	if tlsCfg != nil {
		wsTLS = tlsCfg.Clone()
	}
	wsTransport := &http.Transport{
		DialContext:           dialFn,
		TLSClientConfig:       wsTLS,
		ForceAttemptHTTP2:     false,
		DisableCompression:    true,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		MaxIdleConns:          16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		Proxy:                 nil,
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &Broker{
		allowedPassthroughPorts: allowed,
		lookupIPAddr:            lookup,
		cfg:                     cfg,
		ca:                      ca,
		dialContext:             dialFn,
		transport:               h2Transport,
		wsTransport:             wsTransport,
		ctx:                     ctx,
		cancel:                  cancel,
		tunnelSem:               make(chan struct{}, 256),
	}, nil
}

func (b *Broker) passthroughPortSet() map[int]struct{} { return b.allowedPassthroughPorts }

func (b *Broker) lookupIPAddrFn() func(context.Context, string) ([]net.IPAddr, error) {
	return b.lookupIPAddr
}

func mountMatches(mount, reqPath string) bool {
	return reqPath == mount || strings.HasPrefix(reqPath, mount+"/")
}

func validateModeAMounts(rules []CredentialRule, bindings []*SecretBinding) error {
	var mounts []string
	for _, bind := range bindings {
		if bind == nil {
			return errors.New("seatproxy: nil harness binding")
		}
		if bind.Profile.ModeAMount != "" {
			mounts = append(mounts, strings.TrimRight(bind.Profile.ModeAMount, "/"))
		}
	}
	for _, rule := range rules {
		if (rule.ModeAMount == "") != (rule.ModeAUpstream == nil) {
			return errors.New("seatproxy: incomplete capability mount")
		}
		if rule.ModeAMount != "" {
			mounts = append(mounts, strings.TrimRight(rule.ModeAMount, "/"))
		}
	}
	for i, mount := range mounts {
		for _, other := range mounts[:i] {
			if mountMatches(mount, other) || mountMatches(other, mount) {
				return fmt.Errorf("seatproxy: overlapping Mode A mounts %q and %q", mount, other)
			}
		}
	}
	return nil
}

// CA returns the ephemeral local root CA used for selective Mode B MITM.
func (b *Broker) CA() *EphemeralCA { return b.ca }

const (
	maxRetainedAuditEvents = 4096
	maxAuditFieldBytes     = 512
	defaultHTTPIdleTimeout = 120 * time.Second
)

func truncateAuditField(s string) string {
	if len(s) > maxAuditFieldBytes {
		s = s[:maxAuditFieldBytes]
	}
	return strings.Clone(s)
}

type auditRing struct {
	buf   []AuditEvent
	head  int
	count int
}

func (r *auditRing) push(ev AuditEvent) {
	if len(r.buf) < maxRetainedAuditEvents {
		r.buf = append(r.buf, ev)
		r.count = len(r.buf)
		return
	}
	r.buf[r.head] = ev
	r.head = (r.head + 1) % maxRetainedAuditEvents
	r.count = maxRetainedAuditEvents
}

func (r *auditRing) snapshot() []AuditEvent {
	if r.count == 0 {
		return nil
	}
	out := make([]AuditEvent, r.count)
	if len(r.buf) < maxRetainedAuditEvents || r.head == 0 {
		copy(out, r.buf[:r.count])
		return out
	}
	n := copy(out, r.buf[r.head:])
	copy(out[n:], r.buf[:r.head])
	return out
}

func isLoopbackBindAddr(addr string) bool {
	h, _, err := net.SplitHostPort(addr)
	if err != nil || h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.Zone() == "" && ip.Unmap().IsLoopback()
}

func ensureSafeSocketParentDir(sockPath string) error {
	dir := filepath.Clean(filepath.Dir(sockPath))
	if err := rejectSeatArtifactSymlinks(dir); err != nil {
		return err
	}
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if err := EnsureSeatArtifactDir(dir, SeatArtifactPerms{DirMode: 0o750, FileMode: 0o600, GID: -1}); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("seatproxy: refusing socket directory %s not owned by current user", dir)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("seatproxy: refusing group/world-writable socket directory %s (mode %04o)", dir, info.Mode().Perm())
	}
	return nil
}

func prepareSocketPath(sockPath string) error {
	info, err := os.Lstat(sockPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("seatproxy: refusing to remove non-socket path %s", sockPath)
	}
	return os.Remove(sockPath)
}

func chmodVerifiedSocket(sockPath string, mode os.FileMode) (uint64, uint64, error) {
	before, err := os.Lstat(sockPath)
	if err != nil {
		return 0, 0, err
	}
	if before.Mode()&os.ModeSymlink != 0 || before.Mode()&os.ModeSocket == 0 {
		return 0, 0, fmt.Errorf("seatproxy: refusing to chmod non-socket path %s", sockPath)
	}
	stBefore, ok := before.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("seatproxy: missing socket inode metadata")
	}
	if err := os.Chmod(sockPath, mode); err != nil {
		return uint64(stBefore.Dev), stBefore.Ino, err
	}
	after, err := os.Lstat(sockPath)
	if err != nil {
		return uint64(stBefore.Dev), stBefore.Ino, err
	}
	stAfter, ok := after.Sys().(*syscall.Stat_t)
	if !ok || after.Mode()&os.ModeSymlink != 0 || after.Mode()&os.ModeSocket == 0 ||
		uint64(stAfter.Dev) != uint64(stBefore.Dev) || stAfter.Ino != stBefore.Ino {
		return uint64(stBefore.Dev), stBefore.Ino, fmt.Errorf("seatproxy: socket identity changed during chmod on %s", sockPath)
	}
	return uint64(stBefore.Dev), stBefore.Ino, nil
}

func acquireSocketPathLock(sockPath string) (func(), error) {
	lockPath := sockPath + ".lock"
	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("seatproxy: open socket lock %s: %w", lockPath, err)
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != uint32(os.Geteuid()) {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("seatproxy: unsafe socket lock %s", lockPath)
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("seatproxy: flock %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		_ = syscall.Close(fd)
	}, nil
}

func removeVerifiedSocket(sockPath string, dev, ino uint64) error {
	if sockPath == "" || (dev == 0 && ino == 0) {
		return nil
	}
	unlock, lerr := acquireSocketPathLock(sockPath)
	if lerr != nil {
		return lerr
	}
	defer unlock()
	info, err := os.Lstat(sockPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Dev) != dev || st.Ino != ino {
		return nil
	}
	if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// StartTCP starts listening on loopback addr (e.g. "127.0.0.1:0") and returns
// the bound TCP address string.
func (b *Broker) StartTCP(addr string) (string, error) {
	if strings.TrimSpace(addr) == "" {
		addr = "127.0.0.1:0"
	}
	if !isLoopbackBindAddr(addr) {
		return "", fmt.Errorf("seatproxy: refusing non-loopback listen address %q", addr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", fmt.Errorf("seatproxy: listen tcp %s: %w", addr, err)
	}
	srv := &http.Server{
		Handler:           b,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       defaultHTTPIdleTimeout,
	}
	b.mu.Lock()
	b.tcpLn = ln
	b.tcpSrv = srv
	b.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

// StartUnix starts a per-seat Unix domain socket listener enforcing kernel peer
// UID verification (LOCAL_PEERCRED / SO_PEERCRED) on every accepted connection.
func (b *Broker) StartUnix(sockPath string, allowedUID uint32, mode os.FileMode) error {
	clean := strings.TrimSpace(sockPath)
	if clean == "" {
		return fmt.Errorf("seatproxy: unix socket path required")
	}
	if mode == 0 {
		mode = 0o660
	}
	if err := ensureSafeSocketParentDir(clean); err != nil {
		return fmt.Errorf("seatproxy: unix socket parent dir: %w", err)
	}
	unlock, err := acquireSocketPathLock(clean)
	if err != nil {
		return err
	}
	if err := prepareSocketPath(clean); err != nil {
		unlock()
		return fmt.Errorf("seatproxy: prepare unix %s: %w", clean, err)
	}
	rawLn, err := net.Listen("unix", clean)
	if err != nil {
		unlock()
		return fmt.Errorf("seatproxy: listen unix %s: %w", clean, err)
	}
	if ul, ok := rawLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	sockDev, sockIno, err := chmodVerifiedSocket(clean, mode)
	unlock()
	if err != nil {
		_ = rawLn.Close()
		removeVerifiedSocket(clean, sockDev, sockIno)
		return fmt.Errorf("seatproxy: chmod unix %s: %w", clean, err)
	}
	authLn := &peerAuthListener{
		Listener:   rawLn,
		allowedUID: allowedUID,
		broker:     b,
	}
	srv := &http.Server{
		Handler:           b,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       defaultHTTPIdleTimeout,
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, unixPeerCtxKey{}, true)
		},
	}
	b.mu.Lock()
	b.unixLn = authLn
	b.unixSrv = srv
	b.unixPath = clean
	b.unixDev = sockDev
	b.unixIno = sockIno
	b.mu.Unlock()

	go func() {
		_ = srv.Serve(authLn)
	}()
	return nil
}

// Close shuts down all listeners and active proxy transports cleanly.
func (b *Broker) Close() error {
	var firstErr error
	b.closeOnce.Do(func() {
		b.cancel()
		b.mu.Lock()
		tcpSrv, unixSrv := b.tcpSrv, b.unixSrv
		unixPath, unixDev, unixIno := b.unixPath, b.unixDev, b.unixIno
		b.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if tcpSrv != nil {
			if err := tcpSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				firstErr = err
			}
		}
		if unixSrv != nil {
			if err := unixSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) && firstErr == nil {
				firstErr = err
			}
		}
		if unixPath != "" {
			if cerr := removeVerifiedSocket(unixPath, unixDev, unixIno); cerr != nil && firstErr == nil {
				firstErr = cerr
			}
		}
		b.transport.CloseIdleConnections()
		b.wsTransport.CloseIdleConnections()
	})
	return firstErr
}

// AuditEvents returns a copy of recorded sanitized audit events.
func (b *Broker) AuditEvents() []AuditEvent {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.events.snapshot()
}

func (b *Broker) recordAudit(ev AuditEvent) {
	ev.Timestamp = time.Now().UTC()
	if ev.SeatID == "" {
		ev.SeatID = b.cfg.SeatID
	}
	ev.Method = truncateAuditField(ev.Method)
	ev.Host = truncateAuditField(ev.Host)
	ev.Path = truncateAuditField(ev.Path)
	ev.Error = truncateAuditField(ev.Error)
	b.mu.Lock()
	b.events.push(ev)
	sink := b.cfg.AuditSink
	b.mu.Unlock()
	if sink != nil {
		sink(ev)
	}
}

func (b *Broker) allRealSecrets() []string {
	var out []string
	for _, bind := range b.cfg.Bindings {
		out = append(out, bind.AllRealSecrets()...)
	}
	for _, rule := range b.cfg.CapabilityRules {
		if rule.Source != nil {
			out = append(out, rule.Source.AllActiveSecrets()...)
		}
	}
	return out
}

func (b *Broker) responseReplacePairs() []replacePair {
	var pairs []replacePair
	seen := make(map[string]struct{})
	addSecret := func(s string) {
		if s == "" {
			return
		}
		if _, dup := seen[s]; dup {
			return
		}
		seen[s] = struct{}{}
		pairs = append(pairs, replacePair{from: []byte(s), to: []byte(redactedMarker)})
	}
	for _, secret := range b.allRealSecrets() {
		addSecret(secret)
		if esc := url.QueryEscape(secret); esc != secret {
			addSecret(esc)
		}
	}
	for _, rule := range b.cfg.CapabilityRules {
		if rule.InjectMode == InjectBasicGit && rule.Source != nil {
			user := rule.BasicUsername
			if user == "" {
				user = "x-access-token"
			}
			for _, tok := range rule.Source.AllActiveSecrets() {
				if tok != "" {
					addSecret(base64.StdEncoding.EncodeToString([]byte(user + ":" + tok)))
				}
			}
		}
	}
	for _, bind := range b.cfg.Bindings {
		pairs = append(pairs, bind.AccountIDReplacePairs()...)
	}
	return pairs
}

// SetHealthIdentity publishes all three readiness headers in one atomic update.
func (b *Broker) SetHealthIdentity(instanceID, configSHA256, artifactsSHA256 string) {
	b.health.Store(&healthIdentity{instanceID, configSHA256, artifactsSHA256})
}

// ServeHTTP dispatches Mode B CONNECT tunnels and Mode A BASE_URL reverse-proxy
// requests.
func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		b.handleConnect(w, r)
		return
	}
	if r.URL.Opaque != "" || r.URL.User != nil || !strings.HasPrefix(r.URL.Path, "/") {
		http.Error(w, "curator_proxy_bad_request_target", http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if id := b.health.Load(); id != nil {
			w.Header().Set(HealthHeaderInstance, id.instanceID)
			w.Header().Set(HealthHeaderConfigSHA256, id.configSHA256)
			w.Header().Set(HealthHeaderArtifactsSHA256, id.artifactsSHA256)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	if bind, upstream, restPath, ok := b.matchModeA(r.URL.Path); ok {
		b.handleModeA(w, r, bind, upstream, restPath)
		return
	}
	if rule, rawRest := b.matchCapabilityModeA(r.URL.Path, r.URL.RawPath); rule != nil {
		b.handleCapabilityModeA(w, r, rule, rawRest)
		return
	}
	http.Error(w, "curator_proxy_unknown_route", http.StatusNotFound)
}

// matchCapabilityModeA routes on the decoded path and preserves the original
// escaping of the suffix, even when the mount itself was percent-encoded.
func (b *Broker) matchCapabilityModeA(reqPath, rawPath string) (*CredentialRule, string) {
	var best *CredentialRule
	for i := range b.cfg.CapabilityRules {
		rule := &b.cfg.CapabilityRules[i]
		if rule.ModeAMount != "" && mountMatches(rule.ModeAMount, reqPath) && (best == nil || len(rule.ModeAMount) > len(best.ModeAMount)) {
			best = rule
		}
	}
	if best == nil || rawPath == "" {
		return best, ""
	}
	// Each escape represents exactly one byte of URL.Path.
	offset := 0
	for i := 0; i < len(best.ModeAMount) && offset < len(rawPath); i++ {
		if rawPath[offset] == '%' {
			offset += 3
		} else {
			offset++
		}
	}
	if offset >= len(rawPath) {
		return best, ""
	}
	suffix := rawPath[offset:]
	// The separator belongs to the mount boundary, even when encoded.
	if len(suffix) >= 3 && strings.EqualFold(suffix[:3], "%2f") {
		suffix = "/" + suffix[3:]
	}
	return best, suffix
}

type unixPeerCtxKey struct{}

// checkModeALoopbackCaller rejects browser cross-origin and DNS-rebinding calls
// against Mode A loopback mounts (Host must be loopback on TCP; Origin and
// cross-site Sec-Fetch-Site are always refused).
func checkModeALoopbackCaller(r *http.Request) (bool, string) {
	if strings.TrimSpace(r.Header.Get("Origin")) != "" {
		return false, "origin_denied"
	}
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "none" && sfs != "same-origin" {
		return false, "cross_site_denied"
	}
	if isUnix, _ := r.Context().Value(unixPeerCtxKey{}).(bool); isUnix {
		return true, ""
	}
	if strings.TrimSpace(r.Host) != "" {
		h, _ := splitHostPortDefault(r.Host, "")
		if h != "127.0.0.1" && h != "localhost" && h != "::1" {
			return false, "host_header_denied"
		}
	}
	return true, ""
}

func (b *Broker) handleCapabilityModeA(w http.ResponseWriter, r *http.Request, rule *CredentialRule, rawRest string) {
	upstream := rule.ModeAUpstream
	unsafePath := capabilityPathTraversal(r.URL.Path) || capabilityPathTraversal(r.URL.RawPath)
	rest := strings.TrimPrefix(r.URL.Path, rule.ModeAMount)
	if rest == "" {
		rest = "/"
	}
	ev := AuditEvent{Mode: "mode_a", Provider: rule.Provider, Method: r.Method, Host: upstream.Host, Path: rest}
	if okCaller, callerReason := checkModeALoopbackCaller(r); !okCaller {
		ev.Decision, ev.Action, ev.Status, ev.Error = string(DecisionDenyPolicy), "capability_denied", http.StatusForbidden, callerReason
		b.recordAudit(ev)
		http.Error(w, "curator_proxy_"+callerReason, ev.Status)
		return
	}
	decision, reason := DecisionDenyPolicy, "path_traversal_denied"
	if !unsafePath {
		decision, reason = evaluateCapabilityRule(rule, rest, rawRest, r.URL.RawQuery, r.Method)
	}
	ev.Decision = string(decision)
	if decision == DecisionDenyPolicy || decision == DecisionDenyScope {
		ev.Action, ev.Status, ev.Error = "capability_denied", http.StatusForbidden, reason
		b.recordAudit(ev)
		http.Error(w, "curator_proxy_"+reason, ev.Status)
		return
	}
	if okAuth, authReason := validateModeAAuthHeader(r.Header, rule); !okAuth {
		ev.Decision, ev.Action, ev.Status, ev.Error = string(DecisionDenyPolicy), "capability_denied", http.StatusForbidden, authReason
		b.recordAudit(ev)
		http.Error(w, "curator_proxy_"+authReason, ev.Status)
		return
	}
	bodyBuf, replayable := bufferReplayableBody(r)
	b.maybeReloadCapabilitySource(r.Context(), rule, "mode_a", upstream.Host, rest, false)
	preSubHdrs := r.Header.Clone()
	stripConnectionNominatedHeaders(preSubHdrs, isWebSocketRequest(r))
	out := r.Clone(r.Context())
	out.Header = preSubHdrs.Clone()
	injected, sentToken, err := injectCapabilityHeaderWithToken(r.Context(), out.Header, rule)
	if err != nil {
		ev.Action, ev.Status, ev.Decision = "capability_token_error", http.StatusBadGateway, string(DecisionDenyPolicy)
		ev.Error = "token source failed"
		b.recordAudit(ev)
		http.Error(w, "curator_proxy_token_source_error", ev.Status)
		return
	}
	ev.Injected = injected
	if !injected {
		ev.Decision = string(DecisionAllowNoSwap)
	}
	suffix := &url.URL{Path: rest, RawPath: rawRest}
	base := *upstream
	if base.Path == "" {
		base.Path = "/"
	}
	target := base.JoinPath(suffix.EscapedPath())
	transport := b.selectTransport(r)
	if injected {
		hdrName := rule.InjectHeader
		if hdrName == "" {
			hdrName = "Authorization"
		}
		transport = &retryOn401RoundTripper{
			base:        transport,
			replayable:  replayable,
			bodyBuf:     bodyBuf,
			wasInjected: func() bool { return injected },
			reloadOn401: func(ctx context.Context) bool {
				b.maybeReloadCapabilitySource(ctx, rule, "mode_a", upstream.Host, rest, true)
				newTok, terr := rule.Source.Token(ctx)
				return terr == nil && newTok != "" && newTok != sentToken
			},
			prepareRetry: func(retryReq *http.Request) error {
				restoreHeaderKeys(retryReq.Header, preSubHdrs, hdrName, "Authorization")
				_, _, ierr := injectCapabilityHeaderWithToken(retryReq.Context(), retryReq.Header, rule)
				return ierr
			},
		}
	}
	rp := httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			u := *target
			u.RawQuery, u.ForceQuery = r.URL.RawQuery, r.URL.ForceQuery
			pr.Out.URL, pr.Out.Host = &u, u.Host
			pr.Out.Header.Del("Accept-Encoding")
		},
		ModifyResponse: func(resp *http.Response) error {
			if err := b.scrubResponseStrict(resp); err != nil {
				return err
			}
			ev.Action, ev.Status = "capability_forward", resp.StatusCode
			b.recordAudit(ev)
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			ev.Action, ev.Status = "upstream_error", http.StatusBadGateway
			ev.Error = "upstream request failed"
			b.recordAudit(ev)
			http.Error(rw, "curator_proxy_upstream_error", ev.Status)
		},
	}
	rp.ServeHTTP(w, out)
}

func (b *Broker) matchModeA(reqPath string) (*SecretBinding, *url.URL, string, bool) {
	for _, bind := range b.cfg.Bindings {
		p := bind.Profile
		if !p.ModeASupported || p.ModeAMount == "" || p.ModeAUpstream == "" {
			continue
		}
		mount := strings.TrimRight(p.ModeAMount, "/")
		if mountMatches(mount, reqPath) {
			u, err := url.Parse(p.ModeAUpstream)
			if err != nil {
				continue
			}
			rest := strings.TrimPrefix(reqPath, mount)
			if rest == "" {
				rest = "/"
			}
			return bind, u, rest, true
		}
	}
	return nil, nil, "", false
}

func (b *Broker) handleModeA(w http.ResponseWriter, r *http.Request, bind *SecretBinding, upstream *url.URL, restPath string) {
	if okCaller, callerReason := checkModeALoopbackCaller(r); !okCaller {
		b.recordAudit(AuditEvent{
			Mode:     "mode_a",
			Action:   "mode_a_denied",
			Harness:  bind.Profile.Name,
			Method:   r.Method,
			Host:     upstream.Host,
			Path:     restPath,
			Decision: string(DecisionDenyPolicy),
			Status:   http.StatusForbidden,
			Error:    callerReason,
		})
		http.Error(w, "curator_proxy_"+callerReason, http.StatusForbidden)
		return
	}
	bodyBuf, replayable := bufferReplayableBody(r)
	b.maybeReloadBinding(r.Context(), bind, "mode_a", upstream.Host, restPath, false)
	var preSubHdrs http.Header
	preSubRawQuery := r.URL.RawQuery
	sentAccess := ""
	injected := false
	transport := &retryOn401RoundTripper{
		base:        b.selectTransport(r),
		replayable:  replayable,
		bodyBuf:     bodyBuf,
		wasInjected: func() bool { return injected },
		reloadOn401: func(ctx context.Context) bool {
			b.maybeReloadBinding(ctx, bind, "mode_a", upstream.Host, restPath, true)
			newAccess, _, _ := bind.SnapshotReal()
			return newAccess != "" && newAccess != sentAccess
		},
		prepareRetry: func(retryReq *http.Request) error {
			restoreKeys := append(append([]string(nil), bind.Profile.HeaderNames...), bind.Profile.AccountIDHeader)
			restoreHeaderKeys(retryReq.Header, preSubHdrs, restoreKeys...)
			retryReq.URL.Path = restPath
			retryReq.URL.RawPath = ""
			retryReq.URL.RawQuery = preSubRawQuery
			substituteRequest(retryReq, bind)
			return nil
		},
	}
	rp := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1, // Streaming SSE safe (zero buffering)
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = upstream.Scheme
			pr.Out.URL.Host = upstream.Host
			pr.Out.URL.Path = restPath
			pr.Out.URL.RawPath = ""
			pr.Out.Host = upstream.Host
			if !isWebSocketRequest(pr.In) && !isGRPCRequest(pr.In) {
				pr.Out.Header.Del("Accept-Encoding")
			}
			// Capture ReverseProxy-sanitized headers before substitution so 401
			// retries never restore stripped hop-by-hop or Connection-nominated keys.
			preSubHdrs = pr.Out.Header.Clone()
			if ok, usedAccess := substituteRequestWithToken(pr.Out, bind); ok {
				injected = true
				sentAccess = usedAccess
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if err := b.scrubResponseStrict(resp); err != nil {
				return err
			}
			b.recordAudit(AuditEvent{
				Mode:     "mode_a",
				Action:   "proxy_request",
				Harness:  bind.Profile.Name,
				Method:   r.Method,
				Host:     upstream.Host,
				Path:     restPath,
				Injected: injected,
				Status:   resp.StatusCode,
			})
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			b.recordAudit(AuditEvent{
				Mode:     "mode_a",
				Action:   "upstream_error",
				Harness:  bind.Profile.Name,
				Method:   req.Method,
				Host:     upstream.Host,
				Path:     restPath,
				Injected: injected,
				Status:   http.StatusBadGateway,
				Error:    scrubString(err.Error(), b.allRealSecrets()),
			})
			http.Error(rw, "curator_proxy_upstream_error", http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, r)
}

func stripConnectionNominatedHeaders(h http.Header, preserveUpgrade bool) {
	connVals := h.Values("Connection")
	if len(connVals) == 0 {
		return
	}
	var kept []string
	for _, raw := range connVals {
		for _, tok := range strings.Split(raw, ",") {
			name := strings.TrimSpace(tok)
			if name == "" {
				continue
			}
			if preserveUpgrade && strings.EqualFold(name, "Upgrade") {
				kept = append(kept, "Upgrade")
				continue
			}
			h.Del(name)
		}
	}
	h.Del("Connection")
	if len(kept) > 0 {
		h.Set("Connection", strings.Join(kept, ", "))
	}
}

func isWebSocketRequest(r *http.Request) bool {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) == "" {
		return false
	}
	for _, raw := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(raw, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

func isGRPCRequest(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	return strings.HasPrefix(ct, "application/grpc")
}

func (b *Broker) selectTransport(r *http.Request) http.RoundTripper {
	if isWebSocketRequest(r) {
		return b.wsTransport
	}
	return b.transport
}

func parseContentEncodings(h http.Header) []string {
	var out []string
	for _, raw := range h.Values("Content-Encoding") {
		for _, tok := range strings.Split(raw, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t == "" || t == "identity" {
				continue
			}
			out = append(out, t)
		}
	}
	return out
}

func (b *Broker) scrubResponse(resp *http.Response) {
	_ = b.scrubResponseStrict(resp)
}

func decompressOrRejectResponseEncoding(resp *http.Response) error {
	if resp.StatusCode == http.StatusSwitchingProtocols ||
		resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusNotModified {
		return nil
	}
	// HEAD responses carry no response body (and Go's HTTP/2 transport uses
	// http2noBody != http.NoBody); preserve Content-Encoding metadata without
	// invoking gzip.NewReader on an empty body.
	if resp.Request != nil && resp.Request.Method == http.MethodHead {
		return nil
	}
	if resp.Body == nil || resp.Body == http.NoBody {
		return nil
	}
	encs := parseContentEncodings(resp.Header)
	if len(encs) == 1 && encs[0] == "gzip" {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return fmt.Errorf("seatproxy: invalid gzip response encoding: %w", err)
		}
		resp.Body = &gzipBodyCloser{Reader: gz, raw: resp.Body}
		resp.Header.Del("Content-Encoding")
		resp.ContentLength = -1
		resp.Header.Del("Content-Length")
		return nil
	}
	if len(encs) > 0 {
		return fmt.Errorf("seatproxy: unsupported response encoding %q", strings.Join(encs, ","))
	}
	return nil
}

func (b *Broker) scrubResponseStrict(resp *http.Response) error {
	pairs := b.responseReplacePairs()
	if len(pairs) > 0 {
		rewriteHeaders(resp.Header, pairs)
	}
	if err := decompressOrRejectResponseEncoding(resp); err != nil {
		return err
	}
	// CRITICAL: preserve io.ReadWriteCloser on 101 Switching Protocols (WebSocket
	// upgrade) and avoid wrapping empty HEAD/204/304 bodies.
	if resp.StatusCode == http.StatusSwitchingProtocols ||
		resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusNotModified ||
		(resp.Request != nil && resp.Request.Method == http.MethodHead) {
		return nil
	}
	if resp.Body == nil || resp.Body == http.NoBody {
		return nil
	}
	if len(pairs) > 0 {
		resp.Body = &scrubbedResponseBody{
			ReadCloser: &streamReplacer{src: resp.Body, pairs: pairs},
			resp:       resp,
			pairs:      pairs,
		}
		resp.ContentLength = -1
		resp.Header.Del("Content-Length")
	}
	return nil
}

// ReverseProxy closes the body after EOF and before forwarding trailers.
type scrubbedResponseBody struct {
	io.ReadCloser
	resp  *http.Response
	pairs []replacePair
}

func (b *scrubbedResponseBody) Close() error {
	err := b.ReadCloser.Close()
	rewriteHeaders(b.resp.Trailer, b.pairs)
	return err
}

type gzipBodyCloser struct {
	*gzip.Reader
	raw io.Closer
}

func (g *gzipBodyCloser) Close() error {
	err1 := g.Reader.Close()
	err2 := g.raw.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

const maxAccountRewriteBodyBytes = 256 * 1024

// substituteRequest applies host-RAM macro->real substitution on allowlisted
// headers, URL path/query account-ID references, and small JSON bodies.
func substituteRequest(req *http.Request, bind *SecretBinding) bool {
	injected, _ := substituteRequestWithToken(req, bind)
	return injected
}

func substituteRequestWithToken(req *http.Request, bind *SecretBinding) (bool, string) {
	realAccess, _, realAcct := bind.SnapshotReal()
	injected := substituteHeadersWithSnapshot(req.Header, bind, realAccess, realAcct)
	if bind.AccountIDMacro == "" || realAcct == "" || bind.AccountIDMacro == realAcct {
		return injected, realAccess
	}
	if strings.Contains(req.URL.Path, bind.AccountIDMacro) {
		req.URL.Path = strings.ReplaceAll(req.URL.Path, bind.AccountIDMacro, realAcct)
		req.URL.RawPath = ""
		injected = true
	}
	if strings.Contains(req.URL.RawQuery, bind.AccountIDMacro) {
		req.URL.RawQuery = strings.ReplaceAll(req.URL.RawQuery, bind.AccountIDMacro, realAcct)
		injected = true
	}
	ct := strings.ToLower(strings.TrimSpace(req.Header.Get("Content-Type")))
	if req.Body != nil && req.Body != http.NoBody &&
		req.ContentLength > 0 && req.ContentLength <= maxAccountRewriteBodyBytes &&
		strings.Contains(ct, "json") {
		raw, err := io.ReadAll(io.LimitReader(req.Body, maxAccountRewriteBodyBytes+1))
		_ = req.Body.Close()
		if err == nil && len(raw) <= maxAccountRewriteBodyBytes {
			if bytes.Contains(raw, []byte(bind.AccountIDMacro)) {
				raw = bytes.ReplaceAll(raw, []byte(bind.AccountIDMacro), []byte(realAcct))
				injected = true
			}
		}
		req.Body = io.NopCloser(bytes.NewReader(raw))
		req.ContentLength = int64(len(raw))
		req.Header.Del("Content-Length")
	}
	return injected, realAccess
}

// substituteHeaders replaces worthless seat macros in allowlisted request
// headers with real host-RAM credentials strictly in place.
func substituteHeaders(h http.Header, bind *SecretBinding) bool {
	realAccess, _, realAcct := bind.SnapshotReal()
	return substituteHeadersWithSnapshot(h, bind, realAccess, realAcct)
}

func substituteHeadersWithSnapshot(h http.Header, bind *SecretBinding, realAccess, realAcct string) bool {
	injected := false
	if bind.AccessMacro != "" && realAccess != "" {
		for _, hdrName := range bind.Profile.HeaderNames {
			vals := h.Values(hdrName)
			if len(vals) == 0 {
				continue
			}
			changed := false
			updated := make([]string, len(vals))
			for i, v := range vals {
				if strings.Contains(v, bind.AccessMacro) {
					updated[i] = strings.ReplaceAll(v, bind.AccessMacro, realAccess)
					changed = true
				} else {
					updated[i] = v
				}
			}
			if changed {
				h.Del(hdrName)
				for _, v := range updated {
					h.Add(hdrName, v)
				}
				injected = true
			}
		}
	}
	if bind.Profile.AccountIDHeader != "" && bind.AccountIDMacro != "" && realAcct != "" {
		vals := h.Values(bind.Profile.AccountIDHeader)
		if len(vals) > 0 {
			changed := false
			updated := make([]string, len(vals))
			for i, v := range vals {
				if strings.Contains(v, bind.AccountIDMacro) {
					updated[i] = strings.ReplaceAll(v, bind.AccountIDMacro, realAcct)
					changed = true
				} else {
					updated[i] = v
				}
			}
			if changed {
				h.Del(bind.Profile.AccountIDHeader)
				for _, v := range updated {
					h.Add(bind.Profile.AccountIDHeader, v)
				}
				injected = true
			}
		}
	}
	return injected
}

func ruleMatchesHost(rules []harnessregistry.ProxyAllowRule, host string) bool {
	for _, r := range rules {
		if strings.EqualFold(r.Host, host) {
			return true
		}
	}
	return false
}

func ruleMatchesHostPath(rules []harnessregistry.ProxyAllowRule, host, reqPath string) bool {
	// Reject path traversal attempts before checking prefix allowlists.
	if strings.Contains(reqPath, "..") {
		return false
	}
	cleanPath := path.Clean("/" + reqPath)
	for _, r := range rules {
		if !strings.EqualFold(r.Host, host) {
			continue
		}
		if len(r.PathPrefixes) == 0 {
			return true
		}
		for _, prefix := range r.PathPrefixes {
			if prefix == "" || prefix == "/" {
				return true
			}
			trimmed := strings.TrimRight(prefix, "/")
			for _, cand := range []string{cleanPath, reqPath} {
				if strings.HasSuffix(prefix, "/") {
					if strings.HasPrefix(cand, prefix) {
						return true
					}
				} else if cand == trimmed || strings.HasPrefix(cand, trimmed+"/") {
					return true
				}
			}
		}
	}
	return false
}

type peerAuthListener struct {
	net.Listener
	allowedUID uint32
	broker     *Broker
}

func (l *peerAuthListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uc, ok := conn.(*net.UnixConn)
		if !ok {
			_ = conn.Close()
			continue
		}
		uid, perr := peerUID(uc)
		if perr != nil || uid != l.allowedUID {
			l.broker.recordAudit(AuditEvent{
				Mode:   "unix_auth",
				Action: "peer_uid_denied",
				Status: http.StatusForbidden,
			})
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}
