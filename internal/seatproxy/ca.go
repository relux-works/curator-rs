// Package seatproxy implements the zero-secret credential-injecting proxy for
// isolated Haligward seats (Mode A BASE_URL reverse proxy + Mode B selective
// HTTPS forward MITM proxy with ephemeral local CA).
package seatproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	DefaultCATTL             = 720 * time.Hour
	MinCATTL                 = time.Hour
	DefaultLeafTTL           = 24 * time.Hour
	DefaultLeafRefreshMargin = time.Hour
)

// ValidateCATTL requires the CA lifetime to exceed MinCATTL.
func ValidateCATTL(ttl time.Duration) error {
	if ttl <= MinCATTL {
		return fmt.Errorf("seatproxy: CA TTL %s must be greater than %s", ttl, MinCATTL)
	}
	return nil
}

// EphemeralCAOptions configures certificate lifetimes and the clock. Zero
// durations and a nil clock select the defaults.
type EphemeralCAOptions struct {
	CATTL         time.Duration
	LeafTTL       time.Duration
	RefreshMargin time.Duration
	Now           func() time.Time
}

// EphemeralCA holds an in-memory per-run ECDSA P-256 root CA and mints leaf
// certificates strictly for explicitly allowlisted provider hostnames.
// The CA private key NEVER touches disk.
type EphemeralCA struct {
	cert          *x509.Certificate
	key           *ecdsa.PrivateKey
	certPEM       []byte
	leafTTL       time.Duration
	refreshMargin time.Duration
	now           func() time.Time

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

// NewEphemeralCA generates an in-memory root CA with the default options.
func NewEphemeralCA() (*EphemeralCA, error) {
	return NewEphemeralCAWithOptions(EphemeralCAOptions{})
}

// NewEphemeralCAWithOptions generates an in-memory ECDSA P-256 root CA.
func NewEphemeralCAWithOptions(opts EphemeralCAOptions) (*EphemeralCA, error) {
	if opts.CATTL == 0 {
		opts.CATTL = DefaultCATTL
	} else if err := ValidateCATTL(opts.CATTL); err != nil {
		return nil, err
	}
	if opts.LeafTTL < 0 {
		return nil, fmt.Errorf("seatproxy: leaf TTL %s must be > 0", opts.LeafTTL)
	}
	if opts.LeafTTL == 0 {
		opts.LeafTTL = DefaultLeafTTL
	}
	if opts.RefreshMargin < 0 {
		return nil, fmt.Errorf("seatproxy: refresh margin %s must be >= 0", opts.RefreshMargin)
	}
	if opts.RefreshMargin == 0 {
		opts.RefreshMargin = DefaultLeafRefreshMargin
	}
	if opts.LeafTTL <= opts.RefreshMargin {
		return nil, fmt.Errorf("seatproxy: leaf TTL %s must exceed refresh margin %s", opts.LeafTTL, opts.RefreshMargin)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("seatproxy: generating CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := opts.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Haligward Ephemeral Seat Proxy CA",
			Organization: []string{"Haligward Local Broker"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(opts.CATTL),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("seatproxy: creating CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("seatproxy: parsing CA cert: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &EphemeralCA{
		cert:          cert,
		key:           key,
		certPEM:       pemBytes,
		leafTTL:       opts.LeafTTL,
		refreshMargin: opts.RefreshMargin,
		now:           opts.Now,
		cache:         make(map[string]*tls.Certificate),
	}, nil
}

// CertPEM returns the public PEM-encoded root CA certificate (safe to expose
// to the seat via SSL_CERT_FILE / NODE_EXTRA_CA_CERTS; contains zero secrets).
func (ca *EphemeralCA) CertPEM() []byte {
	out := make([]byte, len(ca.certPEM))
	copy(out, ca.certPEM)
	return out
}

// WriteCombinedCABundle writes a PEM bundle containing the host system root
// CAs (when available) plus this ephemeral CA certificate. Using a combined
// bundle for SSL_CERT_FILE / REQUESTS_CA_BUNDLE ensures both allowlisted MITM
// hosts and non-allowlisted pure-passthrough HTTPS hosts verify cleanly.
func (ca *EphemeralCA) WriteCombinedCABundle(dstPath string) error {
	return ca.WriteCombinedCABundleWithPerms(dstPath, 0o755, 0o644, -1)
}

func (ca *EphemeralCA) combinedCABundle() []byte {
	var combined []byte
	for _, sysBundle := range []string{
		"/etc/ssl/cert.pem",
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/pki/tls/certs/ca-bundle.crt",
	} {
		if raw, err := os.ReadFile(sysBundle); err == nil && len(raw) > 0 {
			combined = append(combined, raw...)
			if combined[len(combined)-1] != '\n' {
				combined = append(combined, '\n')
			}
			break
		}
	}
	return append(combined, ca.certPEM...)
}

// WriteCombinedCABundleWithPerms atomically replaces the bundle with the
// requested file mode and, when gid is nonnegative, group ownership.
func (ca *EphemeralCA) WriteCombinedCABundleWithPerms(dstPath string, dirMode, fileMode os.FileMode, gid int) (err error) {
	info, err := os.Lstat(dstPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("seatproxy: refusing to replace CA bundle symlink %q", dstPath)
	}
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return err
	}
	combined := ca.combinedCABundle()
	tmp, err := os.CreateTemp(dir, ".ca-bundle-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(combined); err != nil {
		return err
	}
	if err := tmp.Chmod(fileMode); err != nil {
		return err
	}
	if gid >= 0 {
		if err := tmp.Chown(-1, gid); err != nil {
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dstPath)
}

// LeafCert returns a cached or freshly minted leaf TLS certificate signed by
// this ephemeral CA for host.
func (ca *EphemeralCA) LeafCert(host string) (*tls.Certificate, error) {
	now := ca.now().UTC()
	if !now.Before(ca.cert.NotAfter) {
		return nil, errors.New("seatproxy: ephemeral CA certificate expired")
	}
	// A negative margin must still leave expired certificates ineligible.
	refreshAt := now.Add(max(ca.refreshMargin, 0))
	ca.mu.RLock()
	cached := ca.cache[host]
	fresh := leafIsFresh(cached, refreshAt)
	ca.mu.RUnlock()
	if fresh {
		return cached, nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(ca.leafTTL)
	if ca.cert.NotAfter.Before(notAfter) {
		notAfter = ca.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	parsedLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	leaf := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  key,
		Leaf:        parsedLeaf,
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	// Another caller may have filled the cache while this leaf was minted.
	if cached := ca.cache[host]; leafIsFresh(cached, refreshAt) {
		return cached, nil
	}
	ca.cache[host] = leaf
	for hostname, cached := range ca.cache {
		if hostname != host && !leafIsFresh(cached, refreshAt) {
			delete(ca.cache, hostname)
		}
	}
	return leaf, nil
}

func leafIsFresh(leaf *tls.Certificate, refreshAt time.Time) bool {
	return leaf != nil && leaf.Leaf != nil && refreshAt.Before(leaf.Leaf.NotAfter)
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		n = big.NewInt(1)
	}
	return n, nil
}
