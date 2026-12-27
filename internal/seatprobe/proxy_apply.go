package seatprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/relux-works/curator-rs/internal/harnessregistry"
	"github.com/relux-works/curator-rs/internal/seatproxy"
	"golang.org/x/sys/unix"
)

const (
	proxyLaunchLabelPrefix       = "works.relux.curator-proxy."
	legacyProxyLaunchLabelPrefix = "works.relux.haligward-proxy."
	proxyRetiredSchema           = "seat-proxy-retired/v1"
	maxProxyReadyFileBytes       = 256 << 10
	maxProxyRetiredFileBytes     = 16 << 10
)

// ProxyProfileSummary mirrors cmd/curator-proxy's per-profile ready metadata.
type ProxyProfileSummary struct {
	Loaded      bool              `json:"loaded"`
	ModeAURL    string            `json:"mode_a_url,omitempty"`
	MissingHint string            `json:"missing_hint,omitempty"`
	SeatEnv     map[string]string `json:"seat_env,omitempty"`
}

// ProxyReadyReceipt mirrors cmd/curator-proxy's non-secret runSummary JSON.
type ProxyReadyReceipt struct {
	SeatID                string                         `json:"seat_id,omitempty"`
	ListenAddr            string                         `json:"listen_addr"`
	UnixSocket            string                         `json:"unix_socket,omitempty"`
	SignSocket            string                         `json:"sign_socket,omitempty"`
	SignPublicKey         string                         `json:"sign_public_key,omitempty"`
	CABundlePath          string                         `json:"ca_bundle_path,omitempty"`
	SeatEnvDir            string                         `json:"seat_env_dir,omitempty"`
	CapabilityRules       int                            `json:"capability_rules,omitempty"`
	CapabilityEnv         map[string]string              `json:"capability_env,omitempty"`
	Profiles              map[string]ProxyProfileSummary `json:"profiles,omitempty"`
	PID                   int                            `json:"pid,omitempty"`
	StartedAt             string                         `json:"started_at,omitempty"`
	InstanceID            string                         `json:"instance_id,omitempty"`
	PolicySHA256          string                         `json:"policy_sha256,omitempty"`
	BlockUnknown          bool                           `json:"block_unknown,omitempty"`
	PassthroughPorts      []int                          `json:"passthrough_ports,omitempty"`
	RequestedHarnesses    []string                       `json:"requested_harnesses,omitempty"`
	LoadedHarnesses       []string                       `json:"loaded_harnesses,omitempty"`
	CABundleSHA256        string                         `json:"ca_bundle_sha256,omitempty"`
	EnvDigest             string                         `json:"env_digest,omitempty"`
	Artifacts             map[string]string              `json:"artifacts,omitempty"`
	EffectiveConfigSHA256 string                         `json:"effective_config_sha256,omitempty"`
	ArtifactsSHA256       string                         `json:"artifacts_sha256,omitempty"`
}

// ProxyHealthProbe holds the non-secret /healthz response and convergence headers.
// Three-state contract (P0-06 / R1:14):
//   - Reachable==true: TCP listener answered HTTP (even 503/500/404).
//   - ConfirmedUnreachable==true: dial failed specifically with ECONNREFUSED on a
//     live context (NOT timeout, cancellation, or indeterminate transport error).
//   - Both false: indeterminate probe failure (must fail closed on retirement!).
type ProxyHealthProbe struct {
	OK                   bool   `json:"ok"`
	Reachable            bool   `json:"reachable"`
	ConfirmedUnreachable bool   `json:"confirmed_unreachable"`
	StatusCode           int    `json:"status_code,omitempty"`
	Body                 string `json:"body,omitempty"`
	InstanceID           string `json:"instance_id,omitempty"`
	ConfigSHA256         string `json:"config_sha256,omitempty"`
	ArtifactsSHA256      string `json:"artifacts_sha256,omitempty"`
}

// ProxyHealthProbeFunc probes GET http://127.0.0.1:<port>/healthz directly.
type ProxyHealthProbeFunc func(ctx context.Context, port uint16) (ProxyHealthProbe, error)

// ProxyRetiredReceipt is written by operator proxy-remove after bootout + cleanup.
type ProxyRetiredReceipt struct {
	SchemaVersion string `json:"schema_version"`
	OperationID   string `json:"operation_id"`
	Seat          string `json:"seat"`
	OperatorUID   int    `json:"operator_uid"`
	RetiredAt     string `json:"retired_at"`
	PlistRemoved  bool   `json:"plist_removed"`
}

// ProxyApplyOptions configures non-root operator `curator-seat proxy-apply`.
type ProxyApplyOptions struct {
	ConfigPath     string
	Config         *SeatConfig
	Dirs           EffectiveDirs
	ProxyBinary    string
	DryRun         bool
	WaitTimeout    time.Duration
	GetEUID        func() int
	LookupUserByID LookupUserByIDFunc
	Runner         Runner
	HealthProbe    ProxyHealthProbeFunc
}

// ProxyApplyReport is the structured result of ProxyApply.
type ProxyApplyReport struct {
	OK                    bool             `json:"ok"`
	Status                string           `json:"status"`
	Seat                  string           `json:"seat"`
	Operator              OperatorIdentity `json:"operator"`
	LaunchDomain          string           `json:"launch_domain"`
	Label                 string           `json:"label"`
	PlistPath             string           `json:"plist_path"`
	PolicyPath            string           `json:"policy_path,omitempty"`
	PolicySHA256          string           `json:"policy_sha256,omitempty"`
	ReadyFile             string           `json:"ready_file"`
	ListenPort            uint16           `json:"listen_port"`
	InstanceID            string           `json:"instance_id,omitempty"`
	EffectiveConfigSHA256 string           `json:"effective_config_sha256,omitempty"`
	ArtifactsSHA256       string           `json:"artifacts_sha256,omitempty"`
	Error                 string           `json:"error,omitempty"`
}

// ProxyRemoveOptions configures non-root operator `curator-seat proxy-remove`.
type ProxyRemoveOptions struct {
	Seat           string
	OperationID    string
	Confirm        bool
	DryRun         bool
	Dirs           EffectiveDirs
	GetEUID        func() int
	LookupUserByID LookupUserByIDFunc
	Runner         Runner
	HealthProbe    ProxyHealthProbeFunc
}

// ProxyRemoveReport is the structured result of ProxyRemove.
type ProxyRemoveReport struct {
	OK            bool             `json:"ok"`
	Status        string           `json:"status"`
	Seat          string           `json:"seat"`
	OperationID   string           `json:"operation_id,omitempty"`
	Operator      OperatorIdentity `json:"operator"`
	LaunchDomain  string           `json:"launch_domain"`
	Label         string           `json:"label"`
	RemovedFiles  []string         `json:"removed_files,omitempty"`
	PreservedNote string           `json:"preserved_note,omitempty"`
	RetiredFile   string           `json:"retired_file,omitempty"`
	Error         string           `json:"error,omitempty"`
}

// DefaultProxyHealthProbe performs a direct (no-proxy, no-redirect) loopback
// GET /healthz request and returns status, body, and the 3 convergence headers.
func DefaultProxyHealthProbe(ctx context.Context, port uint16) (ProxyHealthProbe, error) {
	if port == 0 {
		return ProxyHealthProbe{}, errors.New("proxy port is zero")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/healthz", port)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return ProxyHealthProbe{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		confirmedRefused := ctx.Err() == nil && reqCtx.Err() == nil && errors.Is(err, syscall.ECONNREFUSED)
		return ProxyHealthProbe{
			Reachable:            false,
			ConfirmedUnreachable: confirmedRefused,
		}, err
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return ProxyHealthProbe{Reachable: true, StatusCode: resp.StatusCode}, err
	}
	body := string(bodyBytes)
	probe := ProxyHealthProbe{
		OK:              resp.StatusCode == http.StatusOK && body == "ok\n",
		Reachable:       true,
		StatusCode:      resp.StatusCode,
		Body:            body,
		InstanceID:      fallback(strings.TrimSpace(resp.Header.Get(seatproxy.HealthHeaderInstance)), strings.TrimSpace(resp.Header.Get("X-Haligward-Proxy-Instance"))),
		ConfigSHA256:    fallback(strings.TrimSpace(resp.Header.Get(seatproxy.HealthHeaderConfigSHA256)), strings.TrimSpace(resp.Header.Get("X-Haligward-Proxy-Config-SHA256"))),
		ArtifactsSHA256: fallback(strings.TrimSpace(resp.Header.Get(seatproxy.HealthHeaderArtifactsSHA256)), strings.TrimSpace(resp.Header.Get("X-Haligward-Proxy-Artifacts-SHA256"))),
	}
	return probe, nil
}

// ExpectedProxyHarnesses maps configured seat harnesses into sorted canonical
// curator-proxy profile names.
func ExpectedProxyHarnesses(harnesses []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range harnesses {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if p, ok := harnessregistry.ResolveSeatProxyProfile(h); ok {
			if !seen[p.Name] {
				seen[p.Name] = true
				out = append(out, p.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

func normalizedPassthroughPorts(ports []int) []int {
	if len(ports) == 0 {
		return []int{443}
	}
	seen := map[int]bool{}
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

func readProxyReadyReceipt(path string, allowedOperatorUID, seatUID int) (*ProxyReadyReceipt, error) {
	if err := checkNoSymlinkAncestors(path); err != nil {
		return nil, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime, err.Error(), err)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return nil, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy-ready file %s is not a standalone regular file", path), nil)
	}
	if st.Mode&0o022 != 0 {
		return nil, newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime,
			fmt.Sprintf("proxy-ready file %s has unsafe writable mode %04o", path, st.Mode&0o7777), nil)
	}
	owner := int(effectiveOwnerUID(path, st))
	if (owner != 0 && owner != allowedOperatorUID) || (seatUID > 0 && owner == seatUID) {
		return nil, newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime,
			fmt.Sprintf("proxy-ready file %s owned by untrusted uid %d (allowed root or operator uid %d)", path, owner, allowedOperatorUID), nil)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxProxyReadyFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxProxyReadyFileBytes {
		return nil, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy-ready file %s exceeds %d bytes", path, maxProxyReadyFileBytes), nil)
	}
	var receipt ProxyReadyReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return nil, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("invalid proxy-ready JSON at %s", path), err)
	}
	return &receipt, nil
}

// ReadAndVerifyProxyConvergence reads proxy-ready.json with strict ownership checks,
// recomputes env_digest, effective_config_sha256, and artifacts_sha256 from receipt fields,
// checks desired policy/harnesses/ports/block_unknown/CA digest, and matches all 3 live
// /healthz response headers (HW-SEAT2-004).
func ReadAndVerifyProxyConvergence(
	ctx context.Context,
	pol ResolvedSeatPolicy,
	opID OperatorIdentity,
	seatUID int,
	desiredPolicySHA256 string,
	probeFn ProxyHealthProbeFunc,
) (*ProxyReadyReceipt, ProxyHealthProbe, error) {
	if probeFn == nil {
		probeFn = DefaultProxyHealthProbe
	}
	receipt, err := readProxyReadyReceipt(pol.Runtime.ProxyReadyFile, opID.UID, seatUID)
	if err != nil {
		return nil, ProxyHealthProbe{}, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("reading proxy-ready.json: %v", err), err)
	}
	wantAddr := fmt.Sprintf("127.0.0.1:%d", pol.EffectiveProxyPort)
	if receipt.SeatID != pol.Config.Seat {
		return nil, ProxyHealthProbe{}, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy seat_id %q != %q", receipt.SeatID, pol.Config.Seat), nil)
	}
	if receipt.ListenAddr != wantAddr {
		return nil, ProxyHealthProbe{}, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy listen_addr %q != %q", receipt.ListenAddr, wantAddr), nil)
	}
	if !receipt.BlockUnknown {
		return nil, ProxyHealthProbe{}, newSeatError(ErrCodeProxyBlockUnknownReq, ErrorKindRuntime,
			"running proxy does not enforce block_unknown=true", nil)
	}
	if receipt.PolicySHA256 != desiredPolicySHA256 {
		legacyMatched := false
		if desiredPolicySHA256 != "" {
			if legacySHA, lerr := BuildDesiredLegacyProxyPolicySHA256(pol.Config, opID.HomeDir); lerr == nil && legacySHA != "" && receipt.PolicySHA256 == legacySHA {
				legacyMatched = true
			}
		}
		if !legacyMatched {
			return nil, ProxyHealthProbe{}, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
				fmt.Sprintf("proxy policy_sha256 %q != desired %q", receipt.PolicySHA256, desiredPolicySHA256), nil)
		}
	}
	if desiredPolicySHA256 == "" && receipt.CapabilityRules != 0 {
		return nil, ProxyHealthProbe{}, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("empty proxy.apis requires capability_rules=0, got %d", receipt.CapabilityRules), nil)
	}
	wantPorts := normalizedPassthroughPorts(pol.Config.Proxy.PassthroughPorts)
	gotPorts := normalizedPassthroughPorts(receipt.PassthroughPorts)
	if !slices.Equal(gotPorts, wantPorts) {
		return nil, ProxyHealthProbe{}, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy passthrough_ports %v != desired %v", gotPorts, wantPorts), nil)
	}
	wantHarnesses := ExpectedProxyHarnesses(pol.Config.Harnesses)
	reqSet := map[string]bool{}
	for _, h := range receipt.RequestedHarnesses {
		reqSet[h] = true
	}
	loadedSet := map[string]bool{}
	for _, h := range receipt.LoadedHarnesses {
		loadedSet[h] = true
	}
	for _, h := range wantHarnesses {
		if !reqSet[h] || !loadedSet[h] {
			return nil, ProxyHealthProbe{}, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
				fmt.Sprintf("configured harness %q missing from proxy requested=%v loaded=%v", h, receipt.RequestedHarnesses, receipt.LoadedHarnesses), nil)
		}
	}
	for _, h := range receipt.RequestedHarnesses {
		if !loadedSet[h] {
			return nil, ProxyHealthProbe{}, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
				fmt.Sprintf("requested harness %q not loaded in proxy (loaded=%v)", h, receipt.LoadedHarnesses), nil)
		}
	}
	if len(receipt.InstanceID) != 32 {
		return nil, ProxyHealthProbe{}, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy instance_id %q invalid (want 32-hex)", receipt.InstanceID), nil)
	}
	if receipt.CABundleSHA256 == "" || receipt.Artifacts["ca-bundle.pem"] != receipt.CABundleSHA256 {
		return nil, ProxyHealthProbe{}, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			"proxy receipt missing or inconsistent ca_bundle_sha256 / artifacts[\"ca-bundle.pem\"]", nil)
	}

	// Recompute all 3 digests from the receipt fields to verify self-consistency (R1:22).
	profileEnv := make(map[string]map[string]string, len(receipt.Profiles))
	for name, prof := range receipt.Profiles {
		if len(prof.SeatEnv) > 0 {
			profileEnv[name] = prof.SeatEnv
		}
	}
	recomputedEnv := seatproxy.ComputeEnvDigest(profileEnv, receipt.CapabilityEnv)
	if receipt.EnvDigest != recomputedEnv {
		return nil, ProxyHealthProbe{}, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy receipt env_digest %q != recomputed %q", receipt.EnvDigest, recomputedEnv), nil)
	}
	recomputedConfig := seatproxy.ComputeEffectiveConfigSHA256(
		receipt.SeatID,
		receipt.ListenAddr,
		receipt.BlockUnknown,
		receipt.PassthroughPorts,
		receipt.RequestedHarnesses,
		receipt.LoadedHarnesses,
		receipt.PolicySHA256,
	)
	if receipt.EffectiveConfigSHA256 != recomputedConfig {
		return nil, ProxyHealthProbe{}, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy receipt effective_config_sha256 %q != recomputed %q", receipt.EffectiveConfigSHA256, recomputedConfig), nil)
	}
	recomputedArtifacts := seatproxy.ComputeArtifactsSHA256(receipt.Artifacts, receipt.EnvDigest)
	if receipt.ArtifactsSHA256 != recomputedArtifacts {
		return nil, ProxyHealthProbe{}, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy receipt artifacts_sha256 %q != recomputed %q", receipt.ArtifactsSHA256, recomputedArtifacts), nil)
	}

	probe, perr := probeFn(ctx, pol.EffectiveProxyPort)
	if perr != nil || !probe.OK {
		return nil, probe, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy /healthz probe failed on 127.0.0.1:%d: status=%d err=%v", pol.EffectiveProxyPort, probe.StatusCode, perr), perr)
	}
	if probe.InstanceID != receipt.InstanceID {
		return nil, probe, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy /healthz instance %q != receipt %q", probe.InstanceID, receipt.InstanceID), nil)
	}
	if probe.ConfigSHA256 != receipt.EffectiveConfigSHA256 {
		return nil, probe, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy /healthz config sha256 %q != receipt %q", probe.ConfigSHA256, receipt.EffectiveConfigSHA256), nil)
	}
	if probe.ArtifactsSHA256 != receipt.ArtifactsSHA256 {
		return nil, probe, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy /healthz artifacts sha256 %q != receipt %q", probe.ArtifactsSHA256, receipt.ArtifactsSHA256), nil)
	}
	return receipt, probe, nil
}

// renderLaunchAgentPlistXML builds a LaunchAgent plist using encoding/xml (zero raw interpolation).
// extractListenPortsFromPlist safely parses any bound loopback listen port(s)
// declared in an existing LaunchAgent plist (--listen 127.0.0.1:<port>) so port
// migrations and retirement confirm EVERY previously bound listener is unreachable (P1-12).
func extractListenPortsFromPlist(path string) []uint16 {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil
	}
	var doc struct {
		Strings []string `xml:"dict>array>string"`
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	seen := map[uint16]bool{}
	var ports []uint16
	addAddr := func(addr string) {
		addr = strings.TrimSpace(addr)
		idx := strings.LastIndexByte(addr, ':')
		if idx < 0 || idx+1 >= len(addr) {
			return
		}
		n, perr := strconv.Atoi(addr[idx+1:])
		if perr == nil && n >= 1024 && n <= 65535 {
			p := uint16(n)
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	for i, tok := range doc.Strings {
		if tok == "--listen" && i+1 < len(doc.Strings) {
			addAddr(doc.Strings[i+1])
		} else if v, ok := strings.CutPrefix(tok, "--listen="); ok {
			addAddr(v)
		}
	}
	return ports
}

func bootoutFailedUnexpectedly(res ExecResult) bool {
	if res.ExitCode == 0 {
		return false
	}
	// launchctl bootout exits 3 (ESRCH) or 113 ("Could not find service") when already unloaded.
	combined := strings.ToLower(res.Stderr + " " + res.Stdout)
	if res.ExitCode == 3 || res.ExitCode == 113 ||
		strings.Contains(combined, "could not find service") ||
		strings.Contains(combined, "no such process") ||
		strings.Contains(combined, "not loaded") {
		return false
	}
	return true
}

func renderLaunchAgentPlistXML(label string, argv []string, stdoutLog, stderrLog string) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	buf.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "  ")
	writeKV := func(k, v string) error {
		if err := enc.EncodeElement(k, xml.StartElement{Name: xml.Name{Local: "key"}}); err != nil {
			return err
		}
		return enc.EncodeElement(v, xml.StartElement{Name: xml.Name{Local: "string"}})
	}
	writeBool := func(k string, v bool) error {
		if err := enc.EncodeElement(k, xml.StartElement{Name: xml.Name{Local: "key"}}); err != nil {
			return err
		}
		tag := "false"
		if v {
			tag = "true"
		}
		if err := enc.EncodeToken(xml.StartElement{Name: xml.Name{Local: tag}}); err != nil {
			return err
		}
		return enc.EncodeToken(xml.EndElement{Name: xml.Name{Local: tag}})
	}

	plistStart := xml.StartElement{
		Name: xml.Name{Local: "plist"},
		Attr: []xml.Attr{{Name: xml.Name{Local: "version"}, Value: "1.0"}},
	}
	if err := enc.EncodeToken(plistStart); err != nil {
		return nil, err
	}
	dictStart := xml.StartElement{Name: xml.Name{Local: "dict"}}
	if err := enc.EncodeToken(dictStart); err != nil {
		return nil, err
	}
	if err := writeKV("Label", label); err != nil {
		return nil, err
	}
	if err := enc.EncodeElement("ProgramArguments", xml.StartElement{Name: xml.Name{Local: "key"}}); err != nil {
		return nil, err
	}
	arrStart := xml.StartElement{Name: xml.Name{Local: "array"}}
	if err := enc.EncodeToken(arrStart); err != nil {
		return nil, err
	}
	for _, a := range argv {
		if err := enc.EncodeElement(a, xml.StartElement{Name: xml.Name{Local: "string"}}); err != nil {
			return nil, err
		}
	}
	if err := enc.EncodeToken(arrStart.End()); err != nil {
		return nil, err
	}
	if err := writeBool("RunAtLoad", true); err != nil {
		return nil, err
	}
	if err := writeBool("KeepAlive", true); err != nil {
		return nil, err
	}
	if err := writeKV("StandardOutPath", stdoutLog); err != nil {
		return nil, err
	}
	if err := writeKV("StandardErrorPath", stderrLog); err != nil {
		return nil, err
	}
	if err := enc.EncodeToken(dictStart.End()); err != nil {
		return nil, err
	}
	if err := enc.EncodeToken(plistStart.End()); err != nil {
		return nil, err
	}
	if err := enc.Flush(); err != nil {
		return nil, err
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

func buildProxyLaunchArgs(proxyBin string, pol ResolvedSeatPolicy, opID OperatorIdentity, policyPath, envDir, auditLog string, hasPolicy bool) []string {
	harnesses := ExpectedProxyHarnesses(pol.Config.Harnesses)
	harnessArg := "none"
	if len(harnesses) > 0 {
		harnessArg = strings.Join(harnesses, ",")
	}
	ports := normalizedPassthroughPorts(pol.Config.Proxy.PassthroughPorts)
	portStrs := make([]string, len(ports))
	for i, p := range ports {
		portStrs[i] = strconv.Itoa(p)
	}
	argv := []string{
		proxyBin,
		"run",
		"--seat-id", pol.Config.Seat,
		"--listen", fmt.Sprintf("127.0.0.1:%d", pol.EffectiveProxyPort),
		"--block-unknown",
		"--harnesses", harnessArg,
		"--passthrough-ports", strings.Join(portStrs, ","),
		"--ready-file", pol.Runtime.ProxyReadyFile,
		"--seat-env-dir", envDir,
		"--operator-home", opID.HomeDir,
		"--audit-log", auditLog,
	}
	if pol.Runtime.SocketGroup != "" {
		argv = append(argv, "--seat-env-group", pol.Runtime.SocketGroup)
	}
	if hasPolicy {
		argv = append(argv, "--policy", policyPath)
	}
	return argv
}

// ProxyApply converges the operator-owned capability proxy LaunchAgent, policy.json,
// and live /healthz identity for a seat-config/v2 manifest. Runs strictly as non-root operator.
func ProxyApply(ctx context.Context, opts ProxyApplyOptions) (ProxyApplyReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	euidFn := opts.GetEUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	euid := euidFn()
	if euid == 0 {
		err := newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			"proxy-apply must run as the non-root operator (never under sudo/root)", nil)
		return ProxyApplyReport{OK: false, Status: "error", Error: err.Error()}, err
	}

	var cfg SeatConfig
	if opts.Config != nil {
		cfg = *opts.Config
	} else {
		if strings.TrimSpace(opts.ConfigPath) == "" {
			err := newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, "proxy-apply requires --config <seat.json>", nil)
			return ProxyApplyReport{OK: false, Status: "error", Error: err.Error()}, err
		}
		var err error
		cfg, err = LoadSeatConfig(opts.ConfigPath)
		if err != nil {
			return ProxyApplyReport{OK: false, Status: "error", Error: err.Error()}, err
		}
	}
	if !cfg.IsV2() {
		err := newSeatError(ErrCodeUnsupportedVersion, ErrorKindUsage,
			fmt.Sprintf("proxy-apply requires %s (got %q)", SeatConfigSchemaVersionV2, cfg.Version), nil)
		return ProxyApplyReport{OK: false, Status: "error", Error: err.Error()}, err
	}

	opID, err := ResolveOperatorIdentityForOperator(cfg, euid, opts.LookupUserByID)
	if err != nil {
		return ProxyApplyReport{OK: false, Status: "error", Seat: cfg.Seat, Error: err.Error()}, err
	}
	sctx := SafetyContext{
		CurrentUser:  opID.Username,
		OperatorHome: opID.HomeDir,
	}
	if err := cfg.Validate(sctx); err != nil {
		return ProxyApplyReport{OK: false, Status: "error", Seat: cfg.Seat, Operator: opID, Error: err.Error()}, err
	}
	dirs := DefaultEffectiveDirs(opts.Dirs)
	pol, err := resolveSeatPolicy(cfg, dirs, &opID)
	if err != nil {
		return ProxyApplyReport{OK: false, Status: "error", Seat: cfg.Seat, Operator: opID, Error: err.Error()}, err
	}

	// Refuse if seat has pending retirement claim or port collision across registry/claims.
	if claim, cexists, cerr := readPendingClaim(dirs.ClaimsDir, cfg.Seat); cerr == nil && cexists {
		if claim.PendingRetirement {
			err := newSeatError(ErrCodeSeatRetirementPending, ErrorKindUsage,
				fmt.Sprintf("seat %q has pending retirement (operation %s); run proxy-remove first", cfg.Seat, claim.OperationID), nil)
			return ProxyApplyReport{OK: false, Status: "error", Seat: cfg.Seat, Operator: opID, Error: err.Error()}, err
		}
		if claim.OperatorUID > 0 && claim.OperatorUID != opID.UID {
			err := newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("seat %q claim is bound to operator uid %d, invoking uid is %d", cfg.Seat, claim.OperatorUID, opID.UID), nil)
			return ProxyApplyReport{OK: false, Status: "error", Seat: cfg.Seat, Operator: opID, Error: err.Error()}, err
		}
	}
	if err := checkReadOnlyCrossSeatCollisions(pol, dirs); err != nil {
		return ProxyApplyReport{OK: false, Status: "error", Seat: cfg.Seat, Operator: opID, Error: err.Error()}, err
	}

	_, desiredPolicyBytes, desiredPolicySHA256, err := BuildDesiredProxyPolicy(pol.Config, opID.HomeDir)
	if err != nil {
		return ProxyApplyReport{OK: false, Status: "error", Seat: cfg.Seat, Operator: opID, Error: err.Error()}, err
	}

	proxyBin := strings.TrimSpace(opts.ProxyBinary)
	if proxyBin == "" {
		cand := filepath.Join(opID.HomeDir, ".local", "bin", "curator-proxy")
		if _, serr := os.Stat(cand); serr == nil {
			proxyBin = cand
		} else {
			proxyBin = filepath.Join(dirs.SharedBinDir, "curator-proxy")
		}
	}
	label := proxyLaunchLabelPrefix + cfg.Seat
	legacyLabel := legacyProxyLaunchLabelPrefix + cfg.Seat
	plistPath := filepath.Join(opID.HomeDir, "Library", "LaunchAgents", label+".plist")
	legacyPlistPath := filepath.Join(opID.HomeDir, "Library", "LaunchAgents", legacyLabel+".plist")
	opProxyDir := filepath.Join(opID.HomeDir, ".curator", "proxy", cfg.Seat)
	policyPath := filepath.Join(opProxyDir, "policy.json")
	auditLog := filepath.Join(opProxyDir, "audit.jsonl")
	stdoutLog := filepath.Join(opProxyDir, "proxy.stdout.log")
	stderrLog := filepath.Join(opProxyDir, "proxy.stderr.log")
	readyDir := filepath.Dir(pol.Runtime.ProxyReadyFile)
	envDir := filepath.Join(readyDir, "env")

	argv := buildProxyLaunchArgs(proxyBin, pol, opID, policyPath, envDir, auditLog, len(desiredPolicyBytes) > 0)
	plistBytes, err := renderLaunchAgentPlistXML(label, argv, stdoutLog, stderrLog)
	if err != nil {
		return ProxyApplyReport{OK: false, Status: "error", Seat: cfg.Seat, Operator: opID, Error: err.Error()}, err
	}

	rep := ProxyApplyReport{
		OK:           true,
		Seat:         cfg.Seat,
		Operator:     opID,
		LaunchDomain: opID.LaunchDomain,
		Label:        label,
		PlistPath:    plistPath,
		PolicySHA256: desiredPolicySHA256,
		ReadyFile:    pol.Runtime.ProxyReadyFile,
		ListenPort:   pol.EffectiveProxyPort,
	}
	if len(desiredPolicyBytes) > 0 {
		rep.PolicyPath = policyPath
	}

	if opts.DryRun {
		rep.Status = "dry_run"
		return rep, nil
	}

	// Ensure operator-writable proxy runtime dir exists (created by Stage-1 root apply).
	if info, serr := os.Stat(readyDir); serr != nil || !info.IsDir() {
		err := newSeatError(ErrCodeProxyNotConverged, ErrorKindUsage,
			fmt.Sprintf("proxy runtime dir %s does not exist yet; run Stage-1 `sudo curator-seat apply --config <seat.json>` first", readyDir), serr)
		rep.OK = false
		rep.Status = "error"
		rep.Error = err.Error()
		return rep, err
	}
	if err := checkNoSymlinkAncestors(opProxyDir); err != nil {
		rep.OK = false
		rep.Status = "error"
		rep.Error = err.Error()
		return rep, err
	}
	if err := os.MkdirAll(opProxyDir, 0o700); err != nil {
		rep.OK = false
		rep.Status = "error"
		rep.Error = err.Error()
		return rep, err
	}
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
		rep.OK = false
		rep.Status = "error"
		rep.Error = err.Error()
		return rep, err
	}
	if err := os.MkdirAll(envDir, 0o750); err != nil {
		rep.OK = false
		rep.Status = "error"
		rep.Error = err.Error()
		return rep, err
	}

	// Detect unchanged policy + plist before restarting an already-converged proxy.
	plistSame := false
	if existingPlist, rerr := os.ReadFile(plistPath); rerr == nil && bytes.Equal(existingPlist, plistBytes) {
		plistSame = true
	}
	policySame := false
	if len(desiredPolicyBytes) == 0 {
		if _, serr := os.Lstat(policyPath); errors.Is(serr, os.ErrNotExist) {
			policySame = true
		}
	} else if existingPol, rerr := os.ReadFile(policyPath); rerr == nil && bytes.Equal(existingPol, desiredPolicyBytes) {
		policySame = true
	}

	legacyPlistInfo, legacyPlistErr := os.Lstat(legacyPlistPath)
	legacyPlistPresent := legacyPlistErr == nil || !errors.Is(legacyPlistErr, os.ErrNotExist)
	if legacyPlistErr == nil && (legacyPlistInfo.Mode()&os.ModeSymlink != 0 || !legacyPlistInfo.Mode().IsRegular()) {
		err := newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("legacy LaunchAgent plist %s must be a regular file (not symlink/dir)", legacyPlistPath), nil)
		rep.OK = false
		rep.Status = "error"
		rep.Error = err.Error()
		return rep, err
	}
	if legacyPlistErr != nil && !errors.Is(legacyPlistErr, os.ErrNotExist) {
		rep.OK = false
		rep.Status = "error"
		rep.Error = legacyPlistErr.Error()
		return rep, legacyPlistErr
	}

	probeFn := opts.HealthProbe
	if probeFn == nil {
		probeFn = DefaultProxyHealthProbe
	}
	if plistSame && policySame && !legacyPlistPresent {
		if receipt, _, verr := ReadAndVerifyProxyConvergence(ctx, pol, opID, 0, desiredPolicySHA256, probeFn); verr == nil && receipt.PolicySHA256 == desiredPolicySHA256 {
			_ = os.Remove(filepath.Join(readyDir, "retired.json"))
			rep.Status = "unchanged"
			rep.InstanceID = receipt.InstanceID
			rep.EffectiveConfigSHA256 = receipt.EffectiveConfigSHA256
			rep.ArtifactsSHA256 = receipt.ArtifactsSHA256
			return rep, nil
		}
	}

	// Write or retire policy.json cleanly.
	if len(desiredPolicyBytes) > 0 {
		if err := atomicWriteSeatFile(policyPath, desiredPolicyBytes, 0o600, 0, 0, false); err != nil {
			rep.OK = false
			rep.Status = "error"
			rep.Error = err.Error()
			return rep, err
		}
	} else {
		if err := os.Remove(policyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			rep.OK = false
			rep.Status = "error"
			rep.Error = err.Error()
			return rep, err
		}
	}

	if err := atomicWriteSeatFile(plistPath, plistBytes, 0o644, 0, 0, false); err != nil {
		rep.OK = false
		rep.Status = "error"
		rep.Error = err.Error()
		return rep, err
	}

	runner := opts.Runner
	if runner == nil {
		runner = OSRunner{}
	}
	serviceTarget := opID.LaunchDomain + "/" + label
	legacyServiceTarget := opID.LaunchDomain + "/" + legacyLabel
	_ = runner.Run(ctx, ExecSpec{Binary: "/bin/launchctl", Args: []string{"bootout", serviceTarget}})
	legacyBootoutRes := runner.Run(ctx, ExecSpec{Binary: "/bin/launchctl", Args: []string{"bootout", legacyServiceTarget}})
	if legacyPlistPresent {
		if bootoutFailedUnexpectedly(legacyBootoutRes) {
			detail := strings.TrimSpace(legacyBootoutRes.Stderr + " " + legacyBootoutRes.Stdout)
			err := newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
				fmt.Sprintf("launchctl bootout %s failed (exit=%d): %s", legacyServiceTarget, legacyBootoutRes.ExitCode, detail), legacyBootoutRes.Err)
			rep.OK = false
			rep.Status = "error"
			rep.Error = err.Error()
			return rep, err
		}
		// Collect EVERY bound port (legacy plist port(s), existing proxy-ready.json port,
		// and desired port) so port-migration handovers verify ALL old listeners retired (P1-12).
		legacyPortSet := map[uint16]bool{}
		var legacyPorts []uint16
		addLegacyPort := func(p uint16) {
			if p > 0 && !legacyPortSet[p] {
				legacyPortSet[p] = true
				legacyPorts = append(legacyPorts, p)
			}
		}
		for _, p := range extractListenPortsFromPlist(legacyPlistPath) {
			addLegacyPort(p)
		}
		if rawReady, rerr := os.ReadFile(pol.Runtime.ProxyReadyFile); rerr == nil {
			if _, p, perr := readyAddress(rawReady, cfg.Seat); perr == nil && p > 0 {
				addLegacyPort(p)
			}
		}
		addLegacyPort(pol.EffectiveProxyPort)
		sort.Slice(legacyPorts, func(i, j int) bool { return legacyPorts[i] < legacyPorts[j] })
		for _, port := range legacyPorts {
			retireDeadline := time.Now().Add(3 * time.Second)
			for {
				probe, perr := probeFn(ctx, port)
				if probe.ConfirmedUnreachable && !probe.Reachable && !probe.OK {
					break
				}
				if time.Now().After(retireDeadline) {
					err := newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
						fmt.Sprintf("legacy proxy listener (%s) on 127.0.0.1:%d still active after bootout (reachable=%t status=%d err=%v)",
							legacyLabel, port, probe.Reachable, probe.StatusCode, perr), perr)
					rep.OK = false
					rep.Status = "error"
					rep.Error = err.Error()
					return rep, err
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
		if rerr := os.Remove(legacyPlistPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			rep.OK = false
			rep.Status = "error"
			rep.Error = rerr.Error()
			return rep, rerr
		}
	}
	bootRes := runner.Run(ctx, ExecSpec{Binary: "/bin/launchctl", Args: []string{"bootstrap", opID.LaunchDomain, plistPath}})
	if bootRes.ExitCode != 0 {
		detail := strings.TrimSpace(bootRes.Stderr + " " + bootRes.Stdout)
		werr := newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("launchctl bootstrap %s %s failed (exit=%d): %s", opID.LaunchDomain, plistPath, bootRes.ExitCode, detail), bootRes.Err)
		rep.OK = false
		rep.Status = "error"
		rep.Error = werr.Error()
		return rep, werr
	}

	waitTimeout := opts.WaitTimeout
	if waitTimeout <= 0 {
		waitTimeout = 15 * time.Second
	}
	deadline := time.Now().Add(waitTimeout)
	var lastErr error
	for {
		receipt, _, verr := ReadAndVerifyProxyConvergence(ctx, pol, opID, 0, desiredPolicySHA256, probeFn)
		if verr == nil {
			_ = os.Remove(filepath.Join(readyDir, "retired.json"))
			rep.Status = "converged"
			rep.InstanceID = receipt.InstanceID
			rep.EffectiveConfigSHA256 = receipt.EffectiveConfigSHA256
			rep.ArtifactsSHA256 = receipt.ArtifactsSHA256
			return rep, nil
		}
		lastErr = verr
		if time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
			lastErr = ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	err = newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
		fmt.Sprintf("proxy failed to converge within %s: %v", waitTimeout, lastErr), lastErr)
	rep.OK = false
	rep.Status = "error"
	rep.Error = err.Error()
	return rep, err
}

// ProxyRemove retires the operator-owned proxy LaunchAgent and managed runtime
// files while preserving operator-managed input files (e.g. token_file) and
// audit.jsonl, then publishes an operation-bound retired.json receipt.
func ProxyRemove(ctx context.Context, opts ProxyRemoveOptions) (ProxyRemoveReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	euidFn := opts.GetEUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	euid := euidFn()
	if euid == 0 {
		err := newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			"proxy-remove must run as the non-root operator (never under sudo/root)", nil)
		return ProxyRemoveReport{OK: false, Status: "error", Seat: opts.Seat, Error: err.Error()}, err
	}
	if err := ValidateSeatName(opts.Seat); err != nil {
		serr := newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, err.Error(), err)
		return ProxyRemoveReport{OK: false, Status: "error", Seat: opts.Seat, Error: serr.Error()}, serr
	}
	if !opts.DryRun && !opts.Confirm {
		err := newSeatError(ErrCodeConfirmationRequired, ErrorKindUsage,
			"proxy-remove is destructive and requires --confirm", nil)
		return ProxyRemoveReport{OK: false, Status: "error", Seat: opts.Seat, Error: err.Error()}, err
	}

	opID, err := ResolveOperatorIdentityForOperator(SeatConfig{Seat: opts.Seat}, euid, opts.LookupUserByID)
	if err != nil {
		return ProxyRemoveReport{OK: false, Status: "error", Seat: opts.Seat, Error: err.Error()}, err
	}
	dirs := DefaultEffectiveDirs(opts.Dirs)
	opIDStr := strings.TrimSpace(opts.OperationID)
	proxyRunDir := filepath.Join(dirs.RunDir, opts.Seat, "proxy")
	var customReadyPath string
	hasClaimProxyDir := false
	var portsToProbe []uint16
	addPort := func(p uint16) {
		if p == 0 {
			return
		}
		for _, existing := range portsToProbe {
			if existing == p {
				return
			}
		}
		portsToProbe = append(portsToProbe, p)
	}

	claimAllowedPorts := map[uint16]bool{}
	claim, exists, cerr := readPendingClaim(dirs.ClaimsDir, opts.Seat)
	if cerr != nil {
		return ProxyRemoveReport{OK: false, Status: "error", Seat: opts.Seat, Operator: opID, Error: cerr.Error()}, cerr
	}
	if exists {
		if claim.OperatorUID > 0 && claim.OperatorUID != opID.UID {
			err := newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("seat %q retirement is bound to operator uid %d, invoking uid is %d", opts.Seat, claim.OperatorUID, opID.UID), nil)
			return ProxyRemoveReport{OK: false, Status: "error", Seat: opts.Seat, Operator: opID, Error: err.Error()}, err
		}
		if claim.OperationID != "" {
			if opIDStr != "" && opIDStr != claim.OperationID {
				err := newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
					fmt.Sprintf("operation_id %q disagrees with pending retirement operation %q", opIDStr, claim.OperationID), nil)
				return ProxyRemoveReport{OK: false, Status: "error", Seat: opts.Seat, Operator: opID, Error: err.Error()}, err
			}
			opIDStr = claim.OperationID
		}
		if claim.ReservedProxyDir != "" {
			proxyRunDir = claim.ReservedProxyDir
			hasClaimProxyDir = true
		}
		if claim.ResolvedProxyReadyFile != "" {
			customReadyPath = claim.ResolvedProxyReadyFile
			if !hasClaimProxyDir {
				proxyRunDir = filepath.Dir(customReadyPath)
				hasClaimProxyDir = true
			}
		}
		if claim.ListenPort > 0 {
			claimAllowedPorts[claim.ListenPort] = true
			addPort(claim.ListenPort)
		}
		if claim.ActiveListenPort > 0 {
			claimAllowedPorts[claim.ActiveListenPort] = true
			addPort(claim.ActiveListenPort)
		}
	}
	// Also inspect registered manifest metadata if readable by operator (catches port-migration
	// intermediate state where claim and manifest hold distinct active vs pending ports; R4-05).
	// Reject an unrelated manifest port disagreeing with the pending claim fail-closed!
	if raw, rerr := os.ReadFile(filepath.Join(dirs.RegistryDir, opts.Seat+".json")); rerr == nil {
		if cfg, derr := DecodeSeatConfig(raw, MaxRegistryManifestBytes); derr == nil && cfg.IsV2() && cfg.Proxy != nil {
			if len(claimAllowedPorts) > 0 && cfg.Proxy.ListenPort > 0 && !claimAllowedPorts[cfg.Proxy.ListenPort] {
				err := newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
					fmt.Sprintf("registered manifest listen_port %d disagrees with pending claim ports", cfg.Proxy.ListenPort), nil)
				return ProxyRemoveReport{OK: false, Status: "error", Seat: opts.Seat, Operator: opID, Error: err.Error()}, err
			}
			addPort(cfg.Proxy.ListenPort)
			if cfg.Runtime != nil && cfg.Runtime.ProxyReadyFile != "" {
				if customReadyPath == "" {
					customReadyPath = cfg.Runtime.ProxyReadyFile
				}
				if !hasClaimProxyDir {
					proxyRunDir = filepath.Dir(cfg.Runtime.ProxyReadyFile)
				}
			}
		}
	}

	label := proxyLaunchLabelPrefix + opts.Seat
	legacyLabel := legacyProxyLaunchLabelPrefix + opts.Seat
	plistPath := filepath.Join(opID.HomeDir, "Library", "LaunchAgents", label+".plist")
	legacyPlistPath := filepath.Join(opID.HomeDir, "Library", "LaunchAgents", legacyLabel+".plist")
	opProxyDir := filepath.Join(opID.HomeDir, ".curator", "proxy", opts.Seat)
	policyPath := filepath.Join(opProxyDir, "policy.json")
	readyPath := filepath.Join(proxyRunDir, "proxy-ready.json")
	if customReadyPath != "" {
		readyPath = customReadyPath
	}
	envDir := filepath.Join(proxyRunDir, "env")
	retiredPath := filepath.Join(proxyRunDir, "retired.json")

	// Also inspect proxy-ready.json AND both LaunchAgent plists BEFORE deleting them
	// so operator proxy-remove probes EVERY previously bound listener port (P0-06, P1-12).
	if raw, rerr := os.ReadFile(readyPath); rerr == nil {
		if _, p, perr := readyAddress(raw, opts.Seat); perr == nil && p > 0 {
			addPort(p)
		}
	}
	for _, pp := range []string{plistPath, legacyPlistPath} {
		for _, p := range extractListenPortsFromPlist(pp) {
			addPort(p)
		}
	}

	rep := ProxyRemoveReport{
		OK:            true,
		Seat:          opts.Seat,
		OperationID:   opIDStr,
		Operator:      opID,
		LaunchDomain:  opID.LaunchDomain,
		Label:         label,
		PreservedNote: fmt.Sprintf("preserved operator inputs and %s", filepath.Join(opProxyDir, "audit.jsonl")),
		RetiredFile:   retiredPath,
	}

	if opts.DryRun {
		rep.Status = "dry_run"
		rep.RemovedFiles = []string{plistPath, legacyPlistPath, policyPath, readyPath, envDir}
		return rep, nil
	}

	runner := opts.Runner
	if runner == nil {
		runner = OSRunner{}
	}
	_ = runner.Run(ctx, ExecSpec{Binary: "/bin/launchctl", Args: []string{"bootout", opID.LaunchDomain + "/" + label}})
	legacyRemBootout := runner.Run(ctx, ExecSpec{Binary: "/bin/launchctl", Args: []string{"bootout", opID.LaunchDomain + "/" + legacyLabel}})
	if _, lerr := os.Lstat(legacyPlistPath); lerr == nil && bootoutFailedUnexpectedly(legacyRemBootout) {
		detail := strings.TrimSpace(legacyRemBootout.Stderr + " " + legacyRemBootout.Stdout)
		err := newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("launchctl bootout %s/%s failed (exit=%d): %s", opID.LaunchDomain, legacyLabel, legacyRemBootout.ExitCode, detail), legacyRemBootout.Err)
		rep.OK = false
		rep.Status = "error"
		rep.Error = err.Error()
		return rep, err
	}

	probeFn := opts.HealthProbe
	if probeFn == nil {
		probeFn = DefaultProxyHealthProbe
	}

	// P0-06: NEVER publish a new retired.json or claim retirement without a resolved
	// operation-bound port AND confirmed TCP ECONNREFUSED! Idempotent short-circuit is
	// permitted ONLY when an already-verified retired.json for this exact operation/seat/operator
	// exists AND managed artifacts/plists are absent AND any resolved ports are confirmed unreachable.
	_, readyStatErr := os.Lstat(readyPath)
	_, plistStatErr := os.Lstat(plistPath)
	_, legacyPlistStatErr := os.Lstat(legacyPlistPath)
	if len(portsToProbe) == 0 {
		if opIDStr != "" && errors.Is(readyStatErr, os.ErrNotExist) && errors.Is(plistStatErr, os.ErrNotExist) && errors.Is(legacyPlistStatErr, os.ErrNotExist) {
			if _, retErr := readProxyRetiredReceipt(retiredPath, opIDStr, opts.Seat, opID.UID); retErr == nil {
				rep.Status = "retired"
				return rep, nil
			}
		}
		err := newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("cannot confirm proxy unreachability for seat %q: no bound listen port resolved from claim, manifest, or proxy-ready.json (P0-06 refuses publishing retired.json without confirmed port unreachability)", opts.Seat), nil)
		rep.OK = false
		rep.Status = "error"
		rep.Error = err.Error()
		return rep, err
	}

	// Confirm EVERY resolved port (incl. both active & pending ports during port migration; R4-05)
	// is genuinely unreachable (confirmed ECONNREFUSED — NEVER HTTP 503, timeout, or cancel!)
	// BEFORE removing proxy-ready.json, plist, or publishing retired.json (P0-06).
	for _, port := range portsToProbe {
		deadline := time.Now().Add(3 * time.Second)
		for {
			probe, perr := probeFn(ctx, port)
			if probe.ConfirmedUnreachable && !probe.Reachable && !probe.OK {
				break
			}
			if time.Now().After(deadline) {
				detail := fmt.Sprintf("proxy listener on 127.0.0.1:%d could not be confirmed unreachable after bootout (reachable=%t status=%d err=%v)", port, probe.Reachable, probe.StatusCode, perr)
				err := newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime, detail, perr)
				rep.OK = false
				rep.Status = "error"
				rep.Error = err.Error()
				return rep, err
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Only remove managed plist, policy.json, proxy-ready.json, and env/ AFTER
	// confirmed TCP unreachability (preserving operator inputs & audit.jsonl).
	for _, fpath := range []string{plistPath, legacyPlistPath, policyPath, readyPath} {
		if err := os.Remove(fpath); err == nil {
			rep.RemovedFiles = append(rep.RemovedFiles, fpath)
		} else if !errors.Is(err, os.ErrNotExist) {
			rep.OK = false
			rep.Status = "error"
			rep.Error = err.Error()
			return rep, err
		}
	}
	if _, serr := os.Lstat(envDir); serr == nil {
		if err := os.RemoveAll(envDir); err != nil {
			rep.OK = false
			rep.Status = "error"
			rep.Error = err.Error()
			return rep, err
		}
		rep.RemovedFiles = append(rep.RemovedFiles, envDir)
	}

	if _, serr := os.Stat(proxyRunDir); serr != nil {
		err := newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			fmt.Sprintf("proxy runtime directory %s is absent; cannot publish retired.json receipt", proxyRunDir), serr)
		rep.OK = false
		rep.Status = "error"
		rep.Error = err.Error()
		return rep, err
	}
	receipt := ProxyRetiredReceipt{
		SchemaVersion: proxyRetiredSchema,
		OperationID:   opIDStr,
		Seat:          opts.Seat,
		OperatorUID:   opID.UID,
		RetiredAt:     time.Now().UTC().Format(time.RFC3339),
		PlistRemoved:  true,
	}
	raw, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		rep.OK = false
		rep.Status = "error"
		rep.Error = err.Error()
		return rep, err
	}
	raw = append(raw, '\n')
	if err := atomicWriteSeatFile(retiredPath, raw, 0o600, 0, 0, false); err != nil {
		rep.OK = false
		rep.Status = "error"
		rep.Error = err.Error()
		return rep, err
	}

	rep.Status = "retired"
	return rep, nil
}

func readProxyRetiredReceipt(path string, expectedOpID, seat string, allowedOperatorUID int) (*ProxyRetiredReceipt, error) {
	if err := checkNoSymlinkAncestors(path); err != nil {
		return nil, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return nil, fmt.Errorf("retired receipt %s is not a standalone regular file", path)
	}
	if st.Mode&0o022 != 0 {
		return nil, newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime,
			fmt.Sprintf("retired receipt %s has unsafe writable mode %04o", path, st.Mode&0o7777), nil)
	}
	owner := int(effectiveOwnerUID(path, st))
	if owner != 0 && owner != allowedOperatorUID {
		return nil, newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime,
			fmt.Sprintf("retired receipt %s owned by uid %d (want operator uid %d)", path, owner, allowedOperatorUID), nil)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxProxyRetiredFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxProxyRetiredFileBytes {
		return nil, fmt.Errorf("retired receipt %s exceeds %d bytes", path, maxProxyRetiredFileBytes)
	}
	var rec ProxyRetiredReceipt
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return nil, err
	}
	if rec.SchemaVersion != proxyRetiredSchema || rec.Seat != seat || !rec.PlistRemoved {
		return nil, fmt.Errorf("invalid retired receipt at %s", path)
	}
	if expectedOpID != "" && rec.OperationID != expectedOpID {
		return nil, fmt.Errorf("retired receipt operation_id %q != current retirement operation %q", rec.OperationID, expectedOpID)
	}
	if rec.OperatorUID != allowedOperatorUID {
		return nil, newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime,
			fmt.Sprintf("retired receipt operator_uid %d != %d", rec.OperatorUID, allowedOperatorUID), nil)
	}
	return &rec, nil
}
