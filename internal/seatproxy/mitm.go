package seatproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxRefreshReqBytes  = 256 * 1024
	maxRefreshRespBytes = 1024 * 1024
)

func (b *Broker) isMITMHost(host string) bool {
	for _, bind := range b.cfg.Bindings {
		if ruleMatchesHost(bind.Profile.AllowRules, host) || ruleMatchesHost(bind.Profile.RefreshHosts, host) {
			return true
		}
	}
	for _, rule := range b.cfg.CapabilityRules {
		if rule.MatchHost != "" && strings.EqualFold(rule.MatchHost, host) {
			return true
		}
	}
	return false
}

func (b *Broker) matchAllowBinding(host, reqPath string) (*SecretBinding, bool) {
	for _, bind := range b.cfg.Bindings {
		if ruleMatchesHostPath(bind.Profile.AllowRules, host, reqPath) {
			return bind, true
		}
	}
	return nil, false
}

func (b *Broker) matchRefreshBinding(host, reqPath string) (*SecretBinding, bool) {
	for _, bind := range b.cfg.Bindings {
		if ruleMatchesHostPath(bind.Profile.RefreshHosts, host, reqPath) {
			return bind, true
		}
	}
	return nil, false
}

func (b *Broker) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port := splitHostPortDefault(r.Host, "443")
	if host == "" || strings.ContainsAny(host, "@/?#\\ \t\r\n") {
		http.Error(w, "curator_proxy_bad_authority", http.StatusBadRequest)
		return
	}
	portNum, validPort := parsePassthroughPort(port)
	if !validPort {
		b.recordAudit(AuditEvent{
			Mode:     "mode_b",
			Action:   "connect_bad_authority",
			Method:   http.MethodConnect,
			Host:     host,
			Injected: false,
			Decision: string(DecisionDeny),
			Status:   http.StatusBadRequest,
			Error:    "port_invalid:" + port,
		})
		http.Error(w, "curator_proxy_bad_authority", http.StatusBadRequest)
		return
	}
	if !b.isMITMHost(host) {
		if b.cfg.BlockNonAllowlisted {
			b.recordAudit(AuditEvent{
				Mode:     "mode_b",
				Action:   "connect_denied",
				Method:   http.MethodConnect,
				Host:     host,
				Injected: false,
				Decision: string(DecisionDenyPolicy),
				Status:   http.StatusForbidden,
			})
			http.Error(w, "curator_proxy_host_denied", http.StatusForbidden)
			return
		}
		b.handleConnectPassthrough(w, r, host, port)
		return
	}
	if _, allowed := b.passthroughPortSet()[portNum]; !allowed {
		b.recordAudit(AuditEvent{
			Mode:     "mode_b",
			Action:   "connect_port_denied",
			Method:   http.MethodConnect,
			Host:     host,
			Injected: false,
			Decision: string(DecisionDeny),
			Status:   http.StatusForbidden,
			Error:    "port_denied:" + port,
		})
		http.Error(w, "curator_proxy_port_denied", http.StatusForbidden)
		return
	}
	b.handleConnectMITM(w, r, host, port)
}

func (b *Broker) acquireTunnelSlot() bool {
	if b.tunnelSem == nil {
		return true
	}
	select {
	case b.tunnelSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (b *Broker) releaseTunnelSlot() {
	if b.tunnelSem != nil {
		<-b.tunnelSem
	}
}

// handleConnectPassthrough relays raw TCP bytes directly to non-allowlisted
// hosts with ZERO TLS interception, ZERO cert minting, and ZERO secret
// substitution.
func (b *Broker) handleConnectPassthrough(w http.ResponseWriter, r *http.Request, host, port string) {
	if !b.acquireTunnelSlot() {
		http.Error(w, "curator_proxy_too_many_tunnels", http.StatusServiceUnavailable)
		return
	}
	defer b.releaseTunnelSlot()
	addrs, denyReason, dialErr := resolveAndValidatePassthrough(r.Context(), host, port, b.passthroughPortSet(), b.lookupIPAddrFn())
	if denyReason != "" {
		b.recordAudit(AuditEvent{
			Mode:     "mode_b",
			Action:   "connect_ssrf_denied",
			Method:   http.MethodConnect,
			Host:     host,
			Injected: false,
			Decision: string(DecisionDeny),
			Status:   http.StatusForbidden,
			Error:    denyReason,
		})
		http.Error(w, "curator_proxy_ssrf_denied", http.StatusForbidden)
		return
	}
	// Dial only addresses from the validated snapshot. A second hostname
	// lookup here could return a different destination.
	var upstreamConn net.Conn
	for _, ip := range addrs {
		upstreamConn, dialErr = b.dialContext(r.Context(), "tcp", net.JoinHostPort(ip.String(), port))
		if dialErr == nil || r.Context().Err() != nil {
			break
		}
	}
	if dialErr != nil {
		b.recordAudit(AuditEvent{
			Mode:     "mode_b",
			Action:   "connect_passthrough_error",
			Method:   http.MethodConnect,
			Host:     host,
			Injected: false,
			Status:   http.StatusBadGateway,
		})
		http.Error(w, "curator_proxy_dial_failed", http.StatusBadGateway)
		return
	}
	defer upstreamConn.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "curator_proxy_hijack_unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, bufrw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	b.recordAudit(AuditEvent{
		Mode:     "mode_b",
		Action:   "connect_passthrough",
		Method:   http.MethodConnect,
		Host:     host,
		Injected: false,
		Decision: string(DecisionPassthrough),
		Status:   http.StatusOK,
	})

	wrappedClient := wrapBufferedConn(clientConn, bufrw)
	stopCancel := context.AfterFunc(b.ctx, func() {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
	})
	defer stopCancel()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstreamConn, wrappedClient)
		closeWrite(upstreamConn)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(wrappedClient, upstreamConn)
		closeWrite(clientConn)
	}()
	wg.Wait()
}

// handleConnectMITM selectively intercepts TLS strictly for allowlisted
// provider hosts and OAuth refresh hosts, supporting HTTP/2, HTTP/1.1, SSE,
// and WebSocket upgrades.
func (b *Broker) handleConnectMITM(w http.ResponseWriter, r *http.Request, host, port string) {
	if !b.acquireTunnelSlot() {
		http.Error(w, "curator_proxy_too_many_tunnels", http.StatusServiceUnavailable)
		return
	}
	defer b.releaseTunnelSlot()
	leaf, err := b.ca.LeafCert(host)
	if err != nil {
		http.Error(w, "curator_proxy_cert_error", http.StatusInternalServerError)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "curator_proxy_hijack_unsupported", http.StatusInternalServerError)
		return
	}
	rawConn, bufrw, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := rawConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = rawConn.Close()
		return
	}

	authority := host
	if port != "" && port != "443" {
		authority = net.JoinHostPort(host, port)
	}
	done := make(chan struct{})
	conn := &notifyCloseConn{Conn: wrapBufferedConn(rawConn, bufrw), done: done}
	stopCancel := context.AfterFunc(b.ctx, func() {
		_ = conn.Close()
	})
	defer stopCancel()
	ln := &singleConnListener{conn: conn, done: done, ctx: b.ctx}

	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetHTTP2(true)

	srv := &http.Server{
		Handler:           http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) { b.handleMITMRequest(rw, req, host, port, authority) }),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       defaultHTTPIdleTimeout,
		Protocols:         &protos,
		TLSConfig: &tls.Config{
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if hello != nil && hello.ServerName != "" {
					sni := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hello.ServerName), "."))
					if sni != strings.ToLower(strings.TrimSuffix(host, ".")) {
						return nil, errors.New("seatproxy: TLS SNI mismatch with CONNECT authority")
					}
				}
				return leaf, nil
			},
			NextProtos: []string{"h2", "http/1.1"},
			MinVersion: tls.VersionTLS12,
		},
	}
	_ = srv.ServeTLS(ln, "", "")
}

func innerHostMatchesAuthority(reqHost, connectHost, connectPort string) bool {
	if strings.TrimSpace(reqHost) == "" {
		return true
	}
	h, p := splitHostPortDefault(reqHost, "443")
	wantPort := connectPort
	if wantPort == "" {
		wantPort = "443"
	}
	return strings.EqualFold(strings.TrimSuffix(h, "."), strings.TrimSuffix(connectHost, ".")) && p == wantPort
}

func (b *Broker) handleMITMRequest(w http.ResponseWriter, r *http.Request, host, port, authority string) {
	if r.URL.Opaque != "" || r.URL.User != nil || !strings.HasPrefix(r.URL.Path, "/") ||
		!innerHostMatchesAuthority(r.Host, host, port) ||
		(r.URL.Host != "" && !innerHostMatchesAuthority(r.URL.Host, host, port)) {
		b.recordAudit(AuditEvent{
			Mode:     "mode_b",
			Action:   "bad_request_target",
			Method:   r.Method,
			Host:     host,
			Path:     r.URL.Path,
			Injected: false,
			Decision: string(DecisionDenyPolicy),
			Status:   http.StatusBadRequest,
			Error:    "bad_request_target",
		})
		http.Error(w, "curator_proxy_bad_request_target", http.StatusBadRequest)
		return
	}
	// 0. L7 Capability Policy for non-LLM capability hosts (GitHub, GitLab,
	// Axiloom, generic HTTPS tools). Strictly enforces exact (host, path, method)
	// allowlists and explicit deny rules before touching upstream.
	if capRule, decision, reason := evaluateCapabilityHost(b.cfg.CapabilityRules, host, r.URL.Path, r.URL.RawPath, r.URL.RawQuery, r.Method); decision != DecisionPassthrough {
		if decision == DecisionDenyPolicy || decision == DecisionDenyScope {
			provider := ""
			if capRule != nil {
				provider = capRule.Provider
			}
			b.recordAudit(AuditEvent{
				Mode:     "mode_b",
				Action:   "capability_denied",
				Provider: provider,
				Method:   r.Method,
				Host:     host,
				Path:     r.URL.Path,
				Injected: false,
				Decision: string(decision),
				Status:   http.StatusForbidden,
				Error:    reason,
			})
			http.Error(w, "curator_proxy_"+reason, http.StatusForbidden)
			return
		}
		b.handleCapabilityMITMRequest(w, r, capRule, host, authority)
		return
	}

	// 1. Intercept OAuth refresh token exchanges strictly in host RAM.
	if r.Method == http.MethodPost {
		if bind, ok := b.matchRefreshBinding(host, r.URL.Path); ok {
			b.handleRefreshIntercept(w, r, bind, host, authority)
			return
		}
	}

	// 2. Allowlisted provider API route -> inject real secret strictly in RAM.
	bind, allowed := b.matchAllowBinding(host, r.URL.Path)
	injected := false
	sentAccess := ""
	var preSubHdrs http.Header
	transport := b.selectTransport(r)
	if allowed && bind != nil {
		bodyBuf, replayable := bufferReplayableBody(r)
		b.maybeReloadBinding(r.Context(), bind, "mode_b", host, r.URL.Path, false)
		preSubPath := r.URL.Path
		preSubRawQuery := r.URL.RawQuery
		transport = &retryOn401RoundTripper{
			base:        transport,
			replayable:  replayable,
			bodyBuf:     bodyBuf,
			wasInjected: func() bool { return injected },
			reloadOn401: func(ctx context.Context) bool {
				b.maybeReloadBinding(ctx, bind, "mode_b", host, preSubPath, true)
				newAccess, _, _ := bind.SnapshotReal()
				return newAccess != "" && newAccess != sentAccess
			},
			prepareRetry: func(retryReq *http.Request) error {
				restoreKeys := append(append([]string(nil), bind.Profile.HeaderNames...), bind.Profile.AccountIDHeader)
				restoreHeaderKeys(retryReq.Header, preSubHdrs, restoreKeys...)
				retryReq.URL.Path = preSubPath
				retryReq.URL.RawPath = ""
				retryReq.URL.RawQuery = preSubRawQuery
				substituteRequest(retryReq, bind)
				return nil
			},
		}
	}
	rp := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1, // Streaming SSE + H2 safe
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = authority
			pr.Out.Host = authority
			if allowed && bind != nil {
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
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if err := b.scrubResponseStrict(resp); err != nil {
				return err
			}
			action := "mitm_forward"
			harnessName := ""
			if allowed && bind != nil {
				harnessName = bind.Profile.Name
			} else {
				action = "path_not_allowlisted"
			}
			b.recordAudit(AuditEvent{
				Mode:     "mode_b",
				Action:   action,
				Provider: harnessName,
				Harness:  harnessName,
				Method:   r.Method,
				Host:     host,
				Path:     r.URL.Path,
				Injected: injected,
				Decision: func() string {
					if injected {
						return string(DecisionAllowInject)
					}
					if allowed {
						return string(DecisionAllowNoSwap)
					}
					return string(DecisionDenyScope)
				}(),
				Status: resp.StatusCode,
			})
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			harnessName := ""
			if bind != nil {
				harnessName = bind.Profile.Name
			}
			b.recordAudit(AuditEvent{
				Mode:     "mode_b",
				Action:   "upstream_error",
				Harness:  harnessName,
				Method:   req.Method,
				Host:     host,
				Path:     req.URL.Path,
				Injected: injected,
				Status:   http.StatusBadGateway,
				Error:    scrubString(err.Error(), b.allRealSecrets()),
			})
			http.Error(rw, "curator_proxy_upstream_error", http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, r)
}

func (b *Broker) handleCapabilityMITMRequest(w http.ResponseWriter, r *http.Request, capRule *CredentialRule, host, authority string) {
	// Perform header substitution ahead of ReverseProxy so token minting errors
	// fail closed with HTTP 502 and never leak dummy credentials upstream.
	bodyBuf, replayable := bufferReplayableBody(r)
	b.maybeReloadCapabilitySource(r.Context(), capRule, "mode_b", host, r.URL.Path, false)
	preSubHdrs := r.Header.Clone()
	stripConnectionNominatedHeaders(preSubHdrs, isWebSocketRequest(r))
	clonedHdrs := preSubHdrs.Clone()
	injected, sentToken, err := injectCapabilityHeaderWithToken(r.Context(), clonedHdrs, capRule)
	if err != nil {
		b.recordAudit(AuditEvent{
			Mode:     "mode_b",
			Action:   "capability_token_error",
			Provider: capRule.Provider,
			Method:   r.Method,
			Host:     host,
			Path:     r.URL.Path,
			Injected: false,
			Decision: string(DecisionDenyPolicy),
			Status:   http.StatusBadGateway,
			Error:    scrubString(err.Error(), b.allRealSecrets()),
		})
		http.Error(w, "curator_proxy_token_source_error", http.StatusBadGateway)
		return
	}
	decision := DecisionAllowNoSwap
	if injected {
		decision = DecisionAllowInject
	}

	hdrName := capRule.InjectHeader
	if hdrName == "" {
		hdrName = "Authorization"
	}
	transport := b.selectTransport(r)
	if injected {
		reqPath := r.URL.Path
		transport = &retryOn401RoundTripper{
			base:        transport,
			replayable:  replayable,
			bodyBuf:     bodyBuf,
			wasInjected: func() bool { return injected },
			reloadOn401: func(ctx context.Context) bool {
				b.maybeReloadCapabilitySource(ctx, capRule, "mode_b", host, reqPath, true)
				newTok, terr := capRule.Source.Token(ctx)
				return terr == nil && newTok != "" && newTok != sentToken
			},
			prepareRetry: func(retryReq *http.Request) error {
				restoreHeaderKeys(retryReq.Header, preSubHdrs, hdrName, "Authorization")
				_, _, ierr := injectCapabilityHeaderWithToken(retryReq.Context(), retryReq.Header, capRule)
				return ierr
			},
		}
	}

	rp := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = authority
			pr.Out.Host = authority
			// Preserve ReverseProxy's hop-by-hop + Connection header stripping on
			// pr.Out.Header and apply ONLY the injected credential header delta.
			if injected {
				restoreHeaderKeys(pr.Out.Header, clonedHdrs, hdrName, "Authorization")
			}
			if !isWebSocketRequest(pr.In) && !isGRPCRequest(pr.In) {
				pr.Out.Header.Del("Accept-Encoding")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if err := b.scrubResponseStrict(resp); err != nil {
				return err
			}
			b.recordAudit(AuditEvent{
				Mode:     "mode_b",
				Action:   "capability_forward",
				Provider: capRule.Provider,
				Method:   r.Method,
				Host:     host,
				Path:     r.URL.Path,
				Injected: injected,
				Decision: string(decision),
				Status:   resp.StatusCode,
			})
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, perr error) {
			b.recordAudit(AuditEvent{
				Mode:     "mode_b",
				Action:   "upstream_error",
				Provider: capRule.Provider,
				Method:   req.Method,
				Host:     host,
				Path:     req.URL.Path,
				Injected: injected,
				Decision: string(decision),
				Status:   http.StatusBadGateway,
				Error:    scrubString(perr.Error(), b.allRealSecrets()),
			})
			http.Error(rw, "curator_proxy_upstream_error", http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, r)
}

func (b *Broker) handleRefreshIntercept(w http.ResponseWriter, r *http.Request, bind *SecretBinding, host, authority string) {
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxRefreshReqBytes))
	if err != nil {
		http.Error(w, "curator_proxy_read_error", http.StatusBadRequest)
		return
	}
	b.maybeReloadBinding(r.Context(), bind, "mode_b", host, r.URL.Path, false)
	_, realRefresh, _ := bind.SnapshotReal()
	injected := false
	outBody := bodyBytes
	if bind.RefreshMacro != "" && realRefresh != "" {
		escMacro := url.QueryEscape(bind.RefreshMacro)
		escReal := url.QueryEscape(realRefresh)
		if bytes.Contains(outBody, []byte(escMacro)) {
			outBody = bytes.ReplaceAll(outBody, []byte(escMacro), []byte(escReal))
			injected = true
		}
		if bytes.Contains(outBody, []byte(bind.RefreshMacro)) {
			outBody = bytes.ReplaceAll(outBody, []byte(bind.RefreshMacro), []byte(realRefresh))
			injected = true
		}
	}

	if !injected {
		b.recordAudit(AuditEvent{
			Mode:     "mode_b",
			Action:   "oauth_refresh_denied",
			Harness:  bind.Profile.Name,
			Method:   r.Method,
			Host:     host,
			Path:     r.URL.Path,
			Injected: false,
			Decision: string(DecisionDenyPolicy),
			Status:   http.StatusForbidden,
			Error:    "refresh request missing valid proxy refresh macro",
		})
		http.Error(w, "curator_proxy_refresh_denied", http.StatusForbidden)
		return
	}

	targetURL := &url.URL{
		Scheme:   "https",
		Host:     authority,
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, "https://localhost/", bytes.NewReader(outBody))
	if err != nil {
		http.Error(w, "curator_proxy_request_error", http.StatusInternalServerError)
		return
	}
	outReq.URL = targetURL
	outReq.Header = r.Header.Clone()
	stripConnectionNominatedHeaders(outReq.Header, false)
	for _, h := range []string{"Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
		outReq.Header.Del(h)
	}
	outReq.Header.Del("Accept-Encoding")
	outReq.Header.Del("Content-Length")
	outReq.ContentLength = int64(len(outBody))
	outReq.Host = authority

	resp, err := b.transport.RoundTrip(outReq)
	if err != nil {
		b.recordAudit(AuditEvent{
			Mode:     "mode_b",
			Action:   "oauth_refresh_error",
			Harness:  bind.Profile.Name,
			Method:   r.Method,
			Host:     host,
			Path:     r.URL.Path,
			Injected: injected,
			Status:   http.StatusBadGateway,
			Error:    scrubString(err.Error(), b.allRealSecrets()),
		})
		http.Error(w, "curator_proxy_upstream_error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if serr := decompressOrRejectResponseEncoding(resp); serr != nil {
		b.recordAudit(AuditEvent{
			Mode:     "mode_b",
			Action:   "oauth_refresh_error",
			Harness:  bind.Profile.Name,
			Method:   r.Method,
			Host:     host,
			Path:     r.URL.Path,
			Injected: injected,
			Status:   http.StatusBadGateway,
			Error:    "unsupported response encoding",
		})
		http.Error(w, "curator_proxy_upstream_error", http.StatusBadGateway)
		return
	}

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxRefreshRespBytes+1))
	if err != nil {
		http.Error(w, "curator_proxy_upstream_read_error", http.StatusBadGateway)
		return
	}
	if len(respBody) > maxRefreshRespBytes {
		b.recordAudit(AuditEvent{
			Mode:     "mode_b",
			Action:   "oauth_refresh_error",
			Harness:  bind.Profile.Name,
			Method:   r.Method,
			Host:     host,
			Path:     r.URL.Path,
			Injected: injected,
			Status:   http.StatusBadGateway,
			Error:    "refresh response exceeds size limit",
		})
		http.Error(w, "curator_proxy_upstream_error", http.StatusBadGateway)
		return
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		failRefresh := func(reason string) {
			b.recordAudit(AuditEvent{
				Mode:     "mode_b",
				Action:   "oauth_refresh_error",
				Harness:  bind.Profile.Name,
				Method:   r.Method,
				Host:     host,
				Path:     r.URL.Path,
				Injected: injected,
				Status:   http.StatusBadGateway,
				Error:    reason,
			})
			http.Error(w, "curator_proxy_upstream_error", http.StatusBadGateway)
		}
		trimmed := bytes.TrimSpace(respBody)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			failRefresh("invalid refresh JSON response")
			return
		}
		var payload map[string]any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		if jerr := dec.Decode(&payload); jerr != nil || payload == nil {
			failRefresh("invalid refresh JSON response")
			return
		}
		if terr := dec.Decode(&struct{}{}); !errors.Is(terr, io.EOF) {
			failRefresh("trailing data in refresh JSON response")
			return
		}
		var newAccess, newRefresh string
		if rawAccess, hasAccess := payload["access_token"]; hasAccess {
			s, ok := rawAccess.(string)
			if !ok || strings.TrimSpace(s) == "" {
				failRefresh("invalid access_token field in refresh JSON response")
				return
			}
			newAccess = s
		}
		if rawRefresh, hasRefresh := payload["refresh_token"]; hasRefresh {
			s, ok := rawRefresh.(string)
			if !ok || strings.TrimSpace(s) == "" {
				failRefresh("invalid refresh_token field in refresh JSON response")
				return
			}
			newRefresh = s
		}
		if rawID, hasID := payload["id_token"]; hasID {
			if _, ok := rawID.(string); !ok {
				failRefresh("invalid id_token field in refresh JSON response")
				return
			}
		}
		if newAccess == "" && newRefresh == "" {
			failRefresh("refresh JSON response missing rotated token fields")
			return
		}
		bind.UpdateReal(newAccess, newRefresh, "")
		if newAccess != "" {
			payload["access_token"] = bind.AccessMacro
		}
		if newRefresh != "" {
			payload["refresh_token"] = bind.RefreshMacro
		}
		if _, hasID := payload["id_token"]; hasID {
			payload["id_token"] = bind.AccessMacro
		}
		rewritten, merr := json.Marshal(payload)
		if merr != nil {
			failRefresh("failed to re-encode refresh JSON response")
			return
		}
		respBody = rewritten
	}

	pairs := b.responseReplacePairs()
	respHeaders := resp.Header.Clone()
	stripConnectionNominatedHeaders(respHeaders, false)
	for _, h := range []string{"Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		respHeaders.Del(h)
	}
	rewriteHeaders(respHeaders, pairs)
	respBody, _ = rewriteBytes(respBody, pairs)
	respHeaders.Del("Content-Length")
	respHeaders.Del("Content-Encoding")

	for k, vals := range respHeaders {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)

	b.recordAudit(AuditEvent{
		Mode:     "mode_b",
		Action:   "oauth_refresh_intercepted",
		Harness:  bind.Profile.Name,
		Method:   r.Method,
		Host:     host,
		Path:     r.URL.Path,
		Injected: injected,
		Status:   resp.StatusCode,
	})
}

func splitHostPortDefault(authority, defaultPort string) (string, string) {
	authority = strings.TrimSpace(authority)
	if authority == "" {
		return "", ""
	}
	h, p, err := net.SplitHostPort(authority)
	if err != nil {
		return strings.ToLower(strings.Trim(authority, "[]")), defaultPort
	}
	return strings.ToLower(strings.TrimSpace(h)), strings.TrimSpace(p)
}

func closeWrite(c net.Conn) {
	type halfCloser interface{ CloseWrite() error }
	if hc, ok := c.(halfCloser); ok {
		_ = hc.CloseWrite()
	}
}

func wrapBufferedConn(conn net.Conn, bufrw *bufio.ReadWriter) net.Conn {
	if bufrw == nil || bufrw.Reader.Buffered() == 0 {
		return conn
	}
	return &bufferedConn{Conn: conn, r: bufrw.Reader}
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

type notifyCloseConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *notifyCloseConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

type singleConnListener struct {
	mu      sync.Mutex
	yielded bool
	closed  bool
	conn    net.Conn
	done    <-chan struct{}
	ctx     interface{ Done() <-chan struct{} }
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	if !l.yielded {
		l.yielded = true
		c := l.conn
		l.mu.Unlock()
		return c, nil
	}
	l.mu.Unlock()

	select {
	case <-l.done:
	case <-l.ctx.Done():
	}
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	if l.conn != nil {
		return l.conn.LocalAddr()
	}
	return dummyAddr{}
}

type dummyAddr struct{}

func (dummyAddr) Network() string { return "tcp" }
func (dummyAddr) String() string  { return "127.0.0.1:0" }
