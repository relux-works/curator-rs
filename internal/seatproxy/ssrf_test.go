package seatproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestParsePassthroughPorts(t *testing.T) {
	if got := DefaultPassthroughPorts(); !slices.Equal(got, []int{443}) {
		t.Fatalf("default ports = %v", got)
	}
	for csv, want := range map[string][]int{
		"443":                      {443},
		"65535,1,8443,00443,443,1": {1, 443, 8443, 65535},
	} {
		got, err := ParsePassthroughPorts(csv)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("ParsePassthroughPorts(%q) = %v, %v; want %v", csv, got, err, want)
		}
	}
	for _, csv := range []string{"", ",", "80,", ",80", "80,,443", "0", "65536", "99999999999999999999",
		"+443", "-443", " 443", "443 ", "443, 80", "４４３", "4_43", "0x1bb", "4.43", "https"} {
		if got, err := ParsePassthroughPorts(csv); err == nil || got != nil {
			t.Errorf("ParsePassthroughPorts(%q) = %v, %v; want invalid", csv, got, err)
		}
	}
}

func TestPassthroughAddressPolicy(t *testing.T) {
	for _, ip := range []string{
		"0.1.2.3", "100.127.255.255", "192.0.0.255", "192.0.2.1", "198.19.255.255",
		"198.51.100.1", "203.0.113.1", "240.0.0.1", "127.255.255.255", "::ffff:10.0.0.1",
		"::ffff:0:93.184.216.34", "64:ff9b::1", "64:ff9b:1:ffff::1", "100::1",
		"2001:0:ffff::1", "2001:2:0:ffff::1", "2001:1f::1", "2001:db8::1",
		"2002:ffff::1", "feff::1", "ff01::1", "ff02::1", "ff0e::1", "2606:4700::1%zone",
	} {
		if denied, reason := IsDeniedPassthroughAddr(netip.MustParseAddr(ip)); !denied || reason == "" {
			t.Errorf("%s: denied = %v, reason = %q", ip, denied, reason)
		}
	}
	if denied, reason := IsDeniedPassthroughAddr(netip.Addr{}); !denied || reason == "" {
		t.Errorf("invalid address: denied = %v, reason = %q", denied, reason)
	}
	for _, ip := range []string{"93.184.216.34", "::ffff:93.184.216.34", "2606:4700:4700::1111"} {
		if denied, reason := IsDeniedPassthroughAddr(netip.MustParseAddr(ip)); denied || reason != "" {
			t.Errorf("%s: denied = %v, reason = %q", ip, denied, reason)
		}
	}
}

func TestResolvePassthrough(t *testing.T) {
	ports := map[int]struct{}{443: {}}
	public := netip.MustParseAddr("93.184.216.34")
	public6 := netip.MustParseAddr("2606:4700:4700::1111")
	unexpectedLookup := func(context.Context, string) ([]net.IPAddr, error) {
		t.Fatal("unexpected DNS lookup")
		return nil, nil
	}
	addrs, reason, err := resolveAndValidatePassthrough(t.Context(), "::ffff:93.184.216.34", "443", ports, unexpectedLookup)
	if !slices.Equal(addrs, []netip.Addr{public}) || reason != "" || err != nil {
		t.Fatalf("mapped literal: got %v, %q, %v", addrs, reason, err)
	}
	for _, port := range []string{"", "0", "65536", "+443", "-443", " 443", "４４３", "https"} {
		addrs, reason, err := resolveAndValidatePassthrough(t.Context(), "example.test", port, ports, unexpectedLookup)
		if addrs != nil || err != nil || reason != "port_denied:"+port {
			t.Errorf("port %q: got %v, %q, %v", port, addrs, reason, err)
		}
	}
	for _, host := range []string{"", "LOCALHOST.", "Foo.LocalHost.", "fe80::1%zone"} {
		addrs, reason, err := resolveAndValidatePassthrough(t.Context(), host, "443", ports, unexpectedLookup)
		if addrs != nil || err != nil || reason != "host_denied:localhost" {
			t.Errorf("host %q: got %v, %q, %v", host, addrs, reason, err)
		}
	}
	dnsErr := errors.New("lookup failed")
	for _, tc := range []struct {
		name       string
		ips        []net.IPAddr
		lookupErr  error
		want       []netip.Addr
		wantReason string
		wantErr    error
	}{
		{name: "deduplicate in resolver order", ips: []net.IPAddr{{IP: public6.AsSlice()}, {IP: net.ParseIP(public.String())}, {IP: public.AsSlice()}}, want: []netip.Addr{public6, public}},
		{name: "malformed DNS record", ips: []net.IPAddr{{IP: public.AsSlice()}, {IP: net.IP{1, 2}}}, wantReason: "addr_denied:invalid"},
		{name: "zoned DNS record", ips: []net.IPAddr{{IP: public.AsSlice(), Zone: "zone"}}, wantReason: "addr_denied:zone"},
		{name: "empty DNS answer", wantErr: ErrNoResolvedIPs},
		{name: "partial DNS failure", ips: []net.IPAddr{{IP: public.AsSlice()}}, lookupErr: dnsErr, wantErr: dnsErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookup := func(context.Context, string) ([]net.IPAddr, error) { return tc.ips, tc.lookupErr }
			addrs, reason, err := resolveAndValidatePassthrough(t.Context(), "example.test", "443", ports, lookup)
			if !slices.Equal(addrs, tc.want) || reason != tc.wantReason || !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v, %q, %v; want %v, %q, %v", addrs, reason, err, tc.want, tc.wantReason, tc.wantErr)
			}
		})
	}
}

func newPassthroughTestBroker(t *testing.T, cfg BrokerConfig) *Broker {
	t.Helper()
	b, err := NewBroker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

func TestConnectPassthroughRefusals(t *testing.T) {
	check := func(t *testing.T, host, port string, ips []net.IPAddr, wantReason string) {
		t.Helper()
		lookups := 0
		b := newPassthroughTestBroker(t, BrokerConfig{
			LookupIPAddr: func(_ context.Context, name string) ([]net.IPAddr, error) {
				lookups++
				if name != host || ips == nil {
					t.Fatalf("unexpected lookup of %s", name)
				}
				return ips, nil
			},
			UpstreamDialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				t.Fatalf("dialed %s for denied CONNECT", addr)
				return nil, nil
			},
		})
		w := httptest.NewRecorder()
		b.ServeHTTP(w, httptest.NewRequest(http.MethodConnect, net.JoinHostPort(host, port), nil))
		if w.Code != http.StatusForbidden || w.Body.String() != "curator_proxy_ssrf_denied\n" {
			t.Fatalf("response = %d %q", w.Code, w.Body.String())
		}
		if ips != nil && lookups != 1 {
			t.Fatalf("lookups = %d, want 1", lookups)
		}
		events := b.AuditEvents()
		if len(events) != 1 {
			t.Fatalf("audit events = %+v", events)
		}
		ev := events[0]
		if ev.Action != "connect_ssrf_denied" || ev.Decision != "deny" || ev.Status != 403 ||
			ev.Host != host || ev.Method != http.MethodConnect || ev.Mode != "mode_b" || ev.Injected ||
			ev.Error == "" || (wantReason != "" && ev.Error != wantReason) {
			t.Errorf("unexpected denial audit: %+v", ev)
		}
	}
	for _, ip := range []string{
		"127.0.0.1", "::1", "::ffff:127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.23",
		"100.64.0.1", "169.254.169.254", "fe80::1", "fc00::1", "0.0.0.0", "::", "224.0.0.1",
		"255.255.255.255", "64:ff9b::127.0.0.1",
	} {
		t.Run("literal "+ip, func(t *testing.T) { check(t, ip, "443", nil, "") })
		t.Run("DNS "+ip, func(t *testing.T) { check(t, "example.test", "443", []net.IPAddr{{IP: net.ParseIP(ip)}}, "") })
	}
	t.Run("mixed DNS", func(t *testing.T) {
		check(t, "example.test", "443", []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}, {IP: net.ParseIP("127.0.0.1")}}, "addr_denied:loopback")
	})
	for _, host := range []string{"localhost", "foo.localhost"} {
		t.Run(host, func(t *testing.T) { check(t, host, "443", nil, "host_denied:localhost") })
	}
	for _, port := range []string{"22", "18421", "8080", "80", "8443"} {
		t.Run(port, func(t *testing.T) { check(t, "example.test", port, nil, "port_denied:"+port) })
	}
}

func TestConnectPassthroughBadGateway(t *testing.T) {
	for _, resolve := range []bool{false, true} {
		t.Run(fmt.Sprintf("resolved=%t", resolve), func(t *testing.T) {
			dials := 0
			b := newPassthroughTestBroker(t, BrokerConfig{
				LookupIPAddr: func(context.Context, string) ([]net.IPAddr, error) {
					if resolve {
						return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
					}
					return nil, errors.New("lookup failed")
				},
				UpstreamDialContext: func(context.Context, string, string) (net.Conn, error) {
					dials++
					return nil, net.ErrClosed
				},
			})
			w := httptest.NewRecorder()
			b.ServeHTTP(w, httptest.NewRequest(http.MethodConnect, "example.test:443", nil))
			wantDials := 0
			if resolve {
				wantDials = 1
			}
			events := b.AuditEvents()
			if dials != wantDials || w.Code != 502 || len(events) != 1 || events[0].Action != "connect_passthrough_error" || events[0].Status != 502 {
				t.Errorf("dials = %d, status = %d, audit = %+v", dials, w.Code, events)
			}
		})
	}
}

func TestConnectPassthroughPinsValidatedAddresses(t *testing.T) {
	for _, tc := range []struct {
		port      string
		ports     []int
		wantDials []string
	}{
		{"443", nil, []string{"93.184.216.34:443"}},
		{"8443", []int{443, 8443}, []string{"[2606:4700:4700::1111]:8443", "93.184.216.34:8443"}},
	} {
		t.Run(tc.port, func(t *testing.T) {
			const host = "example.test"
			lookups := 0
			var dials []string
			upstream, peer := net.Pipe()
			defer upstream.Close()
			defer peer.Close()
			audit := make(chan AuditEvent, 1)
			b := newPassthroughTestBroker(t, BrokerConfig{
				PassthroughPorts: tc.ports,
				LookupIPAddr: func(_ context.Context, name string) ([]net.IPAddr, error) {
					lookups++
					if name != host {
						return nil, fmt.Errorf("unexpected lookup of %s", name)
					}
					if lookups > 1 {
						return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
					}
					var ips []net.IPAddr
					if len(tc.wantDials) > 1 {
						ips = append(ips, net.IPAddr{IP: net.ParseIP("2606:4700:4700::1111")})
					}
					return append(ips, net.IPAddr{IP: net.ParseIP("93.184.216.34")}), nil
				},
				UpstreamDialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
					dials = append(dials, addr)
					if network != "tcp" || addr != net.JoinHostPort("93.184.216.34", tc.port) {
						return nil, net.ErrClosed
					}
					return upstream, nil
				},
				AuditSink: func(ev AuditEvent) { audit <- ev },
			})
			addr, err := b.StartTCP("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			client, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			authority := net.JoinHostPort(host, tc.port)
			if _, err := fmt.Fprintf(client, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT returned %s", resp.Status)
			}
			select {
			case ev := <-audit:
				if ev.Action != "connect_passthrough" || ev.Status != 200 {
					t.Fatalf("audit = %+v", ev)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("missing CONNECT audit")
			}
			if lookups != 1 || !slices.Equal(dials, tc.wantDials) {
				t.Fatalf("lookups = %d, dial targets = %v; want 1 and %v", lookups, dials, tc.wantDials)
			}
		})
	}
}

func TestMITMHostRequiresNonemptyCapabilityHost(t *testing.T) {
	b := &Broker{cfg: BrokerConfig{CapabilityRules: []CredentialRule{{}, {MatchHost: "Example.Test"}}}}
	if b.isMITMHost("") || !b.isMITMHost("example.test") {
		t.Fatal("expected only the nonempty capability host to match")
	}
}
