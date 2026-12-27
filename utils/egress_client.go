// Copyright (C) 2025 l3montree GmbH
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package utils

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/l3montree-dev/devguard/config"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"golang.org/x/time/rate"
)

// EgressTransport is the shared RoundTripper for all outgoing HTTP calls.
// It adds User-Agent and OpenTelemetry trace propagation headers.
var EgressTransport http.RoundTripper = otelhttp.NewTransport(EgressRoundTripper{
	R: proxyAwareTransport{
		proxy:   http.ProxyFromEnvironment,
		direct:  newGuardedTransport(guardDial),
		proxied: http.DefaultTransport,
	},
})

// proxyAwareTransport sends requests through the guarded transport, unless an HTTP proxy is
// configured for them. The dialed address is the one of the proxy then, which was chosen by the
// operator and may well be a sidecar on localhost.
type proxyAwareTransport struct {
	proxy           func(*http.Request) (*url.URL, error)
	direct, proxied http.RoundTripper
}

func (t proxyAwareTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if proxyURL, err := t.proxy(r); err != nil || proxyURL != nil {
		return t.proxied.RoundTrip(r)
	}
	return t.direct.RoundTrip(r)
}

// dialControl has the signature of net.Dialer.Control: it is called for every address right
// before the connection is made, after the hostname has been resolved.
type dialControl func(network, address string, c syscall.RawConn) error

// newGuardedTransport is http.DefaultTransport with control applied to every dialed address.
func newGuardedTransport(control dialControl) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   control,
	}).DialContext
	return transport
}

func guardDial(network, address string, c syscall.RawConn) error {
	if testing.Testing() {
		// see isBlockedHost
		return nil
	}
	return rejectBlockedAddress(network, address, c)
}

// rejectBlockedAddress checks the address which is actually dialed. Checking only the hostname
// is not enough: a name can resolve to several addresses, or to another one the next time.
func rejectBlockedAddress(_, address string, _ syscall.RawConn) error {
	addr, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("egress to unexpected address %q is blocked: %w", address, err)
	}
	if isBlockedIP(net.IP(addr.Addr().AsSlice())) {
		return fmt.Errorf("egress to address %q is blocked", address)
	}
	return nil
}

func NewEgressClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: EgressTransport,
	}
}

var EgressClient = *NewEgressClient(30 * time.Second)

type EgressRoundTripper struct {
	R http.RoundTripper
}

// perHostLimiters is bounded (LRU-evicted) and TTL-expired so a process that sees many distinct
// (or attacker-controlled, e.g. webhook) hosts over its lifetime can't grow this map unbounded.
var perHostLimiters = expirable.NewLRU[string, *rate.Limiter](maxTrackedHosts, nil, hostLimiterTTL)

const (
	hostRateLimit   = 10 // requests per second per host
	hostBurst       = 20
	maxTrackedHosts = 4096
	hostLimiterTTL  = 10 * time.Minute
)

// awsMetadataIPv6 is the IPv6 counterpart of 169.254.169.254, it is not a link-local address
var awsMetadataIPv6 = net.ParseIP("fd00:ec2::254")

// loopbackAllowed is an opt-in for instances which talk to a service on the same server, e.g. a
// self-hosted forge. Read on every call, since .env is loaded after the package is initialized.
func loopbackAllowed() bool {
	return os.Getenv("EGRESS_ALLOW_LOOPBACK") == "true"
}

// isBlockedIP reports whether the address reaches the local host or a cloud metadata service.
// Loopback addresses can be allowed with EGRESS_ALLOW_LOOPBACK, the others are always blocked.
// Private ranges are allowed on purpose, self-hosted registries and integrations live there.
func isBlockedIP(ip net.IP) bool {
	return (ip.IsLoopback() && !loopbackAllowed()) ||
		ip.IsUnspecified() || // 0.0.0.0 and :: are delivered to the local host
		ip.IsLinkLocalUnicast() || // includes 169.254.169.254
		ip.Equal(awsMetadataIPv6)
}

func limiterForHost(host string) *rate.Limiter {
	if v, ok := perHostLimiters.Get(host); ok {
		return v
	}

	limiter := rate.NewLimiter(rate.Limit(hostRateLimit), hostBurst)
	perHostLimiters.Add(host, limiter)
	return limiter
}

func isBlockedHost(host string) bool {
	if testing.Testing() {
		// Allow egress to loopback/local test servers (e.g. httptest.Server) when running under
		// `go test`. testing.Testing() is only ever true in binaries built by the go test tool.
		return false
	}

	if strings.EqualFold(host, "localhost") {
		return !loopbackAllowed()
	}

	if ip := net.ParseIP(host); ip != nil {
		return isBlockedIP(ip)
	}

	// resolve the hostname to an IP address and check if it's blocked
	ips, err := net.LookupIP(host)
	if err != nil {
		// if we can't resolve the hostname, we can't determine if it's blocked or not
		// so we will allow it to go through
		return false
	}

	return slices.ContainsFunc(ips, isBlockedIP)
}

func (mrt EgressRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.UserAgent() == "" {
		r.Header.Set("User-Agent", config.UserAgent)
	}

	host := strings.ToLower(strings.TrimSuffix(r.URL.Hostname(), "."))
	if isBlockedHost(host) {
		return nil, fmt.Errorf("egress to host %q is blocked", host)
	}

	limiter := limiterForHost(host)
	if err := limiter.Wait(r.Context()); err != nil {
		return nil, err
	}

	return mrt.R.RoundTrip(r)
}

// executes a GET request with an empty body to the specified url
// if no client is passed, the function uses the default http client
// returns the io.ReadCloser of the body of the response, callers are responsible for closing it
func DoGetRequestWithContext(ctx context.Context, url string, client *http.Client) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("could not build http request: %w", err)
	}

	if client == nil {
		client = &EgressClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not execute http request: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("request was unsuccessful, status code: %d", resp.StatusCode)
	}

	return resp.Body, nil
}
