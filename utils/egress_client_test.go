package utils

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1",        // loopback
		"::1",              // loopback (v6)
		"127.8.8.8",        // the whole 127.0.0.0/8 is loopback
		"::ffff:127.0.0.1", // loopback, IPv4-mapped
		"0.0.0.0",          // unspecified, delivered to the local host
		"::",               // unspecified (v6)
		"169.254.169.254",  // cloud metadata / link-local
		"169.254.170.2",    // container credentials of AWS ECS / link-local
		"fe80::1",          // link-local (v6)
		"fd00:ec2::254",    // cloud metadata (v6)
	}
	for _, s := range blocked {
		assert.True(t, isBlockedIP(net.ParseIP(s)), "expected %q to be blocked", s)
	}

	notBlocked := []string{
		"8.8.8.8",
		"10.0.0.5",    // private ranges are allowed, self-hosted registries live there
		"192.168.1.5", // private
		"fd00::5",     // private (v6)
		"203.0.113.1", // RFC 5737 documentation range - public-looking, non-loopback/link-local
		"2001:db8::1", // RFC 3849 documentation range
	}
	for _, s := range notBlocked {
		assert.False(t, isBlockedIP(net.ParseIP(s)), "expected %q not to be blocked", s)
	}
}

func TestLimiterForHostReturnsSameLimiterForSameHost(t *testing.T) {
	a := limiterForHost("example.com")
	b := limiterForHost("example.com")
	assert.Same(t, a, b)
}

func TestLimiterForHostReturnsDifferentLimitersForDifferentHosts(t *testing.T) {
	a := limiterForHost("host-a.example.com")
	b := limiterForHost("host-b.example.com")
	assert.NotSame(t, a, b)
}

func TestRejectBlockedAddress(t *testing.T) {
	for _, address := range []string{"127.0.0.1:80", "0.0.0.0:80", "[::]:80", "[::1]:80", "[::ffff:127.0.0.1]:80", "169.254.169.254:80", "[fe80::1%eth0]:80", "not-an-address"} {
		assert.Error(t, rejectBlockedAddress("tcp", address, nil), "expected %q to be blocked", address)
	}
	for _, address := range []string{"8.8.8.8:443", "10.0.0.5:8080", "[2001:db8::1]:443"} {
		assert.NoError(t, rejectBlockedAddress("tcp", address, nil), "expected %q not to be blocked", address)
	}
}

func TestGuardedTransportBlocksLocalHost(t *testing.T) {
	reached := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reached = true }))
	defer server.Close()
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)

	// without the hostname check in front, so only the check of the dialed address is tested.
	// "localhost" stands for any name resolving to a loopback address, e.g. after DNS rebinding.
	client := &http.Client{Transport: newGuardedTransport(rejectBlockedAddress)}
	for _, host := range []string{"127.0.0.1", "0.0.0.0", "0", "::", "localhost"} {
		t.Run(host, func(t *testing.T) {
			reached = false
			resp, err := client.Get("http://" + net.JoinHostPort(host, port))
			if err == nil {
				resp.Body.Close()
			}
			assert.Error(t, err)
			assert.False(t, reached, "the request must not reach the local server")
		})
	}
}

func TestProxyAwareTransport(t *testing.T) {
	respond := func(name string) http.RoundTripper {
		return roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Via": {name}}, Body: http.NoBody}, nil
		})
	}
	cases := map[string]struct {
		proxyURL *url.URL
		proxyErr error
		expected string
	}{
		"guards direct connections":                     {expected: "direct"},
		"allows a proxy on localhost":                   {proxyURL: &url.URL{Scheme: "http", Host: "127.0.0.1:3128"}, expected: "proxied"},
		"leaves the error for an invalid proxy to http": {proxyErr: errors.New("invalid proxy"), expected: "proxied"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			transport := proxyAwareTransport{
				proxy:   func(*http.Request) (*url.URL, error) { return tc.proxyURL, tc.proxyErr },
				direct:  respond("direct"),
				proxied: respond("proxied"),
			}
			resp, err := transport.RoundTrip(httptest.NewRequest(http.MethodGet, "http://example.com", nil))
			require.NoError(t, err)
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			assert.Equal(t, tc.expected, resp.Header.Get("Via"))
		})
	}
}

func TestEgressAllowLoopback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	client := &http.Client{Transport: newGuardedTransport(rejectBlockedAddress)}

	for value, allowed := range map[string]bool{"true": true, "false": false, "": false} {
		t.Run("EGRESS_ALLOW_LOOPBACK="+value, func(t *testing.T) {
			t.Setenv("EGRESS_ALLOW_LOOPBACK", value)
			client.CloseIdleConnections()

			resp, err := client.Get(server.URL)
			if err == nil {
				resp.Body.Close()
			}
			assert.Equal(t, allowed, err == nil)
			assert.Equal(t, !allowed, isBlockedIP(net.ParseIP("::1")))

			for _, ip := range []string{"0.0.0.0", "::", "169.254.169.254", "fe80::1", "fd00:ec2::254"} {
				assert.True(t, isBlockedIP(net.ParseIP(ip)), "%s has to stay blocked", ip)
			}
		})
	}
}
