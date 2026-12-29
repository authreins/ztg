package proxy

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// ErrPrivateAddress means that an upstream's name leads into a private network.
var ErrPrivateAddress = errors.New("the address is not on the public internet")

// CheckURL says what is wrong with an upstream's address, or returns nil. It never repeats
// the address, because people paste keys into it.
func CheckURL(address string, allowPrivate bool) error {
	u, err := url.Parse(address)
	switch {
	case err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "" || strings.ContainsFunc(address, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}):
		return errors.New("the address must look like https://host/path")
	case strings.ContainsAny(address, "@?#"):
		return errors.New("the address cannot have a user, a query or a fragment, because keys are often put there")
	case u.Scheme == "http" && !allowPrivate:
		// Anyone on the way could read the key.
		return errors.New("the address must start with https://")
	}
	return nil
}

// AllowPrivate reads ALLOW_PRIVATE_UPSTREAMS.
func AllowPrivate(value string) (bool, error) {
	switch value {
	case "true":
		return true, nil
	case "", "false":
		return false, nil
	}
	return false, errors.New("ALLOW_PRIVATE_UPSTREAMS must be true or false")
}

// NewClient returns a client for upstreams. Unless allowPrivate is set, it connects only to
// public addresses. It checks each address when it dials, so a name that changes its address
// cannot get around this. It follows no redirects, which would take the key elsewhere.
//
// shortcut: it ignores HTTP proxies, which would hide the address from the check, revisit when
// someone must run ZTG behind one.
func NewClient(allowPrivate bool) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if !allowPrivate {
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			a, err := netip.ParseAddrPort(address)
			if err != nil || !public(a.Addr()) {
				return ErrPrivateAddress
			}
			return nil
		}
	}
	return &http.Client{
		Transport: &http.Transport{
			DialContext: dialer.DialContext, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConnsPerHost: 10, IdleConnTimeout: 90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

var (
	// Everything else in IPv6 is private, special, or wraps an IPv4 address.
	globalIPv6 = netip.MustParsePrefix("2000::/3")
	// These look public, but are not. The last three are IPv6 and can also wrap IPv4.
	special = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	}
)

func public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && (a.Is4() || globalIPv6.Contains(a)) &&
		!slices.ContainsFunc(special, func(p netip.Prefix) bool { return p.Contains(a) })
}
