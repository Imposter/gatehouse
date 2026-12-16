package cimd

import (
	"net/netip"
	"testing"
)

// Addresses that reach loopback, private, metadata or special-purpose networks, directly
// or through a translation scheme that embeds an IPv4 address (6to4, NAT64, Teredo).
func TestIsPublicRefusesSpecialAddresses(t *testing.T) {
	for _, s := range []string{
		"127.0.0.1", "::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "169.254.169.254", "fe80::1", "fc00::1", "fd00:ec2::254",
		"100.64.0.1", "0.0.0.0", "::", "224.0.0.1", "255.255.255.255", "64:ff9b::a00:1",
		"2002:7f00:1::1", "2002:a00:1::1", "2002:a9fe:a9fe::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "::7f00:1", "::a00:1",
		"64:ff9b:1::a00:1", "fec0::1", "100::1", "2001:2::1", "2001:10::1", "192.88.99.1", "198.18.0.1", "3fff::1", "5f00::1",
	} {
		if IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("%s treated as public", s)
		}
	}
	for _, s := range []string{"93.184.215.14", "2606:4700::6810:84e5", "2a00:1450:4001:80b::200e", "2001:4860:4860::8888"} {
		if !IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("%s treated as non-public", s)
		}
	}
}
