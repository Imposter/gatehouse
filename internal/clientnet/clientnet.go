// Package clientnet says which network a client address belongs to, for limits that count by
// network.
package clientnet

import "net/netip"

// Source groups client addresses the way they are allocated: an IPv4 address on its own,
// an IPv6 address by its /64 (one host or home network can use any address in it).
func Source(ip string) string {
	return Prefix(ip, 32, 64)
}

// nat64 is the well-known NAT64 prefix: an IPv6-only server behind a NAT64 gateway sees
// IPv4 clients as 64:ff9b::<IPv4 address>.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Prefix is the address's network: the first v4 bits of an IPv4 address, v6 of IPv6.
// IPv4-mapped and NAT64 addresses count as the IPv4 address they carry.
func Prefix(ip string, v4, v6 int) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if nat64.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte(b[12:]))
	}
	bits := v4
	if a.Is6() {
		bits = v6
	}
	if bits >= a.BitLen() {
		return a.String()
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// IsIPv6 reports whether the address is an IPv6 client's own: not an IPv4 one written as IPv6.
func IsIPv6(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Unmap().Is6() && !nat64.Contains(a)
}
