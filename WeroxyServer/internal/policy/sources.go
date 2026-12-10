package policy

import (
	"errors"
	"net"
	"net/netip"
	"strings"
)

// SourceList restricts one forward to the listed TCP peer addresses.
// An empty list permits all sources, subject to the other admission rules.
type SourceList []netip.Prefix

func ParseSources(entries []string) (SourceList, error) {
	if len(entries) > 256 {
		return nil, errors.New("too many source addresses")
	}
	out := make(SourceList, 0, len(entries))
	seen := make(map[netip.Prefix]bool, len(entries))
	for _, entry := range entries {
		raw := strings.TrimSpace(entry)
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			ip, err := netip.ParseAddr(raw)
			if err != nil || ip.Zone() != "" {
				return nil, errors.New("invalid source address")
			}
			ip = ip.Unmap()
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		p = p.Masked()
		if !seen[p] {
			out = append(out, p)
			seen[p] = true
		}
	}
	return out, nil
}

func (sources SourceList) Entries() []string {
	out := make([]string, 0, len(sources))
	for _, p := range sources {
		if p.Bits() == p.Addr().BitLen() {
			out = append(out, p.Addr().String())
		} else {
			out = append(out, p.String())
		}
	}
	return out
}

func (sources SourceList) Allows(ip net.IP) bool {
	if len(sources) == 0 {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range sources {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
