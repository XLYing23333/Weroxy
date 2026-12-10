package policy

import (
	"net"
	"slices"
	"testing"
)

func TestForwardSources(t *testing.T) {
	sources, err := ParseSources([]string{" 192.0.2.10 ", "::ffff:192.0.2.10/128", "2001:db8:1::9/64", "198.51.100.64/26", "2001:db8::1"})
	if err != nil || !slices.Equal(sources.Entries(), []string{"192.0.2.10", "2001:db8:1::/64", "198.51.100.64/26", "2001:db8::1"}) {
		t.Fatalf("source entries %v, err %v", sources, err)
	}
	for _, ip := range []string{"192.0.2.10", "::ffff:192.0.2.10", "2001:db8:1::ffff", "198.51.100.127", "2001:db8::1"} {
		if !sources.Allows(net.ParseIP(ip)) {
			t.Fatalf("denied %s", ip)
		}
	}
	for _, ip := range []string{"", "192.0.2.11", "2001:db8:2::1", "198.51.100.128", "2001:db8::2"} {
		if sources.Allows(net.ParseIP(ip)) {
			t.Fatalf("admitted %s", ip)
		}
	}
	for _, invalid := range []string{"", "example.com", "127.0.0.1:22", "192.0.2.0/33", "fe80::1%eth0"} {
		if _, err := ParseSources([]string{invalid}); err == nil {
			t.Fatalf("accepted input %q", invalid)
		}
	}
}
