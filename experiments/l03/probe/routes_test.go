package main

import (
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
)

func TestEndpointAddress(t *testing.T) {
	k := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, c := range []struct {
		value string
		ok    bool
	}{{"192.0.2.9:51820", true}, {"[2001:db8::9]:51820", true}, {"vpn.example:51820", false}, {"(none)", false}, {"192.0.2.9:0", false}, {"[fe80::1%eth0]:51820", false}, {"[::ffff:192.0.2.9]:51820", false}, {"127.0.0.1:51820", false}, {"192.0.2.9:51820\n" + k + " 192.0.2.8:51820", false}} {
		_, ok := endpointAddress(k + "\t" + c.value)
		if ok != c.ok {
			t.Errorf("endpoint fixture %q: %t", c.value, ok)
		}
	}
}
func TestDefaultDevice(t *testing.T) {
	for _, c := range []struct {
		s, want string
		ok      bool
	}{{"default via 192.0.2.1 dev ppp0", "ppp0", true}, {"default dev eth0", "eth0", true}, {"default dev eth0\ndefault dev eth1", "", true}, {"default nexthop via 192.0.2.1 dev eth0", "", true}, {"default\n nexthop dev eth0", "", true}, {"default dev eth0", "", false}, {"", "", true}} {
		if got := defaultDevice(c.s, c.ok); got != c.want {
			t.Errorf("default %q: %q", c.s, got)
		}
	}
}
func TestLookupRelation(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.9")
	for _, c := range []struct {
		s, d, want string
		ok         bool
	}{{"192.0.2.9 via 192.0.2.1 dev ppp0 src 192.0.2.2\n    cache", "ppp0", "main-default-match", true}, {"192.0.2.9 dev wgc2", "wgc2", "vpn-device", true}, {"192.0.2.9 dev eth0", "", "default-unknown", true}, {"192.0.2.9 dev eth0", "ppp0", "other-device", true}, {"192.0.2.9 dev lo", "lo", "loopback", true}, {"unreachable 192.0.2.9", "eth0", "unknown", true}, {"192.0.2.8 dev eth0", "eth0", "unknown", true}, {"192.0.2.9 dev eth0 dev eth1", "eth0", "unknown", true}, {"192.0.2.9 dev eth0", "eth0", "unknown", false}} {
		if got := lookupRelation(c.s, c.ok, a, c.d); got != c.want {
			t.Errorf("relation %q: %q", c.s, got)
		}
	}
}
func TestParseMark(t *testing.T) {
	for _, c := range []struct {
		s  string
		ok bool
		n  uint32
	}{{"off", true, 0}, {"0x123", true, 291}, {"0xffffffff", true, 4294967295}, {"0x100000000", false, 0}, {"1;id", false, 0}, {"", false, 0}} {
		n, ok := parseMark(c.s, true)
		if ok != c.ok || ok && n != c.n {
			t.Errorf("mark %q", c.s)
		}
	}
}
func TestEndpointLookupIsolation(t *testing.T) {
	k := base64.StdEncoding.EncodeToString(make([]byte, 32))
	var calls []string
	read := func(n string, args ...string) (string, bool) {
		s := n + " " + strings.Join(args, " ")
		calls = append(calls, s)
		switch s {
		case "wg show wgc5 endpoints":
			return k + " [2001:db8::9]:51820", true
		case "wg show wgc5 fwmark":
			return "0x2", true
		case "ip -6 route get 2001:db8::9":
			return "2001:db8::9 dev ppp0", true
		case "ip -6 route get 2001:db8::9 mark 0x2":
			return "2001:db8::9 dev wgc2", true
		}
		t.Fatalf("unexpected command %q", s)
		return "", false
	}
	got := lookupEndpoint(read, "wgc5", map[string]string{"-6": "ppp0"})
	if got != "endpoint_family=-6 unmarked=main-default-match marked=vpn-device" || len(calls) != 4 {
		t.Fatal(got, calls)
	}
	if strings.Contains(got, "2001:") || strings.Contains(got, "ppp0") || strings.Contains(got, k) {
		t.Fatal("raw detail leaked")
	}
	if lookupEndpoint(read, "wgc5;id", nil) != "invalid-slot" || len(calls) != 4 {
		t.Fatal("invalid slot executed")
	}
	calls = nil
	fail := func(n string, args ...string) (string, bool) { calls = append(calls, n); return "", false }
	if got := lookupEndpoint(fail, "wgc5", nil); got != "endpoint=unknown unmarked=unknown marked=unknown" || len(calls) != 1 {
		t.Fatal(got, calls)
	}
}
