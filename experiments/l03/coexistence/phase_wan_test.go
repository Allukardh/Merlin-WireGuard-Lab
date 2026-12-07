package coexistence

import (
	"context"
	"fmt"
	"testing"
)

func wanFixture(unit, name string) map[string]string {
	m := map[string]string{"wan0_primary": "0", "wan1_primary": "0", "ipv6_service": "dhcp6", "ipv6_ifdev": "ppp"}
	p := "wan" + unit + "_"
	m[p+"primary"] = "1"
	m[p+"proto"], m[p+"ifname"], m[p+"gw_ifname"], m[p+"pppoe_ifname"] = "pppoe", "eth9", name, name
	return m
}
func wanReader(m map[string]string) wanSettingsRead {
	return func(_ context.Context, key string) (string, error) {
		v, ok := m[key]
		if !ok {
			return "", fmt.Errorf("missing")
		}
		return v + "\n", nil
	}
}
func wanFixtureLink(_ context.Context, _ string) (wanLink, error) {
	return wanLink{17, "192.0.2.2/32\n2001:db8::9/64\nfe80::2/64\n"}, nil
}
func TestWANPrimaryDynamic(t *testing.T) {
	for _, unit := range []string{"0", "1"} {
		for _, device := range []string{"ppp7", "ppp42"} {
			calls := 0
			o, e := readPhaseWAN(context.Background(), wanReader(wanFixture(unit, device)), func(ctx context.Context, name string) (wanLink, error) {
				calls++
				if name != device {
					t.Fatal("wrong interface", name)
				}
				return wanFixtureLink(ctx, name)
			})
			if e != nil || o.unit != unit || o.device != device || o.link.index != 17 || calls != 2 {
				t.Fatal(unit, device, o, e)
			}
		}
	}
}
func TestWANRejectsUnsupportedOrAmbiguous(t *testing.T) {
	for _, change := range []struct{ key, val string }{
		{"wan0_primary", "0"}, {"wan1_primary", "1"}, {"wan1_primary", ""}, {"wan0_primary", "1\n\n"},
		{"wan0_proto", "dhcp"}, {"ipv6_service", "disabled"}, {"ipv6_ifdev", "eth"},
		{"wan0_gw_ifname", "ppp8"}, {"wan0_ifname", "ppp7"}, {"wan0_ifname", ""},
		{"wan0_pppoe_ifname", "wgc5"}, {"wan0_pppoe_ifname", "../ppp7"},
	} {
		m := wanFixture("0", "ppp7")
		m[change.key] = change.val
		if _, e := readPhaseWAN(context.Background(), wanReader(m), wanFixtureLink); e == nil {
			t.Fatal(change)
		}
	}
	for _, device := range []string{"lo", "wgc5", "tun7", "ovpn1", "br0", "x/ppp7"} {
		if _, e := readPhaseWAN(context.Background(), wanReader(wanFixture("0", device)), wanFixtureLink); e == nil {
			t.Fatal(device)
		}
	}
}
func TestWANRejectsLinkDrift(t *testing.T) {
	for _, bad := range []wanLink{{0, "2001:db8::9/64"}, {18, "2001:db8::9/64"}, {17, "2001:db8::8/64"}, {17, "192.0.2.2/32"}, {17, "2001:db8::9/64\n2001:db8::9/128"}, {17, "malformed"}} {
		n := 0
		_, e := readPhaseWAN(context.Background(), wanReader(wanFixture("0", "ppp7")), func(ctx context.Context, name string) (wanLink, error) {
			n++
			if n == 2 {
				return bad, nil
			}
			return wanFixtureLink(ctx, name)
		})
		if e == nil {
			t.Fatal("drift accepted", bad)
		}
	}
	m := wanFixture("0", "ppp7")
	n := 0
	_, e := readPhaseWAN(context.Background(), func(ctx context.Context, k string) (string, error) {
		if k == "wan0_primary" {
			n++
			if n == 2 {
				m["wan0_gw_ifname"] = "ppp8"
				m["wan0_pppoe_ifname"] = "ppp8"
			}
		}
		return wanReader(m)(ctx, k)
	}, wanFixtureLink)
	if e == nil {
		t.Fatal("device changed")
	}
}
func TestWANNativeRejectsLoopbackAndCancelled(t *testing.T) {
	if _, e := inspectWANLink(context.Background(), "lo"); e == nil {
		t.Fatal("loopback accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := readPhaseWAN(ctx, wanReader(wanFixture("0", "ppp7")), wanFixtureLink); e == nil {
		t.Fatal("cancelled read")
	}
	if _, e := inspectWANLink(ctx, "ppp7"); e == nil {
		t.Fatal("cancelled link")
	}
}
