//go:build linux && (amd64 || arm64)

package coexistence

import (
	"context"
	"testing"
)

func TestWANSettingsClosedScope(t *testing.T) {
	for _, u := range []string{"0", "1"} {
		for _, suffix := range []string{"primary", "proto", "ifname", "gw_ifname", "pppoe_ifname"} {
			if !phaseWANKeyAllowed("wan" + u + "_" + suffix) {
				t.Fatal(u, suffix)
			}
		}
	}
	for _, key := range []string{"ipv6_service", "ipv6_ifdev"} {
		if !phaseWANKeyAllowed(key) {
			t.Fatal(key)
		}
	}
	for _, key := range []string{"", "show", "wan0_pppoe_passwd", "wan2_primary", "wan0_primary\n", "wan0_primary;set"} {
		if phaseWANKeyAllowed(key) {
			t.Fatal("unfamiliar key accepted")
		}
		if _, e := nativeWANSetting(context.Background(), key); e == nil {
			t.Fatal("out-of-scope read")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := nativeWANSetting(ctx, "wan0_primary"); e == nil {
		t.Fatal("cancelled setting read")
	}
	if _, e := nativePhaseWAN(ctx); e == nil {
		t.Fatal("cancelled native identity read")
	}
}
