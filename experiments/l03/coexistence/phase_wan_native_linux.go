//go:build linux && (amd64 || arm64)

package coexistence

import (
	"context"
	"fmt"
)

// Only the exact settings used by the closed PPPoE identity reader.
func phaseWANKeyAllowed(key string) bool {
	switch key {
	case "wan0_primary", "wan1_primary", "wan0_proto", "wan1_proto",
		"wan0_ifname", "wan1_ifname", "wan0_gw_ifname", "wan1_gw_ifname",
		"wan0_pppoe_ifname", "wan1_pppoe_ifname", "ipv6_service", "ipv6_ifdev":
		return true
	}
	return false
}

func nativeWANSetting(ctx context.Context, key string) (string, error) {
	if ctx.Err() != nil || !phaseWANKeyAllowed(key) {
		return "", fmt.Errorf("phase_wan:settings_unavailable")
	}
	r := runRead(ctx, "nvram", []string{"get", key})
	if r.code != 0 || r.err != "" || len(r.out) > 128 || ctx.Err() != nil {
		return "", fmt.Errorf("phase_wan:settings_unavailable")
	}
	return r.out, nil
}

// Native identity reader using the already bounded B6 command adapter.
// No CLI entry, policy mutation, or probe admission is connected here.
func nativePhaseWAN(ctx context.Context) (phaseWAN, error) {
	return readPhaseWAN(ctx, nativeWANSetting, inspectWANLink)
}
