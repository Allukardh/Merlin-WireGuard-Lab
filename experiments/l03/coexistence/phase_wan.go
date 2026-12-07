package coexistence

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// Independent Merlin WAN identity, not inferred from a route lookup.
// Restrict this first adapter to the PPPoE/dhcp6/ppp shape observed in A2a.
// Unknown provider or firmware shapes remain HOLD, not a guessed device.
type wanSettingsRead func(context.Context, string) (string, error)
type wanLinkRead func(context.Context, string) (wanLink, error)

type wanLink struct {
	index int
	addrs string
}

type phaseWAN struct {
	unit, device, physical string
	link                   wanLink
}

func validWANName(s string) bool {
	if len(s) == 0 || len(s) > 15 || s == "lo" {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
			return false
		}
	}
	for _, prefix := range []string{"wgc", "tun", "ovpn", "br"} {
		if strings.HasPrefix(s, prefix) {
			return false
		}
	}
	return true
}

// Read both primary flags; refuse dual/absent primary, partial or unsupported
// settings. No fallback to slot 0, default-route device, or ppp0 by name.
func readPhaseWAN(ctx context.Context, read wanSettingsRead, inspect wanLinkRead) (phaseWAN, error) {
	fail := func(check string) (phaseWAN, error) { return phaseWAN{}, fmt.Errorf("phase_wan:%s", check) }
	if read == nil || inspect == nil || ctx.Err() != nil {
		return fail("reader")
	}
	capture := func() (phaseWAN, error) {
		get := func(key string) string {
			if ctx.Err() != nil {
				return ""
			}
			v, err := read(ctx, key)
			if err != nil || len(v) > 128 || ctx.Err() != nil {
				return ""
			}
			return strings.TrimSuffix(v, "\n")
		}
		a, b := get("wan0_primary"), get("wan1_primary")
		unit := "0"
		if a == "0" && b == "1" {
			unit = "1"
		} else if a != "1" || b != "0" {
			return fail("primary")
		}
		prefix := "wan" + unit + "_"
		proto, physical, gateway, ppp := get(prefix+"proto"), get(prefix+"ifname"), get(prefix+"gw_ifname"), get(prefix+"pppoe_ifname")
		if proto != "pppoe" || get("ipv6_service") != "dhcp6" || get("ipv6_ifdev") != "ppp" {
			return fail("unsupported_transport")
		}
		if !validWANName(physical) || !validWANName(ppp) || ppp == physical || gateway != ppp {
			return fail("interface_identity")
		}
		link, e := inspect(ctx, ppp)
		if e != nil || link.index <= 0 || !validWANAddresses(link.addrs) || ctx.Err() != nil {
			return fail("link")
		}
		return phaseWAN{unit, ppp, physical, link}, nil
	}
	a, e := capture()
	if e != nil {
		return phaseWAN{}, e
	}
	b, e := capture()
	if e != nil {
		return phaseWAN{}, e
	}
	if a != b || ctx.Err() != nil {
		return fail("snapshot_drift")
	}
	return a, nil
}

func validWANAddresses(raw string) bool {
	if len(raw) == 0 || len(raw) > 8192 {
		return false
	}
	seen := map[netip.Addr]bool{}
	v6 := false
	for _, s := range strings.Fields(raw) {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" || seen[p.Addr()] {
			return false
		}
		seen[p.Addr()] = true
		v6 = v6 || p.Addr().Is6() && p.Addr().IsGlobalUnicast()
	}
	return v6
}

// Native kernel interface observation; no route lookup, socket connection,
// shell or mutation. This is a reader for the future phase collector, not
// proof of Internet reachability or stable identity between snapshots.
func inspectWANLink(ctx context.Context, name string) (wanLink, error) {
	fail := fmt.Errorf("phase_wan:link_unavailable")
	if ctx.Err() != nil || !validWANName(name) {
		return wanLink{}, fail
	}
	i, e := net.InterfaceByName(name)
	if e != nil || i.Index <= 0 || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagPointToPoint == 0 {
		return wanLink{}, fail
	}
	addrs, e := i.Addrs()
	if e != nil || len(addrs) == 0 || len(addrs) > 64 || ctx.Err() != nil {
		return wanLink{}, fail
	}
	rows := make([]string, 0, len(addrs))
	for _, a := range addrs {
		rows = append(rows, a.String())
	}
	sort.Strings(rows)
	raw := strings.Join(rows, "\n") + "\n"
	if !validWANAddresses(raw) {
		return wanLink{}, fail
	}
	return wanLink{i.Index, raw}, nil
}
