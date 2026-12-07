package coexistence

import (
	"fmt"
	"net/netip"
	"strings"
)

// Phase-specific readback is diagnostic, not a B5 observation or ownership
// receipt. The caller must independently identify the WAN interface and
// collect address inventories and RPDB bracketing reads. No native writer.
type phaseRouteInput struct {
	before, after                  string
	local, tunnel                  string
	wanDevice                      string
	wanAddrs, wgcAddrs             string
	ordinary, base, variant, bound routeResult
}

type phaseRouteRead struct {
	phase                          RPDBPhase
	projected                      string
	ordinary, base, variant, bound lookupRead
}

// Missing mark presentation is not a positive mark readback. This distinct
// diagnostic parser does not change readLookup or the B6 baseline parser.
// Future admission must require the full differential sequence; a matching
// single route, even with an explicit mark, is not proof of containment.
func readPhaseRoute(r routeResult, mark uint32, wan string) lookupRead {
	if mark != 0 && mark != 0x40000000 && mark != 0x40000001 {
		return lookupRead{}
	}
	v := readLookup(r, mark, wan)
	if v.outcome != routeUnknown || mark == 0 {
		return v
	}
	v = readLookup(r, 0, wan)
	if v.markReported || (v.outcome != routeWAN && v.outcome != routeWGC5) {
		return lookupRead{}
	}
	return v
}

// Preserve separate address inventories; malformed or ambiguous input never
// becomes evidence of absence from the other interface.
func phaseIPv6Sources(raw string) (map[netip.Addr]bool, bool) {
	if len(raw) > 8192 {
		return nil, false
	}
	seen, sources := map[netip.Addr]bool{}, map[netip.Addr]bool{}
	for _, field := range strings.Fields(raw) {
		p, e := netip.ParsePrefix(field)
		if e != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" || seen[p.Addr()] {
			return nil, false
		}
		seen[p.Addr()] = true
		if p.Addr().Is6() && p.Addr().IsGlobalUnicast() {
			sources[p.Addr()] = true
		}
	}
	return sources, len(sources) > 0
}

func classifyPhaseRoutes(in phaseRouteInput) (phaseRouteRead, error) {
	fail := func(check string) (phaseRouteRead, error) {
		return phaseRouteRead{}, fmt.Errorf("phase_routes:%s", check)
	}
	projected, phase, e := ProjectRPDB(in.before)
	if e != nil || in.after != in.before {
		return fail("rpdb_drift_or_shape")
	}
	b, ok := baselineSelectors(projected)
	if !ok || !localNoMatch(in.local) || !pilotTableCovers(in.tunnel) {
		return fail("route_tables")
	}
	b.EarlierLookupReviewed = true
	if CheckLayout(b, Layout{10000, 10001, 10002, 0x40000000}) != nil {
		return fail("layout")
	}
	wan := in.wanDevice
	if !label(wan, 15) || wan == "lo" || strings.HasPrefix(wan, "wgc") || strings.HasPrefix(wan, "tun") || strings.HasPrefix(wan, "ovpn") {
		return fail("wan_identity")
	}
	o := phaseRouteRead{phase: phase, projected: projected,
		ordinary: readPhaseRoute(in.ordinary, 0, wan),
		base:     readPhaseRoute(in.base, 0x40000000, wan),
		variant:  readPhaseRoute(in.variant, 0x40000001, wan),
		bound:    readPhaseRoute(in.bound, 0x40000000, wan)}
	wanSources, wanOK := phaseIPv6Sources(in.wanAddrs)
	wgcSources, wgcOK := phaseIPv6Sources(in.wgcAddrs)
	if !wanOK || !wgcOK || len(wgcSources) != 1 {
		return fail("address_inventory")
	}
	for a := range wgcSources {
		if wanSources[a] {
			return fail("address_overlap")
		}
	}
	if o.ordinary.outcome != routeWAN || !wanSources[o.ordinary.source] {
		return fail("ordinary_source")
	}
	for _, r := range []struct {
		parsed lookupRead
		raw    routeResult
	}{{o.base, in.base}, {o.variant, in.variant}, {o.bound, in.bound}} {
		if r.parsed.outcome == routeWAN && (r.parsed.source != o.ordinary.source || !r.parsed.markReported && r.raw != in.ordinary) {
			return fail("wan_route_drift")
		}
		if r.parsed.outcome == routeWGC5 && !wgcSources[r.parsed.source] {
			return fail("tunnel_source")
		}
	}
	if phase != RPDBLookup && (o.bound.outcome == routeWAN || o.bound.outcome == routeWGC5) {
		return fail("unexpected_bound_route")
	}
	// Actual outcomes are derived above, never manufactured from RPDB shape.
	// For absent/guard stages the bound result is kept as evidence only.
	// A later full trace must compare unchanged independent invariants.
	switch phase {
	case RPDBAbsent:
		ok = o.base.outcome == routeWAN && o.variant.outcome == routeWAN
	case RPDBBaseGuard:
		ok = o.base.outcome == routeProhibited && o.variant.outcome == routeWAN
	case RPDBGuardPair:
		ok = o.base.outcome == routeProhibited && o.variant.outcome == routeProhibited
	case RPDBLookup:
		ok = o.base.outcome == routeWGC5 && o.variant.outcome == routeProhibited && o.bound.outcome == routeWGC5 && o.base.source == o.bound.source
	default:
		ok = false
	}
	if !ok {
		return fail("route_contrast")
	}
	return o, nil
}
