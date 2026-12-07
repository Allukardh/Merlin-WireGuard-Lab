package coexistence

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// B49 nativeProhibit and cycleRouteSource adapted to one IPv6 LAB cell.
// A route result is kernel evidence only. Never turn an arbitrary failure
// into a prohibit result, or equate a selected device with packet delivery.
const pilotTarget = "2606:4700:4700::1111"

type routeResult struct {
	code     int
	out, err string
}

type lookupRead struct {
	outcome      routeOutcome
	device       string
	source       netip.Addr
	markReported bool // explicit token, never inferred from the request
}

func readLookup(r routeResult, mark uint32, defaultDev string) lookupRead {
	return readTargetLookup(r, mark, defaultDev, netip.MustParseAddr(pilotTarget))
}

// readBaselineMarkedLookup is ONLY for the pre-overlay baseline. Merlin's
// observed IPv6 route-get output omits the mark even when requested. Accept
// that presentation only when the successful result is byte-identical to
// the independently queried unmarked route and selects the default device.
// The strict parser remains unchanged for future active-path proof.
func readBaselineMarkedLookup(r, ordinary routeResult, mark uint32, defaultDev string) lookupRead {
	if mark != 0x40000000 && mark != 0x40000001 {
		return lookupRead{}
	}
	if got := readLookup(r, mark, defaultDev); got.outcome != routeUnknown {
		return got
	}
	if r.code != 0 || r.err != "" || r != ordinary {
		return lookupRead{}
	}
	got := readLookup(r, 0, defaultDev)
	if got.outcome != routeWAN || got.markReported {
		return lookupRead{}
	}
	return got // requested mark was not reported; no proof of its effect
}

func readTargetLookup(r routeResult, mark uint32, defaultDev string, target netip.Addr) lookupRead {
	var bad lookupRead
	if !target.IsGlobalUnicast() || target.Is4In6() || target.Zone() != "" {
		return bad
	}
	if r.code == 2 && r.out == "" && strings.TrimSpace(r.err) == "RTNETLINK answers: Permission denied" {
		return lookupRead{outcome: routeProhibited}
	}
	if r.code != 0 || r.err != "" || len(r.out) > 8192 {
		return bad
	}
	rows := strings.Split(strings.TrimSpace(r.out), "\n")
	if len(rows) > 2 || len(rows) == 2 && strings.TrimSpace(rows[1]) != "cache" {
		return bad
	}
	f := strings.Fields(rows[0])
	if len(f) < 5 || f[0] != target.String() {
		return bad
	}
	var result lookupRead
	seen := map[string]bool{}
	for i := 1; i < len(f); i += 2 {
		k := f[i]
		if seen[k] || i+1 >= len(f) {
			return bad
		}
		seen[k] = true
		v := f[i+1]
		switch k {
		case "dev":
			result.device = v
		case "src", "via", "from":
			a, e := netip.ParseAddr(v)
			if e != nil || a.BitLen() != target.BitLen() || a.Is4In6() || a.Zone() != "" {
				return bad
			}
			if k == "src" {
				if !a.IsGlobalUnicast() {
					return bad
				}
				result.source = a
			}
			if k == "from" && !a.IsUnspecified() {
				return bad
			}
		case "mark":
			n, e := strconv.ParseUint(v, 0, 32)
			if e != nil || uint32(n) != mark {
				return bad
			}
			result.markReported = true
		case "metric", "uid", "mtu":
			if _, e := strconv.ParseUint(v, 10, 32); e != nil {
				return bad
			}
		case "proto", "table":
			if !label(v, 64) {
				return bad
			}
		case "pref":
			if v != "low" && v != "medium" && v != "high" {
				return bad
			}
		default:
			return bad
		}
	}
	if !result.source.IsValid() || !label(result.device, 15) || mark != 0 && !seen["mark"] {
		return bad
	}
	switch {
	case result.device == "wgc5":
		result.outcome = routeWGC5
	case label(defaultDev, 15) && result.device == defaultDev && !strings.HasPrefix(defaultDev, "wgc") && defaultDev != "lo":
		result.outcome = routeWAN
	default:
		return bad
	}
	return result
}

func label(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
			return false
		}
	}
	return true
}

// Admit only the observed local/main + MWG6 grammar, with dynamic subset
// of WGC1..4. Foreign shapes are preserved by B4 but not admitted here.
// This verifies structure, not ownership or all firewall mark interactions.
func baselineSelectors(raw string) (Baseline, bool) {
	var b Baseline
	base, phase, e := ProjectRPDB(raw)
	if e != nil || phase != RPDBAbsent || base != raw {
		return b, false
	}
	rows := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	if len(rows) < 2 || strings.Join(strings.Fields(rows[0]), " ") != "0: from all lookup local" || strings.Join(strings.Fields(rows[len(rows)-1]), " ") != "32766: from all lookup main" {
		return b, false
	}
	b.Priorities = []int{0, 32766}
	seen := map[int]bool{}
	for _, line := range rows[1 : len(rows)-1] {
		f := strings.Fields(line)
		if len(f) != 7 || f[1] != "from" || f[2] != "all" || f[3] != "fwmark" || f[5] != "lookup" {
			return Baseline{}, false
		}
		p, e := strconv.Atoi(strings.TrimSuffix(f[0], ":"))
		slot := p - 12100
		if e != nil || slot < 1 || slot > 4 || seen[p] || f[6] != fmt.Sprintf("wgc%d", slot) || f[4] != fmt.Sprintf("0x%x/0xf0000", slot<<16) {
			return Baseline{}, false
		}
		seen[p] = true
		b.Priorities = append(b.Priorities, p)
		b.Marks = append(b.Marks, Selector{uint32(slot) << 16, 0xf0000})
	}
	return b, true // EarlierLookupReviewed stays false until separately proven.
}

// Only local/anycast routes and the exact simple IPv6 prefix grammar are
// accepted. A target match, unknown row, or empty local table is HOLD.
func localNoMatch(raw string) bool {
	target := netip.MustParseAddr(pilotTarget)
	rows := strings.Split(strings.TrimSpace(raw), "\n")
	for _, line := range rows {
		f := strings.Fields(line)
		if len(f) < 4 || (f[0] != "local" && f[0] != "anycast" && f[0] != "multicast" && f[0] != "broadcast") || f[2] != "dev" || !label(f[3], 15) {
			return false
		}
		p, ok := routePrefix(f[1])
		if !ok || p.Contains(target) {
			return false
		}
	}
	return true
}
func routePrefix(s string) (netip.Prefix, bool) {
	p, e := netip.ParsePrefix(s)
	if e != nil {
		a, e := netip.ParseAddr(s)
		if e != nil {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a, 128)
	}
	return p, p.Addr().Is6() && !p.Addr().Is4In6() && p.Addr().Zone() == "" && p == p.Masked()
}

// All observed WGC5 table rows must be simple direct routes to WGC5.
// Extra grammar is not silently discarded. No claim about actual peer.
func pilotTableCovers(raw string) bool {
	target := netip.MustParseAddr(pilotTarget)
	found := false
	seen := map[netip.Prefix]bool{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		f := strings.Fields(line)
		if len(f) != 7 || f[1] != "dev" || f[2] != "wgc5" || f[3] != "metric" || f[5] != "pref" || (f[6] != "medium" && f[6] != "low" && f[6] != "high") {
			return false
		}
		if _, e := strconv.ParseUint(f[4], 10, 32); e != nil {
			return false
		}
		p, ok := routePrefix(f[0])
		if !ok || seen[p] {
			return false
		}
		seen[p] = true
		found = found || p.Contains(target)
	}
	return found
}
