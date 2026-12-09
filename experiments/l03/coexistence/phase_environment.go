package coexistence

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type phaseWANRead func(context.Context) (phaseWAN, error)

// Private diagnostic evidence. The digest projects out only the recognized
// experimental RPDB rows and marked route replies. It is NOT the B5 invariant,
// a durable receipt, or authority to install/remove any rule.
type phaseEnvironmentRead struct {
	structural [32]byte
	boot       string
	index      uint32
	routes     phaseRouteRead
	rawRules   string
	lookups    [4]routeResult
}

func phaseHasAddress(raw string, addr netip.Addr) bool {
	if !validWANAddresses(raw) || !addr.IsGlobalUnicast() {
		return false
	}
	for _, field := range strings.Fields(raw) {
		p, e := netip.ParsePrefix(field)
		if e == nil && p.Addr() == addr {
			return true
		}
	}
	return false
}

func phaseAllowedCovers(raw, peer string) bool {
	f := strings.Fields(raw)
	if len(f) < 2 || f[0] != singleKey(peer) {
		return false
	}
	covered := false
	for _, v := range f[1:] {
		p, e := netip.ParsePrefix(v)
		if e != nil || p != p.Masked() || p.Addr().Is4In6() {
			return false
		}
		covered = covered || p.Contains(netip.MustParseAddr(pilotTarget))
	}
	return covered
}

// The selected WAN route must not differ from the independently queried
// unmarked route except for a validated mark token. The base classifier
// already checks the requested mark when that token is present.
func phaseWithoutMark(raw string) string {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	f := strings.Fields(lines[0])
	out := f[:1]
	for i := 1; i+1 < len(f); i += 2 {
		if f[i] != "mark" {
			out = append(out, f[i], f[i+1])
		}
	}
	lines[0] = strings.Join(out, " ")
	return strings.Join(lines, "\n")
}

// Capture independent inputs, reusing the B6 inventory/outer validators and
// B7b.1 phase classifier. Repeated reads must agree; no cached answer is
// substituted for a new read. Only the recognized live RA expiry is normalized.
// Both comparison domains originate in one validated capture. The B5
// invariant is derived from the non-RPDB6 inputs, not the structural hash.
// Neither domain is a scope grant or a receipt of an effect.
type phaseEvidence struct {
	environment phaseEnvironmentRead
	invariant   [32]byte
}

func capturePhaseEvidence(ctx context.Context, p readPort, outerLookup outerPort, readWAN phaseWANRead) (phaseEvidence, error) {
	fail := func(check string) (phaseEvidence, error) {
		return phaseEvidence{}, fmt.Errorf("phase_environment:%s", check)
	}
	if p == nil || outerLookup == nil || readWAN == nil || ctx.Err() != nil {
		return fail("reader")
	}
	wan, e := readWAN(ctx)
	if e != nil || (wan.unit != "0" && wan.unit != "1") || !validWANName(wan.device) || !validWANName(wan.physical) || wan.device == wan.physical || wan.link.index <= 0 || !validWANAddresses(wan.link.addrs) {
		return fail("wan")
	}
	seen := map[readQuery]routeResult{}
	bad := false
	read := func(ctx context.Context, q readQuery) routeResult {
		r := p(ctx, q)
		if ctx.Err() != nil || len(r.out) > 256<<10 || len(r.err) > 8192 || (q < qOrdinary || q > qBound) && (r.code != 0 || r.err != "" || q != qDirector && strings.TrimSpace(r.out) == "") {
			bad = true
			return routeResult{code: -1}
		}
		stable := r
		if q == qDefault {
			var ok bool
			stable.out, ok = stableRADefault(r.out)
			if !ok {
				bad = true
				return routeResult{code: -1}
			}
		}
		if table := firewallQueryTable(q); table != "" && !completeFirewall(table, r.out) {
			bad = true
			return routeResult{code: -1}
		}
		if old, ok := seen[q]; ok && old != stable {
			bad = true
			return routeResult{code: -1}
		}
		seen[q] = stable
		return r
	}
	boot := read(ctx, qBoot).out
	index := read(ctx, qIndex).out
	before := read(ctx, qRules).out
	idx, err := strconv.ParseUint(strings.TrimSpace(index), 10, 32)
	if !bootValid(strings.TrimSpace(boot)) || err != nil || idx == 0 || idx == uint64(wan.link.index) {
		return fail("boot_or_index")
	}
	inv, e := inventory(ctx, read)
	if e != nil {
		return fail("inventory")
	}
	outer, e := captureOuter(ctx, read, outerLookup)
	if e != nil || outer.device != wan.device || singleKey(outer.client) != inv.client || !phaseHasAddress(wan.link.addrs, outer.source) {
		return fail("outer_identity")
	}
	if !phaseAllowedCovers(read(ctx, qAllowed).out, outer.peer) {
		return fail("allowed_ips")
	}
	if externalDefault(read(ctx, qDefault).out) != wan.device {
		return fail("default6_identity")
	}
	in := phaseRouteInput{before: before, local: read(ctx, qLocal).out, tunnel: read(ctx, qTunnel).out,
		wanDevice: wan.device, wanAddrs: wan.link.addrs, wgcAddrs: read(ctx, qAddresses).out,
		ordinary: read(ctx, qOrdinary), base: read(ctx, qBase), variant: read(ctx, qVariant), bound: read(ctx, qBound)}
	in.after = read(ctx, qRules).out
	if read(ctx, qBoot).out != boot || read(ctx, qIndex).out != index || bad || ctx.Err() != nil {
		return fail("read_drift")
	}
	routes, e := classifyPhaseRoutes(in)
	if e != nil {
		return fail("route_contrast")
	}
	for _, pair := range []struct {
		route lookupRead
		raw   routeResult
	}{{routes.base, in.base}, {routes.variant, in.variant}} {
		if pair.route.outcome == routeWAN && phaseWithoutMark(pair.raw.out) != phaseWithoutMark(in.ordinary.out) {
			return fail("marked_wan_route_drift")
		}
	}
	if routes.phase != RPDBLookup && (in.bound.code != 2 || in.bound.out != "" || (strings.TrimSpace(in.bound.err) != "RTNETLINK answers: Network is unreachable" && strings.TrimSpace(in.bound.err) != "RTNETLINK answers: Permission denied")) {
		return fail("bound_read_incomplete")
	}
	// Preserve the B7c framing and compute a separate B5 invariant over
	// independently observed inputs outside the IPv6 RPDB. The exact RPDB
	// listing is compared separately by B5 and the bound reference.
	h := sha256.New()
	v := sha256.New()
	frame := func(s string) { fmt.Fprintf(h, "%d:", len(s)); h.Write([]byte(s)) }
	invariantFrame := func(s string) { fmt.Fprintf(v, "%d:", len(s)); v.Write([]byte(s)) }
	frame("l03-phase-structural-v1")
	invariantFrame("l03-policy-b5-invariant-v1")
	for _, s := range []string{wan.unit, wan.device, wan.physical, strconv.Itoa(wan.link.index), wan.link.addrs, outer.route} {
		frame(s)
		invariantFrame(s)
	}
	for q := qBoot; q <= qDefault4; q++ {
		r, ok := seen[q]
		if !ok || q >= qBase && q <= qBound {
			continue
		}
		if q == qRules {
			r.out = routes.projected
		}
		for _, field := range []string{strconv.Itoa(int(q)), strconv.Itoa(r.code), r.out, r.err} {
			frame(field)
			if q != qRules {
				invariantFrame(field)
			}
		}
	}
	var digest, invariant [32]byte
	copy(digest[:], h.Sum(nil))
	copy(invariant[:], v.Sum(nil))
	return phaseEvidence{phaseEnvironmentRead{structural: digest, boot: strings.TrimSpace(boot), index: uint32(idx), routes: routes, rawRules: before, lookups: [4]routeResult{in.ordinary, in.base, in.variant, in.bound}}, invariant}, nil
}

// Two full observations, including current phase, must agree. Bounded for
// cooperative readers; equality cannot exclude transient changes or prove
// semantics of the firewall/RPDB4, packet egress or exclusive ownership.
func observePhaseEvidence(ctx context.Context, p readPort, lookup outerPort, wan phaseWANRead) (phaseEvidence, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	a, e := capturePhaseEvidence(ctx, p, lookup, wan)
	if e != nil {
		return phaseEvidence{}, e
	}
	b, e := capturePhaseEvidence(ctx, p, lookup, wan)
	if e != nil {
		return phaseEvidence{}, e
	}
	if a != b || ctx.Err() != nil {
		return phaseEvidence{}, fmt.Errorf("phase_environment:snapshot_drift")
	}
	return a, nil
}

func observePhaseEnvironment(ctx context.Context, p readPort, lookup outerPort, wan phaseWANRead) (phaseEnvironmentRead, error) {
	o, e := observePhaseEvidence(ctx, p, lookup, wan)
	return o.environment, e
}
