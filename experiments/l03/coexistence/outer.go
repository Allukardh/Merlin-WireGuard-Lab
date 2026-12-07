package coexistence

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const qDefault4 readQuery = qRules4 + 1

type outerPort func(context.Context, netip.Addr) routeResult

type outerRead struct {
	endpoint, addresses, defaultRoute, route string
	peer, client                             string
	source                                   netip.Addr
	device                                   string
	family                                   int
}

// A default route is a candidate path, not an independent WAN identity.
func externalDefault(raw string) string {
	d := defaultRouteDevice(raw)
	if d == "lo" || strings.HasPrefix(d, "wgc") || strings.HasPrefix(d, "tun") || strings.HasPrefix(d, "ovpn") {
		return ""
	}
	return d
}

func captureOuter(ctx context.Context, p readPort, lookup outerPort) (outerRead, error) {
	fail := func(check string) (outerRead, error) { return outerRead{}, fmt.Errorf("outer:%s", check) }
	read := func(q readQuery) (string, bool) {
		if ctx.Err() != nil {
			return "", false
		}
		r := p(ctx, q)
		return r.out, ctx.Err() == nil && r.code == 0 && r.err == "" && len(r.out) > 0 && len(r.out) <= 256<<10
	}
	client, ok := read(qClient)
	if !ok || singleKey(client) == "" {
		return fail("client")
	}
	peer, ok := read(qPeers)
	if !ok || singleKey(peer) == "" || singleKey(client) == singleKey(peer) {
		return fail("peer")
	}
	ep, ok := read(qEndpoints)
	f := strings.Fields(ep)
	if !ok || len(f) != 2 || f[0] != singleKey(peer) {
		return fail("endpoint_peer")
	}
	addr, e := netip.ParseAddrPort(f[1])
	if e != nil || addr.Port() == 0 || !addr.Addr().IsGlobalUnicast() || addr.Addr().Is4In6() || addr.Addr().Zone() != "" {
		return fail("endpoint_address")
	}
	mark, ok := read(qMark)
	if !ok || strings.TrimSpace(mark) != "off" {
		return fail("transport_mark")
	}
	addresses, ok := read(qAddresses)
	if !ok || !dualStack(addresses) {
		return fail("addresses")
	}
	q := qDefault
	if addr.Addr().Is4() {
		q = qDefault4
	}
	raw, ok := read(q)
	if !ok {
		return fail("default_read")
	}
	if q == qDefault {
		raw, ok = stableRADefault(raw)
		if !ok {
			return fail("default_ra")
		}
	}
	dev := externalDefault(raw)
	if dev == "" {
		return fail("default_device")
	}
	result := lookup(ctx, addr.Addr())
	r := readTargetLookup(result, 0, dev, addr.Addr())
	if r.outcome != routeWAN || r.device != dev || ctx.Err() != nil {
		return fail("lookup")
	}
	// The encrypted transport must not select the tunnel's internal address.
	for _, v := range strings.Fields(addresses) {
		p, e := netip.ParsePrefix(v)
		if e != nil || p.Addr() == r.source {
			return fail("source")
		}
	}
	// Do not join evidence from a changed endpoint/peer/transport mark.
	for _, v := range []struct {
		q   readQuery
		raw string
	}{{qClient, client}, {qPeers, peer}, {qEndpoints, ep}, {qMark, mark}, {qAddresses, addresses}} {
		got, ok := read(v.q)
		if !ok || got != v.raw {
			return fail("changed_" + queryName(v.q))
		}
	}
	end, ok := read(q)
	if q == qDefault && ok {
		end, ok = stableRADefault(end)
	}
	if !ok || end != raw {
		return fail("default_drift")
	}
	return outerRead{ep, addresses, raw, result.out, peer, client, r.source, dev, addr.Addr().BitLen()}, nil
}

// Bracket the existing audit, cross-check common observations in its own
// reads, and never expose raw values. No full B5 invariant or ownership.
func readFull(ctx context.Context, p readPort, lookup outerPort) error {
	if p == nil || lookup == nil {
		return fmt.Errorf("reader unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	a, e := captureOuter(ctx, p, lookup)
	if e != nil {
		return e
	}
	e = readExtended(ctx, func(ctx context.Context, q readQuery) routeResult {
		r := p(ctx, q)
		if table := firewallQueryTable(q); table != "" && r.code == 0 && !completeFirewall(table, r.out) {
			return routeResult{code: -1}
		}
		expected := ""
		switch q {
		case qClient:
			expected = a.client
		case qPeers:
			expected = a.peer
		case qEndpoints:
			expected = a.endpoint
		case qAddresses:
			expected = a.addresses
		}
		if expected != "" && r.out != expected {
			return routeResult{code: -1}
		}
		if q == qDefault && a.family == 128 && r.code == 0 && r.err == "" {
			s, ok := stableRADefault(r.out)
			if !ok || s != a.defaultRoute {
				return routeResult{code: -1}
			}
		}
		return r
	})
	if e != nil {
		return e
	}
	b, e := captureOuter(ctx, p, lookup)
	if e != nil {
		return e
	}
	if a != b || ctx.Err() != nil {
		return fmt.Errorf("outer:snapshot_drift")
	}
	return nil
}
