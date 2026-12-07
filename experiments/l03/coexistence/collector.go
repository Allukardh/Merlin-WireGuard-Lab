package coexistence

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Fixed read-only queries. No caller can supply native command arguments.
type readQuery uint8

const (
	qBoot readQuery = iota + 1
	qIndex
	qRules
	qLocal
	qTunnel
	qDefault
	qClient
	qPeers
	qEndpoints
	qAllowed
	qMark
	qOrdinary
	qBase
	qVariant
	qBound
)

type readPort func(context.Context, readQuery) routeResult

// This intermediate evidence is NOT the B5 invariant or a mutation receipt.
// Full firewall, other slots, Director, and outer route evidence still need
// integration. The selected default device is not proof of physical WAN.
type baselineRead struct {
	digest                         [32]byte
	index                          uint32
	ordinary, base, variant, bound routeOutcome
}

func singleKey(s string) string {
	s = strings.TrimSpace(s)
	b, e := base64.StdEncoding.DecodeString(s)
	if e != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != s || s == strings.Repeat("A", 43)+"=" {
		return ""
	}
	return s
}
func bootValid(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}
func defaultRouteDevice(raw string) string {
	f := strings.Fields(raw)
	if len(f) < 3 || f[0] != "default" || strings.Contains(strings.TrimSpace(raw), "\n") {
		return ""
	}
	d := ""
	for i := 1; i < len(f); i++ {
		if f[i] == "nexthop" {
			return ""
		}
		if f[i] == "dev" {
			if d != "" || i+1 >= len(f) || !label(f[i+1], 15) {
				return ""
			}
			d = f[i+1]
		}
	}
	return d
}
func readBaseline(ctx context.Context, p readPort) (baselineRead, error) {
	fail := func(check string) (baselineRead, error) { return baselineRead{}, fmt.Errorf("baseline:%s", check) }
	if p == nil || ctx.Err() != nil {
		return fail("reader")
	}
	capture := func() (baselineRead, error) {
		var raws [qBound + 1]string
		for q := qBoot; q <= qMark; q++ {
			if ctx.Err() != nil {
				return fail("deadline")
			}
			r := p(ctx, q)
			if r.code != 0 || r.err != "" || r.out == "" || len(r.out) > 256<<10 {
				return fail("read_" + queryName(q))
			}
			raws[q] = r.out
		}
		boot := strings.TrimSpace(raws[qBoot])
		idx, e := strconv.ParseUint(strings.TrimSpace(raws[qIndex]), 10, 32)
		if !bootValid(boot) || e != nil || idx == 0 {
			return fail("boot_or_index")
		}
		b, ok := baselineSelectors(raws[qRules])
		if !ok {
			return fail("rpdb6_shape")
		}
		if !localNoMatch(raws[qLocal]) {
			return fail("local6_table")
		}
		if !pilotTableCovers(raws[qTunnel]) {
			return fail("wgc5_table6")
		}
		b.EarlierLookupReviewed = true
		if CheckLayout(b, Layout{10000, 10001, 10002, 0x40000000}) != nil {
			return fail("layout")
		}
		client, peer := singleKey(raws[qClient]), singleKey(raws[qPeers])
		if client == "" || peer == "" || client == peer || strings.TrimSpace(raws[qMark]) != "off" {
			return fail("client_peer_mark")
		}
		ep := strings.Fields(raws[qEndpoints])
		if len(ep) != 2 || ep[0] != peer {
			return fail("endpoint_peer")
		}
		addr, e := netip.ParseAddrPort(ep[1])
		if e != nil || addr.Port() == 0 || !addr.Addr().IsGlobalUnicast() || addr.Addr().Is4In6() || addr.Addr().Zone() != "" {
			return fail("endpoint_address")
		}
		allowed := strings.Fields(raws[qAllowed])
		if len(allowed) < 2 || allowed[0] != peer {
			return fail("allowed_peer")
		}
		covers := false
		for _, v := range allowed[1:] {
			pr, e := netip.ParsePrefix(v)
			if e != nil || pr != pr.Masked() || pr.Addr().Is4In6() {
				return fail("allowed_prefix")
			}
			covers = covers || pr.Contains(netip.MustParseAddr(pilotTarget))
		}
		if !covers {
			return fail("allowed_coverage")
		}
		dev := defaultRouteDevice(raws[qDefault])
		if dev == "" || dev == "lo" || strings.HasPrefix(dev, "wgc") || strings.HasPrefix(dev, "tun") || strings.HasPrefix(dev, "ovpn") {
			return fail("default6")
		}
		ordinaryRaw := p(ctx, qOrdinary)
		ordinary := readLookup(ordinaryRaw, 0, dev)
		base := readBaselineMarkedLookup(p(ctx, qBase), ordinaryRaw, 0x40000000, dev)
		variant := readBaselineMarkedLookup(p(ctx, qVariant), ordinaryRaw, 0x40000001, dev)
		bound := readLookup(p(ctx, qBound), 0x40000000, dev)
		if ctx.Err() != nil {
			return fail("deadline")
		}
		if ordinary.outcome != routeWAN {
			return fail("ordinary_lookup6")
		}
		if base.outcome != routeWAN {
			return fail("base_lookup6")
		}
		if variant.outcome != routeWAN {
			return fail("variant_lookup6")
		}
		if ordinary.source != base.source || ordinary.source != variant.source {
			return fail("source_drift")
		}
		// Preserve exact raw bytes in memory; a changing RA expiry may make
		// the pair incomplete rather than falsely stable. Never print digest.
		h := sha256.New()
		for q := qBoot; q <= qMark; q++ {
			fmt.Fprintf(h, "%d:%d:", q, len(raws[q]))
			h.Write([]byte(raws[q]))
		}
		fmt.Fprintf(h, "%s:%s:%d:%t:%t", ordinary.device, ordinary.source, bound.outcome, base.markReported, variant.markReported)
		var digest [32]byte
		copy(digest[:], h.Sum(nil))
		return baselineRead{digest, uint32(idx), ordinary.outcome, base.outcome, variant.outcome, bound.outcome}, nil
	}
	a, e := capture()
	if e != nil {
		return baselineRead{}, e
	}
	b, e := capture()
	if e != nil {
		return baselineRead{}, e
	}
	if a != b || ctx.Err() != nil {
		return fail("snapshot_drift")
	}
	return a, nil
}
