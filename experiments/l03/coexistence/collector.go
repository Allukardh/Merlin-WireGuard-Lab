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
	fail := func() (baselineRead, error) { return baselineRead{}, fmt.Errorf("baseline read incomplete or changed") }
	if p == nil || ctx.Err() != nil {
		return fail()
	}
	capture := func() (baselineRead, error) {
		var raws [qBound + 1]string
		for q := qBoot; q <= qMark; q++ {
			if ctx.Err() != nil {
				return fail()
			}
			r := p(ctx, q)
			if r.code != 0 || r.err != "" || r.out == "" || len(r.out) > 256<<10 {
				return fail()
			}
			raws[q] = r.out
		}
		boot := strings.TrimSpace(raws[qBoot])
		idx, e := strconv.ParseUint(strings.TrimSpace(raws[qIndex]), 10, 32)
		if !bootValid(boot) || e != nil || idx == 0 {
			return fail()
		}
		b, ok := baselineSelectors(raws[qRules])
		if !ok || !localNoMatch(raws[qLocal]) || !pilotTableCovers(raws[qTunnel]) {
			return fail()
		}
		b.EarlierLookupReviewed = true
		if CheckLayout(b, Layout{10000, 10001, 10002, 0x40000000}) != nil {
			return fail()
		}
		client, peer := singleKey(raws[qClient]), singleKey(raws[qPeers])
		if client == "" || peer == "" || client == peer || strings.TrimSpace(raws[qMark]) != "off" {
			return fail()
		}
		ep := strings.Fields(raws[qEndpoints])
		if len(ep) != 2 || ep[0] != peer {
			return fail()
		}
		addr, e := netip.ParseAddrPort(ep[1])
		if e != nil || addr.Port() == 0 || !addr.Addr().IsGlobalUnicast() || addr.Addr().Is4In6() || addr.Addr().Zone() != "" {
			return fail()
		}
		allowed := strings.Fields(raws[qAllowed])
		if len(allowed) < 2 || allowed[0] != peer {
			return fail()
		}
		covers := false
		for _, v := range allowed[1:] {
			pr, e := netip.ParsePrefix(v)
			if e != nil || pr != pr.Masked() || pr.Addr().Is4In6() {
				return fail()
			}
			covers = covers || pr.Contains(netip.MustParseAddr(pilotTarget))
		}
		if !covers {
			return fail()
		}
		dev := defaultRouteDevice(raws[qDefault])
		if dev == "" || dev == "lo" || strings.HasPrefix(dev, "wgc") || strings.HasPrefix(dev, "tun") || strings.HasPrefix(dev, "ovpn") {
			return fail()
		}
		ordinary := readLookup(p(ctx, qOrdinary), 0, dev)
		base := readLookup(p(ctx, qBase), 0x40000000, dev)
		variant := readLookup(p(ctx, qVariant), 0x40000001, dev)
		bound := readLookup(p(ctx, qBound), 0x40000000, dev)
		if ctx.Err() != nil || ordinary.outcome != routeWAN || base.outcome != routeWAN || variant.outcome != routeWAN || ordinary.source != base.source || ordinary.source != variant.source {
			return fail()
		}
		// Preserve exact raw bytes in memory; a changing RA expiry may make
		// the pair incomplete rather than falsely stable. Never print digest.
		h := sha256.New()
		for q := qBoot; q <= qMark; q++ {
			fmt.Fprintf(h, "%d:%d:", q, len(raws[q]))
			h.Write([]byte(raws[q]))
		}
		fmt.Fprintf(h, "%s:%s:%d", ordinary.device, ordinary.source, bound.outcome)
		var digest [32]byte
		copy(digest[:], h.Sum(nil))
		return baselineRead{digest, uint32(idx), ordinary.outcome, base.outcome, variant.outcome, bound.outcome}, nil
	}
	a, e := capture()
	if e != nil {
		return fail()
	}
	b, e := capture()
	if e != nil || a != b || ctx.Err() != nil {
		return fail()
	}
	return a, nil
}
