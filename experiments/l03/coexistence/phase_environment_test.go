package coexistence

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

const envNative = "0:\tfrom all lookup local\n12101:\tfrom all fwmark 0x10000/0xf0000 lookup wgc1\n32766:\tfrom all lookup main\n"

func envFixture(phase RPDBPhase, v6 bool) readPort {
	key := func(c string) string { return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(c, 32))) }
	client, peer := key("a"), key("b")
	keys, marks := "", ""
	for i := 1; i <= 5; i++ {
		k := key(string(rune('c' + i)))
		if i == 5 {
			k = client
		}
		keys += fmt.Sprintf("wgc%d\t%s\n", i, k)
		marks += fmt.Sprintf("wgc%d\toff\n", i)
	}
	ep := "192.0.2.1:51820"
	if v6 {
		ep = "[2001:db8:2::1]:51820"
	}
	rules := envNative
	rows := ""
	wan := routeResult{0, pilotTarget + " via fe80::1 dev ppp7 proto ra src 2001:db8::9 metric 1024 pref medium\n", ""}
	wg := routeResult{0, pilotTarget + " dev wgc5 src 2001:db8:1::2 metric 1024 pref medium\n", ""}
	block := routeResult{2, "", "RTNETLINK answers: Permission denied\n"}
	base, variant, bound := wan, wan, routeResult{2, "", "RTNETLINK answers: Network is unreachable\n"}
	switch phase {
	case RPDBBaseGuard:
		rows = pilotRows[10001] + "\n"
		base, bound = block, block
	case RPDBGuardPair:
		rows = pilotRows[10001] + "\n" + pilotRows[10002] + "\n"
		base, variant, bound = block, block, block
	case RPDBLookup:
		rows = pilotRows[10000] + "\n" + pilotRows[10001] + "\n" + pilotRows[10002] + "\n"
		base, variant, bound = wg, block, wg
	}
	rules = strings.Replace(rules, "12101:", rows+"12101:", 1)
	m := map[readQuery]string{qBoot: "12345678-1234-1234-1234-123456789abc\n", qIndex: "5\n", qRules: rules, qLocal: "local ::1 dev lo proto kernel metric 0 pref medium\n", qTunnel: "2000::/3 dev wgc5 metric 1024 pref medium\n", qDefault: "default via fe80::1 dev ppp7 proto ra metric 1024 expires 900sec pref medium\n", qDefault4: "default via 192.0.2.254 dev ppp7\n", qClient: client + "\n", qPeers: peer + "\n", qEndpoints: peer + "\t" + ep + "\n", qAllowed: peer + "\t0.0.0.0/0 ::/0\n", qMark: "off\n", qSlotKeys: keys, qSlotMarks: marks, qAddresses: "192.0.2.2/32\n2001:db8:1::2/128\n", qDirector: "<1>fixture>192.0.2.3>>WGC1", qTables4: "filter\nnat\nmangle\nraw\n", qTables6: "filter\nnat\nmangle\nraw\n", qRules4: "0: from all lookup local\n32766: from all lookup main\n"}
	return func(_ context.Context, q readQuery) routeResult {
		switch q {
		case qOrdinary:
			return wan
		case qBase:
			return base
		case qVariant:
			return variant
		case qBound:
			return bound
		}
		switch firewallQueryTable(q) {
		case "filter":
			return routeResult{0, "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n", ""}
		case "nat":
			return routeResult{0, "-P PREROUTING ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n", ""}
		case "mangle":
			return routeResult{0, "-P PREROUTING ACCEPT\n-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n", ""}
		case "raw":
			return routeResult{0, "-P PREROUTING ACCEPT\n-P OUTPUT ACCEPT\n", ""}
		}
		if raw, ok := m[q]; ok {
			return routeResult{0, raw, ""}
		}
		return routeResult{code: -1}
	}
}

func envWAN(_ context.Context) (phaseWAN, error) {
	return phaseWAN{"0", "ppp7", "eth9", wanLink{17, "198.51.100.2/32\n2001:db8::9/64\nfe80::2/64\n"}}, nil
}
func envOuter(_ context.Context, addr netip.Addr) routeResult {
	if addr.Is4() {
		return routeResult{0, addr.String() + " via 192.0.2.254 dev ppp7 src 198.51.100.2\n    cache\n", ""}
	}
	return routeResult{0, addr.String() + " via fe80::1 dev ppp7 src 2001:db8::9 metric 1024 pref medium\n", ""}
}

func TestPhaseEnvironmentCycle(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		var baseline [32]byte
		for i, phase := range []RPDBPhase{RPDBAbsent, RPDBBaseGuard, RPDBGuardPair, RPDBLookup, RPDBGuardPair, RPDBBaseGuard, RPDBAbsent} {
			o, e := observePhaseEnvironment(context.Background(), envFixture(phase, v6), envOuter, envWAN)
			if e != nil || o.routes.phase != phase || o.structural == ([32]byte{}) || o.routes.projected != envNative {
				t.Fatal(v6, phase, e)
			}
			if i == 0 {
				baseline = o.structural
			} else if baseline != o.structural {
				t.Fatal("phase changes affected structural digest", v6, phase)
			}
		}
	}
}

func TestPhaseEnvironmentRejectsIdentityMismatch(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		for _, alter := range []func(string) string{
			func(s string) string { return strings.Replace(s, "dev ppp7", "dev ppp8", 1) },
			func(s string) string {
				s = strings.Replace(s, "src 198.51.100.2", "src 198.51.100.3", 1)
				return strings.Replace(s, "src 2001:db8::9", "src 2001:db8::8", 1)
			},
		} {
			_, e := observePhaseEnvironment(context.Background(), envFixture(RPDBLookup, v6), func(ctx context.Context, a netip.Addr) routeResult {
				r := envOuter(ctx, a)
				r.out = alter(r.out)
				return r
			}, envWAN)
			if e == nil {
				t.Fatal("outer mismatch")
			}
		}
	}
	for _, q := range []readQuery{qAllowed, qDefault, qIndex, qFilter6, qSlotKeys, qDirector} {
		p := envFixture(RPDBLookup, false)
		_, e := observePhaseEnvironment(context.Background(), func(ctx context.Context, k readQuery) routeResult {
			r := p(ctx, k)
			if q == k {
				r.out = "malformed\n"
			}
			return r
		}, envOuter, envWAN)
		if e == nil {
			t.Fatal("invalid query", q)
		}
	}
}

func TestPhaseEnvironmentRejectsDrift(t *testing.T) {
	for _, tc := range []struct {
		q    readQuery
		edit func(string) string
	}{
		{qRules, func(s string) string { return s + "32767: from all lookup foreign\n" }},
		{qBoot, func(s string) string { return strings.Replace(s, "12345678", "22345678", 1) }},
		{qIndex, func(string) string { return "6\n" }},
		{qFilter6, func(s string) string { return s + "-A OUTPUT -j DROP\n" }},
		{qRules4, func(s string) string { return s + "32767: from all lookup default\n" }},
		{qDirector, func(s string) string { return s + "<0>fixture>192.0.2.4>>WGC2" }},
		{qAllowed, func(s string) string { return strings.Replace(s, "::/0", "2000::/3", 1) }},
		{qDefault, func(s string) string { return strings.Replace(s, "fe80::1", "fe80::3", 1) }},
		{qBase, func(s string) string { return strings.Replace(s, "pref medium", "mark 0x40000000 pref medium", 1) }},
	} {
		p := envFixture(RPDBLookup, false)
		n := 0
		_, e := observePhaseEnvironment(context.Background(), func(ctx context.Context, q readQuery) routeResult {
			r := p(ctx, q)
			if n == 2 && q == tc.q {
				r.out = tc.edit(r.out)
			}
			return r
		}, envOuter, func(ctx context.Context) (phaseWAN, error) { n++; return envWAN(ctx) })
		if e == nil {
			t.Fatal("drift", tc.q)
		}
	}
	p := envFixture(RPDBLookup, false)
	n := 0
	_, e := observePhaseEnvironment(context.Background(), func(ctx context.Context, q readQuery) routeResult {
		r := p(ctx, q)
		if q == qRules {
			n++
			if n == 2 {
				r.out = envNative
			}
		}
		return r
	}, envOuter, envWAN)
	if e == nil {
		t.Fatal("RPDB changed within capture")
	}
}

func TestPhaseEnvironmentRAAndCancelled(t *testing.T) {
	p := envFixture(RPDBAbsent, true)
	n := 900
	_, e := observePhaseEnvironment(context.Background(), func(ctx context.Context, q readQuery) routeResult {
		r := p(ctx, q)
		if q == qDefault {
			n--
			r.out = strings.Replace(r.out, "900sec", fmt.Sprintf("%dsec", n), 1)
		}
		return r
	}, envOuter, envWAN)
	if e != nil {
		t.Fatal("RA countdown", e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := nativePhaseEnvironment(ctx); e == nil {
		t.Fatal("cancelled native observer")
	}
}

func TestPhaseEnvironmentRejectsAmbiguousReadback(t *testing.T) {
	p := envFixture(RPDBAbsent, false)
	for _, alter := range []func(routeResult) routeResult{
		func(r routeResult) routeResult {
			r.out = strings.Replace(r.out, "pref medium", "mark 0x40000000 pref medium", 1)
			r.out = strings.Replace(r.out, "fe80::1", "fe80::3", 1)
			return r
		},
		func(r routeResult) routeResult { return routeResult{code: -1} },
	} {
		_, e := observePhaseEnvironment(context.Background(), func(ctx context.Context, q readQuery) routeResult {
			r := p(ctx, q)
			if q == qBase {
				return alter(r)
			}
			return r
		}, envOuter, envWAN)
		if e == nil {
			t.Fatal("marked WAN divergence")
		}
	}
	_, e := observePhaseEnvironment(context.Background(), func(ctx context.Context, q readQuery) routeResult {
		if q == qBound {
			return routeResult{code: -1}
		}
		return p(ctx, q)
	}, envOuter, envWAN)
	if e == nil || e.Error() != "phase_environment:bound_read_incomplete" {
		t.Fatal("generic bound error", e)
	}
}

func TestPhaseEnvironmentStructuralScope(t *testing.T) {
	ctx := context.Background()
	base, e := observePhaseEnvironment(ctx, envFixture(RPDBAbsent, false), envOuter, envWAN)
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		q    readQuery
		edit func(string) string
	}{
		{qRules4, func(s string) string { return s + "32767: from all lookup default\n" }},
		{qFilter6, func(s string) string { return s + "-A OUTPUT -j DROP\n" }},
		{qDirector, func(s string) string { return s + "<0>fixture>192.0.2.4>>WGC2" }},
		{qAllowed, func(s string) string { return strings.Replace(s, "::/0", "2000::/3", 1) }},
		{qDefault, func(s string) string { return strings.Replace(s, "fe80::1", "fe80::3", 1) }},
		{qEndpoints, func(s string) string { return strings.Replace(s, "192.0.2.1:51820", "192.0.2.3:51820", 1) }},
	} {
		p := envFixture(RPDBLookup, false)
		got, e := observePhaseEnvironment(ctx, func(ctx context.Context, q readQuery) routeResult {
			r := p(ctx, q)
			if q == tc.q {
				r.out = tc.edit(r.out)
			}
			return r
		}, envOuter, envWAN)
		if e != nil || got.structural == base.structural {
			t.Fatal("stable change not distinguished", tc.q, e)
		}
	}
	got, e := observePhaseEnvironment(ctx, envFixture(RPDBLookup, false), envOuter, func(ctx context.Context) (phaseWAN, error) {
		w, e := envWAN(ctx)
		w.link.index++
		return w, e
	})
	if e != nil || got.structural == base.structural {
		t.Fatal("WAN identity not distinguished", e)
	}
}
