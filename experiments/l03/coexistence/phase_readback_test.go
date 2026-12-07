package coexistence

import (
	"strings"
	"testing"
)

const phaseNative = "0:\tfrom all lookup local\n12101:\tfrom all fwmark 0x10000/0xf0000 lookup wgc1\n12102:\tfrom all fwmark 0x20000/0xf0000 lookup wgc2\n12103:\tfrom all fwmark 0x30000/0xf0000 lookup wgc3\n32766:\tfrom all lookup main\n"

func phaseFixture(p RPDBPhase) phaseRouteInput {
	wan := routeResult{0, pilotTarget + " via fe80::1 dev wan-test proto ra src 2001:db8::9 metric 1024 pref medium\n", ""}
	wg := routeResult{0, pilotTarget + " dev wgc5 src 2001:db8:1::2 metric 1024 pref medium\n", ""}
	blocked := routeResult{2, "", "RTNETLINK answers: Permission denied\n"}
	in := phaseRouteInput{before: phaseNative, local: "local ::1 dev lo proto kernel metric 0 pref medium\n", tunnel: "2000::/3 dev wgc5 metric 1024 pref medium\n", wanDevice: "wan-test", wanAddrs: "2001:db8::9/64\nfe80::2/64\n", wgcAddrs: "192.0.2.2/32\n2001:db8:1::2/128\n", ordinary: wan, base: wan, variant: wan, bound: routeResult{2, "", "RTNETLINK answers: Network is unreachable\n"}}
	rows := ""
	switch p {
	case RPDBBaseGuard:
		rows = pilotRows[10001] + "\n"
		in.base, in.bound = blocked, blocked
	case RPDBGuardPair:
		rows = pilotRows[10001] + "\n" + pilotRows[10002] + "\n"
		in.base, in.variant, in.bound = blocked, blocked, blocked
	case RPDBLookup:
		rows = pilotRows[10000] + "\n" + pilotRows[10001] + "\n" + pilotRows[10002] + "\n"
		in.base, in.variant, in.bound = wg, blocked, wg
	}
	in.before = strings.Replace(phaseNative, "12101:", rows+"12101:", 1)
	in.after = in.before
	return in
}

func TestPhaseRouteContrast(t *testing.T) {
	for _, p := range []RPDBPhase{RPDBAbsent, RPDBBaseGuard, RPDBGuardPair, RPDBLookup, RPDBGuardPair, RPDBBaseGuard, RPDBAbsent} {
		got, e := classifyPhaseRoutes(phaseFixture(p))
		if e != nil || got.phase != p || got.projected != phaseNative || got.base.markReported || got.variant.markReported || got.bound.markReported {
			t.Fatal(p, got.phase, e)
		}
	}
}

func TestPhaseMarkPresentation(t *testing.T) {
	in := phaseFixture(RPDBLookup)
	if readLookup(in.base, 0x40000000, in.wanDevice).outcome != routeUnknown {
		t.Fatal("strict parser changed")
	}
	for _, mark := range []string{"0", "0x40000001", "0x10000"} {
		r := in.base
		r.out = strings.Replace(r.out, "pref medium", "mark "+mark+" pref medium", 1)
		if got := readPhaseRoute(r, 0x40000000, in.wanDevice); got.outcome != routeUnknown {
			t.Fatal("wrong explicit mark", mark)
		}
	}
	in.base.out = strings.Replace(in.base.out, "pref medium", "mark 0x40000000 pref medium", 1)
	got, e := classifyPhaseRoutes(in)
	if e != nil || !got.base.markReported || got.bound.markReported {
		t.Fatal("mark presentation", e)
	}
}

func TestPhaseRejectsContradictoryEvidence(t *testing.T) {
	for _, edit := range []func(*phaseRouteInput){
		func(i *phaseRouteInput) { i.after = phaseNative },
		func(i *phaseRouteInput) { i.local += "local " + pilotTarget + " dev lo\n" },
		func(i *phaseRouteInput) { i.tunnel = "fc00::/7 dev wgc5 metric 1024 pref medium\n" },
		func(i *phaseRouteInput) { i.wanDevice = "wgc1" },
		func(i *phaseRouteInput) { i.wanAddrs = "malformed" },
		func(i *phaseRouteInput) { i.wgcAddrs = "malformed" },
		func(i *phaseRouteInput) { i.wgcAddrs += "2001:db8::9/128\n" },
		func(i *phaseRouteInput) { i.wanAddrs += "2001:db8:1::2/128\n" },
		func(i *phaseRouteInput) {
			i.base.out = strings.Replace(i.base.out, "2001:db8:1::2", "2001:db8:1::3", 1)
		},
		func(i *phaseRouteInput) { i.variant.err = "RTNETLINK answers: Network is unreachable\n" },
		func(i *phaseRouteInput) { i.bound = i.ordinary },
		func(i *phaseRouteInput) { i.base = i.ordinary },
	} {
		in := phaseFixture(RPDBLookup)
		edit(&in)
		if _, e := classifyPhaseRoutes(in); e == nil {
			t.Fatal("contradictory evidence accepted")
		}
	}
	in := phaseFixture(RPDBBaseGuard)
	in.variant.out = strings.Replace(in.variant.out, "fe80::1", "fe80::3", 1)
	if _, e := classifyPhaseRoutes(in); e == nil {
		t.Fatal("unreported mark path drift")
	}
	in = phaseFixture(RPDBAbsent)
	in.bound = in.ordinary
	if _, e := classifyPhaseRoutes(in); e == nil {
		t.Fatal("bound fallback")
	}
}
