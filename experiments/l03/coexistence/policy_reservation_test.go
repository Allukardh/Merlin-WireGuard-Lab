//go:build linux && (amd64 || arm64)

package coexistence

import (
	"context"
	"strings"
	"testing"
)

// Source-derived shapes, not a physical listing or proof of mark ownership.
// MWG6 uses PREROUTING LAN MAC marking; Merlin uses OR of bit zero on WGC
// ingress/egress. Neither known producer sets the pilot high bit from zero.
func reservationFixture(phase RPDBPhase, outer6 bool) readPort {
	p := policyScopeFixture(phase, outer6)
	return func(ctx context.Context, q readQuery) routeResult {
		r := p(ctx, q)
		if q == qMangle6 {
			r.out += "-N MWG6MA\n" +
				"-A PREROUTING -j MWG6MA\n" +
				"-A MWG6MA -i br0 -m mac --mac-source 02:00:00:00:00:01 -d 2000::/3 -j MARK --set-xmark 0x10000/0xf0000\n" +
				"-A PREROUTING -i wgc5 -j MARK --set-xmark 0x1/0x1\n" +
				"-A POSTROUTING -o wgc5 -j MARK --set-xmark 0x1/0x1\n"
		}
		return r
	}
}

func TestReservationKnownProducersCoexistAcrossPhases(t *testing.T) {
	ctx := context.Background()
	for _, outer6 := range []bool{false, true} {
		a, b, e := observeBoundEvidence(ctx, reservationFixture(RPDBAbsent, outer6), envOuter, envWAN)
		if e != nil {
			t.Fatal(e)
		}
		ref, e := newPolicyBaselineEvidence(a)
		if e != nil {
			t.Fatal(e)
		}
		for _, phase := range []RPDBPhase{RPDBBaseGuard, RPDBGuardPair, RPDBLookup, RPDBGuardPair, RPDBBaseGuard, RPDBAbsent} {
			cur, obs, e := observeBoundEvidence(ctx, reservationFixture(phase, outer6), envOuter, envWAN)
			if e != nil || !obs.matches(b, phase) || ref.compare(cur, phase) != nil {
				t.Fatal("coexistence contrast", outer6, phase, e)
			}
		}
	}
}

func TestReservationKnownProducerDriftAndCollision(t *testing.T) {
	ctx := context.Background()
	a, b, e := observeBoundEvidence(ctx, reservationFixture(RPDBAbsent, false), envOuter, envWAN)
	if e != nil {
		t.Fatal(e)
	}
	ref, e := newPolicyBaselineEvidence(a)
	if e != nil {
		t.Fatal(e)
	}
	for _, phase := range []RPDBPhase{RPDBAbsent, RPDBBaseGuard, RPDBGuardPair, RPDBLookup} {
		for _, tc := range []struct {
			q          readQuery
			edit       func(string) string
			rejectRead bool
		}{
			{qMangle6, func(s string) string { return strings.Replace(s, "0x10000/0xf0000", "0x20000/0xf0000", 1) }, false},
			{qMangle6, func(s string) string { return strings.Replace(s, "0x1/0x1", "0x40000001/0x40000001", 1) }, false},
			{qMangle6, func(s string) string { return s + "-A OUTPUT -j MWG6MA\n" }, true},
			{qSlotMarks, func(s string) string { return strings.Replace(s, "wgc5\toff", "wgc5\t0x40000000", 1) }, true},
			{qDirector, func(s string) string { return s + "<1>fixture>192.0.2.4>>WGC5" }, true},
			{qRules, func(s string) string { return strings.Replace(s, "0x10000/0xf0000", "0x40000000/0x40000000", 1) }, true},
		} {
			p := reservationFixture(phase, false)
			cur, obs, e := observeBoundEvidence(ctx, func(ctx context.Context, q readQuery) routeResult {
				r := p(ctx, q)
				if q == tc.q {
					r.out = tc.edit(r.out)
				}
				return r
			}, envOuter, envWAN)
			if tc.rejectRead {
				if e == nil {
					t.Fatal("conflicting read accepted", phase, tc.q)
				}
			} else if e != nil || obs.matches(b, phase) || ref.compare(cur, phase) == nil {
				t.Fatal("stable drift escaped contrast", phase, tc.q, e)
			}
		}
	}
}

func TestReservationExplicitMarkScope(t *testing.T) {
	for _, tc := range []struct {
		rule string
		ok   bool
	}{
		{"-A PREROUTING -i wgc5 -j MARK --set-xmark 0x1/0x1", true},
		{"-A PREROUTING -i br0 -j MARK --set-xmark 0x10000/0xf0000", true},
		{"-A POSTROUTING -o wgc5 -j MARK --or-mark 0x1", true},
		{"-A POSTROUTING -j MARK --and-mark 0xfffffffe", true},
		{"-A PREROUTING -j MARK --xor-mark 0x1", true},
		{"-A PREROUTING -j MARK --set-xmark 0x40000000/0x40000000", false},
		{"-A PREROUTING -j MARK --set-xmark 0/0x40000000", false},
		{"-A PREROUTING -j MARK --set-xmark 0x40000000/0x1", false},
		{"-A PREROUTING -j MARK --set-mark 0x1", false},
		{"-A PREROUTING -j MARK --and-mark 0xbfffffff", false},
		{"-A PREROUTING -j MARK --or-mark 0x40000000", false},
		{"-A PREROUTING -j MARK --unknown 0", false},
		{"-A PREROUTING -j CONNMARK --restore-mark", false},
		{"-A PREROUTING -j HMARK", false},
		{"-A PREROUTING -j TPROXY --tproxy-mark 1/1", false},
		{"-A PREROUTING -j NFQUEUE", false},
		{"-A PREROUTING -j SET --map-set test src --map-mark", false},
		{"-A PREROUTING -j SET --add-set test src", true},
		{"-A PREROUTING -m comment --comment \"fake -j MARK --set-mark 1\" -j ACCEPT", true},
	} {
		if got := explicitMarkScope("mangle", firewallFixture("mangle")+tc.rule+"\n"); got != tc.ok {
			t.Fatal(tc.rule, got)
		}
	}
}

func TestReservationRejectsPreexistingWriterWithoutExtraReads(t *testing.T) {
	ctx := context.Background()
	for _, phase := range []RPDBPhase{RPDBAbsent, RPDBBaseGuard, RPDBGuardPair, RPDBLookup} {
		p := reservationFixture(phase, false)
		a, b := 0, 0
		old, e := observeScopedEvidence(ctx, func(ctx context.Context, q readQuery) routeResult { a++; return p(ctx, q) }, envOuter, envWAN)
		if e != nil {
			t.Fatal(e)
		}
		got, e := observeReservationEvidence(ctx, func(ctx context.Context, q readQuery) routeResult { b++; return p(ctx, q) }, envOuter, envWAN)
		if e != nil || got != old || a != b || a == 0 {
			t.Fatal("changed capture", a, b, e)
		}
		for _, q := range []readQuery{qFilter6, qMangle6, qRaw6} {
			_, e := observeReservationEvidence(ctx, func(ctx context.Context, k readQuery) routeResult {
				r := p(ctx, k)
				if k == q {
					chain := "PREROUTING"
					if q == qFilter6 {
						chain = "INPUT"
					}
					r.out += "-A " + chain + " -j MARK --set-xmark 0x40000000/0x40000000\n"
				}
				return r
			}, envOuter, envWAN)
			if e == nil || e.Error() != "policy_reservation:"+queryName(q) {
				t.Fatal("preexisting writer", phase, q, e)
			}
		}
	}
}
