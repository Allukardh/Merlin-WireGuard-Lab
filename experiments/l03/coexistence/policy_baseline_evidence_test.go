package coexistence

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func scopedFixture(t *testing.T, phase RPDBPhase, outer6 bool) scopedPhaseRead {
	t.Helper()
	o, e := observeScopedPhase(context.Background(), policyScopeFixture(phase, outer6), envOuter, envWAN)
	if e != nil {
		t.Fatal(e)
	}
	return o
}

func TestPolicyBaselineEvidenceCycle(t *testing.T) {
	for _, outer6 := range []bool{false, true} {
		base := scopedFixture(t, RPDBAbsent, outer6)
		b, e := newPolicyBaselineEvidence(base)
		if e != nil || base.boot != "12345678-1234-1234-1234-123456789abc" || base.index != 5 {
			t.Fatal("baseline identity", e)
		}
		for _, phase := range []RPDBPhase{RPDBBaseGuard, RPDBGuardPair, RPDBLookup, RPDBGuardPair, RPDBBaseGuard, RPDBAbsent} {
			o := scopedFixture(t, phase, outer6)
			if e := b.compare(o, phase); e != nil {
				t.Fatal(outer6, phase, e)
			}
			if phase != RPDBAbsent {
				if _, e := newPolicyBaselineEvidence(o); e == nil {
					t.Fatal("live overlay adopted as baseline")
				}
			}
			if e := b.compare(o, (phase+1)%4); e == nil {
				t.Fatal("wrong expected phase")
			}
		}
	}
}

func TestPolicyScopedPhaseRefusesForeignOutput(t *testing.T) {
	for phase := RPDBAbsent; phase <= RPDBLookup; phase++ {
		for _, q := range []readQuery{qRules4, qNat4, qRaw4, qMangle4, qNat6, qRaw6, qMangle6} {
			p := policyScopeFixture(phase, false)
			_, e := observeScopedPhase(context.Background(), func(ctx context.Context, k readQuery) routeResult {
				r := p(ctx, k)
				if q == k {
					r.out += "-A OUTPUT -j DROP\n"
				}
				return r
			}, envOuter, envWAN)
			if e == nil || e.Error() != "policy_scope:"+queryName(q) {
				t.Fatal(phase, q, e)
			}
		}
	}
}

func TestPolicyBaselineEvidenceStableDrift(t *testing.T) {
	b, e := newPolicyBaselineEvidence(scopedFixture(t, RPDBAbsent, false))
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		q    readQuery
		edit func(string) string
	}{
		{qBoot, func(s string) string { return strings.Replace(s, "12345678", "22345678", 1) }},
		{qIndex, func(string) string { return "6\n" }},
		{qFilter6, func(s string) string { return s + "-A OUTPUT -j DROP\n" }},
		{qEndpoints, func(s string) string { return strings.Replace(s, "192.0.2.1:51820", "192.0.2.3:51820", 1) }},
		{qRules, func(s string) string { return strings.Replace(s, "12101:\t", "12101: ", 1) }},
	} {
		p := policyScopeFixture(RPDBLookup, false)
		o, err := observeScopedPhase(context.Background(), func(ctx context.Context, k readQuery) routeResult {
			r := p(ctx, k)
			if k == tc.q {
				r.out = tc.edit(r.out)
			}
			return r
		}, envOuter, envWAN)
		if err != nil {
			t.Fatal("fixture must be independently stable", tc.q, err)
		}
		if b.compare(o, RPDBLookup) == nil {
			t.Fatal("drift accepted", tc.q)
		}
	}
}

func TestPolicyBaselineEvidenceRestoreContrast(t *testing.T) {
	base := scopedFixture(t, RPDBAbsent, false)
	b, e := newPolicyBaselineEvidence(base)
	if e != nil {
		t.Fatal(e)
	}
	for _, q := range []readQuery{qBase, qVariant, qBound} {
		p := policyScopeFixture(RPDBAbsent, false)
		o, e := observeScopedPhase(context.Background(), func(ctx context.Context, k readQuery) routeResult {
			r := p(ctx, k)
			if k == q {
				if k == qBound {
					r.err = "RTNETLINK answers: Permission denied\n"
				} else {
					mark := uint32(0x40000000)
					if k == qVariant {
						mark++
					}
					r.out = strings.Replace(r.out, "pref medium", fmt.Sprintf("mark 0x%x pref medium", mark), 1)
				}
			}
			return r
		}, envOuter, envWAN)
		if e != nil || o.structural != base.structural {
			t.Fatal("fixture", q, e)
		}
		if e = b.compare(o, RPDBAbsent); e == nil || e.Error() != "policy_baseline:restore_contrast" {
			t.Fatal(q, e)
		}
	}
}

func TestPolicyScopedNativeCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := nativeScopedPhase(ctx); e == nil {
		t.Fatal("cancelled read")
	}
}
