//go:build linux && (amd64 || arm64)

package coexistence

import (
	"context"
	"strings"
	"testing"
)

func TestBoundEvidenceSharedCapture(t *testing.T) {
	ctx := context.Background()
	for _, outer6 := range []bool{false, true} {
		var ref policyBaselineEvidence
		var base policyObservation
		for i, phase := range []RPDBPhase{RPDBAbsent, RPDBBaseGuard, RPDBGuardPair, RPDBLookup, RPDBGuardPair, RPDBBaseGuard, RPDBAbsent} {
			read := policyScopeFixture(phase, outer6)
			count := 0
			a, b, e := observeBoundEvidence(ctx, func(ctx context.Context, q readQuery) routeResult {
				count++
				return read(ctx, q)
			}, envOuter, envWAN)
			if e != nil || b.invariant == ([32]byte{}) || b.invariant == a.structural {
				t.Fatal("missing separate evidence", e)
			}
			legacyCount := 0
			legacy, e := observeScopedPhase(ctx, func(ctx context.Context, q readQuery) routeResult {
				legacyCount++
				return read(ctx, q)
			}, envOuter, envWAN)
			if e != nil || legacy != a || count != legacyCount || count == 0 {
				t.Fatal("duplicated capture or changed diagnostic", count, legacyCount, e)
			}
			if i == 0 {
				ref, e = newPolicyBaselineEvidence(a)
				if e != nil {
					t.Fatal(e)
				}
				base = b
			}
			if !b.matches(base, phase) || ref.compare(a, phase) != nil {
				t.Fatal("contrast", outer6, phase)
			}
		}
	}
}

func TestBoundEvidenceSeparatesRPDBFromInvariant(t *testing.T) {
	ctx := context.Background()
	read := policyScopeFixture(RPDBAbsent, false)
	base, b, e := observeBoundEvidence(ctx, read, envOuter, envWAN)
	if e != nil {
		t.Fatal(e)
	}
	ref, e := newPolicyBaselineEvidence(base)
	if e != nil {
		t.Fatal(e)
	}
	for _, q := range []readQuery{qRules, qFilter6, qIndex, qAllowed} {
		a, obs, e := observeBoundEvidence(ctx, func(ctx context.Context, k readQuery) routeResult {
			r := read(ctx, k)
			if q == k {
				switch q {
				case qRules:
					r.out = strings.Replace(r.out, "12101:\t", "12101: ", 1)
				case qFilter6:
					r.out += "-A OUTPUT -j DROP\n"
				case qIndex:
					r.out = "6\n"
				case qAllowed:
					r.out = strings.Replace(r.out, "0.0.0.0/0 ::/0", "::/0", 1)
				}
			}
			return r
		}, envOuter, envWAN)
		if e != nil || a.structural == base.structural || (obs.invariant == b.invariant) != (q == qRules) || obs.matches(b, RPDBAbsent) || ref.compare(a, RPDBAbsent) == nil {
			t.Fatal("drift domain", q, e)
		}
	}
}

// Real collector with synthetic inputs and effect state; never a native writer.
type collectedBoundFixture struct{ boundDriverFixture }

func (p *collectedBoundFixture) observeBound(ctx context.Context) (scopedPhaseRead, policyObservation, error) {
	return observeBoundEvidence(ctx, policyScopeFixture(p.phase, p.outer6), envOuter, envWAN)
}

func TestCollectedBoundDriverPersistence(t *testing.T) {
	ctx := context.Background()
	for point := beforeTempSync; point <= afterDirectorySync; point++ {
		for w := 1; w <= 13; w++ {
			dir := driverDir(t)
			p := &collectedBoundFixture{boundDriverFixture{fakePolicyPort: fakePolicyPort{allow: true}, outer6: w%2 == 0}}
			if e := withPolicyJournal(dir, func(j *policyJournal) error { j.fault = injectWrite(point, w); return runBoundPolicyOnly(ctx, j, p) }); e == nil || len(p.effects) != (w-1)/2 {
				t.Fatal("effect beyond durable intent", point, w, e, p.effects)
			}
			old := boundLoad(t, dir)
			n := len(p.calls)
			e := withPolicyJournal(dir, func(j *policyJournal) error { return recoverBoundPolicyOnly(ctx, j, p) })
			hold := point < afterRename && (w == 1 || w == 3 || w == 5 || w == 7)
			got := boundLoad(t, dir)
			if hold {
				if e == nil || len(p.calls) != n || (old == nil) != (got == nil) || old != nil && *old != *got {
					t.Fatal("adopted uncertain state", point, w, e)
				}
				continue
			}
			if e != nil || p.phase != RPDBAbsent || got == nil || old == nil || got.ref != old.ref {
				t.Fatal("recovery", point, w, e)
			}
			for _, op := range p.calls[n:] {
				if op < removePilotLookup {
					t.Fatal("replayed add")
				}
			}
		}
	}
}

func TestNativeBoundEvidenceCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, e := nativeBoundEvidence(ctx); e == nil {
		t.Fatal("cancelled read")
	}
}
