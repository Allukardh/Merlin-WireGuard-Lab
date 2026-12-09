//go:build linux && (amd64 || arm64)

package coexistence

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Separate synthetic B5 outcome fixture, not derived from the scoped reader.
// Both use the same simulated effect state; no physical independence claimed.
type boundDriverFixture struct {
	fakePolicyPort
	outer6     bool
	changeRead func(readQuery, routeResult) routeResult
}

func (p *boundDriverFixture) observe(ctx context.Context) (policyObservation, error) {
	o := policyObservation{rules: envNative, boot: "12345678-1234-1234-1234-123456789abc", index: 5, invariant: [32]byte{17}, ordinary: routeWAN, base: routeWAN, variant: routeWAN}
	rows := ""
	switch p.phase {
	case RPDBBaseGuard:
		rows = pilotRows[10001] + "\n"
		o.base, o.bound = routeProhibited, routeProhibited
	case RPDBGuardPair:
		rows = pilotRows[10001] + "\n" + pilotRows[10002] + "\n"
		o.base, o.variant, o.bound = routeProhibited, routeProhibited, routeProhibited
	case RPDBLookup:
		rows = pilotRows[10000] + "\n" + pilotRows[10001] + "\n" + pilotRows[10002] + "\n"
		o.base, o.variant, o.bound = routeWGC5, routeProhibited, routeWGC5
	}
	o.rules = strings.Replace(o.rules, "12101:", rows+"12101:", 1)
	if p.alter != nil {
		p.alter(&o)
	}
	return o, nil
}
func (p *boundDriverFixture) observeScoped(ctx context.Context) (scopedPhaseRead, error) {
	read := policyScopeFixture(p.phase, p.outer6)
	return observeScopedPhase(ctx, func(ctx context.Context, q readQuery) routeResult {
		r := read(ctx, q)
		if p.changeRead != nil {
			r = p.changeRead(q, r)
		}
		return r
	}, envOuter, envWAN)
}

// Keep the adversarial domains independently injectable in the fixture.
func (p *boundDriverFixture) observeBound(ctx context.Context) (scopedPhaseRead, policyObservation, error) {
	a, e := p.observeScoped(ctx)
	if e != nil {
		return scopedPhaseRead{}, policyObservation{}, e
	}
	b, e := p.observe(ctx)
	return a, b, e
}
func boundRun(dir string, p *boundDriverFixture, fault func(journalWritePoint) error) error {
	return withPolicyJournal(dir, func(j *policyJournal) error { j.fault = fault; return runBoundPolicyOnly(context.Background(), j, p) })
}
func boundRecover(dir string, p *boundDriverFixture) error {
	return withPolicyJournal(dir, func(j *policyJournal) error { return recoverBoundPolicyOnly(context.Background(), j, p) })
}
func boundLoad(t *testing.T, dir string) *boundPolicyRecord {
	t.Helper()
	var b *boundPolicyRecord
	if e := withPolicyJournal(dir, func(j *policyJournal) error { var e error; b, e = j.loadBound(); return e }); e != nil {
		t.Fatal(e)
	}
	return b
}
func TestBoundDriverCycle(t *testing.T) {
	for _, outer6 := range []bool{false, true} {
		dir := driverDir(t)
		p := &boundDriverFixture{fakePolicyPort: fakePolicyPort{allow: true}, outer6: outer6}
		if e := boundRun(dir, p, nil); e != nil {
			t.Fatal(e)
		}
		got := boundLoad(t, dir)
		if got == nil || got.state.completed != 6 || p.phase != RPDBAbsent || len(p.effects) != 6 {
			t.Fatal("incomplete cycle")
		}
		if e := boundRecover(dir, p); e != nil || len(p.effects) != 6 || *boundLoad(t, dir) != *got {
			t.Fatal("terminal recovery", e)
		}
		if boundRun(dir, p, nil) == nil {
			t.Fatal("reused terminal")
		}
	}
}
func TestBoundDriverInterruptedEffects(t *testing.T) {
	for _, s := range policySteps() {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/%t", s.op, after), func(t *testing.T) {
				dir := driverDir(t)
				p := &boundDriverFixture{fakePolicyPort: fakePolicyPort{allow: true, fail: s.op, failAfter: after}}
				if boundRun(dir, p, nil) == nil {
					t.Fatal("did not stop")
				}
				r := boundLoad(t, dir)
				if r == nil || !r.state.pending {
					t.Fatal("missing intent")
				}
				p.fail = 0
				n := len(p.calls)
				e := boundRecover(dir, p)
				if s.op <= addPilotLookup && after {
					if e == nil || len(p.calls) != n || *boundLoad(t, dir) != *r {
						t.Fatal("adopted uncertain add")
					}
					return
				}
				if e != nil || p.phase != RPDBAbsent || boundLoad(t, dir).ref != r.ref {
					t.Fatal("recovery", e)
				}
				for _, op := range p.calls[n:] {
					if op < removePilotLookup {
						t.Fatal("replayed add")
					}
				}
			})
		}
	}
}
func TestBoundDriverRefusesRecoveryWithoutOriginal(t *testing.T) {
	dir := driverDir(t)
	p := &boundDriverFixture{fakePolicyPort: fakePolicyPort{allow: true}}
	if boundRecover(dir, p) == nil || len(p.calls) != 0 || boundLoad(t, dir) != nil {
		t.Fatal("absent recovery created record")
	}
	p.fail = removePilotLookup
	if boundRun(dir, p, nil) == nil {
		t.Fatal("setup")
	}
	p.fail = 0
	n := len(p.calls)
	if e := os.Remove(filepath.Join(dir, policyJournalName)); e != nil {
		t.Fatal(e)
	}
	if boundRecover(dir, p) == nil || len(p.calls) != n || boundLoad(t, dir) != nil {
		t.Fatal("lost record recaptured")
	}
}
func TestBoundDriverRefusesScopeOrIndependentDrift(t *testing.T) {
	for name, mutate := range map[string]func(*boundDriverFixture){
		"scope":        func(p *boundDriverFixture) { p.allow = false },
		"B5":           func(p *boundDriverFixture) { p.alter = func(o *policyObservation) { o.invariant[0]++ } },
		"disagreement": func(p *boundDriverFixture) { p.alter = func(o *policyObservation) { o.bound = routeUnknown } },
		"structural": func(p *boundDriverFixture) {
			p.changeRead = func(q readQuery, r routeResult) routeResult {
				if q == qFilter6 {
					r.out += "-A OUTPUT -j DROP\n"
				}
				return r
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := driverDir(t)
			p := &boundDriverFixture{fakePolicyPort: fakePolicyPort{allow: true, fail: removePilotLookup}}
			if boundRun(dir, p, nil) == nil {
				t.Fatal("setup")
			}
			p.fail = 0
			old := boundLoad(t, dir)
			n := len(p.calls)
			mutate(p)
			if boundRecover(dir, p) == nil || len(p.calls) != n || *boundLoad(t, dir) != *old {
				t.Fatal("drift accepted")
			}
		})
	}
}
func TestBoundDriverRestorationRequiresRawContrast(t *testing.T) {
	dir := driverDir(t)
	p := &boundDriverFixture{fakePolicyPort: fakePolicyPort{allow: true}}
	// The phase returns to ABSENT, but mark presentation changes. The B5
	// outcome remains identical: only the original raw reference catches it.
	p.changeRead = func(q readQuery, r routeResult) routeResult {
		if len(p.effects) == 6 && q == qBase {
			r.out = strings.Replace(r.out, "pref medium", "mark 0x40000000 pref medium", 1)
		}
		return r
	}
	if boundRun(dir, p, nil) == nil || len(p.effects) != 6 {
		t.Fatal("restoration contrast was ignored")
	}
	got := boundLoad(t, dir)
	if got == nil || got.state.completed != 5 || !got.state.pending {
		t.Fatal("last intent lost")
	}
	p.changeRead = nil
	if e := boundRecover(dir, p); e != nil || len(p.effects) != 6 {
		t.Fatal("did not reconcile exact after side", e)
	}
}

func TestBoundDriverScopeLostAfterIntent(t *testing.T) {
	dir := driverDir(t)
	p := &boundDriverFixture{fakePolicyPort: fakePolicyPort{allow: true}}
	n := 0
	fault := func(point journalWritePoint) error {
		if point == afterDirectorySync {
			n++
			if n == 2 {
				p.allow = false
			}
		}
		return nil
	}
	if boundRun(dir, p, fault) == nil || len(p.calls) != 0 {
		t.Fatal("effect outside scope")
	}
	r := boundLoad(t, dir)
	if r == nil || !r.state.pending || r.state.completed != 0 {
		t.Fatal("lost intent")
	}
	if boundRecover(dir, p) == nil || *boundLoad(t, dir) != *r {
		t.Fatal("recovered without scope")
	}
	p.allow = true
	if e := boundRecover(dir, p); e != nil || len(p.calls) != 0 || boundLoad(t, dir).ref != r.ref {
		t.Fatal("recovery", e)
	}
}
