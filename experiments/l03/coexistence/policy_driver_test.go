//go:build linux && (amd64 || arm64)

package coexistence

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"testing"
)

var fixtureFailure = errors.New("injected policy failure")

type fakePolicyPort struct {
	phase     RPDBPhase
	allow     bool
	fail      policyOp
	failAfter bool
	calls     []policyOp
	effects   []policyOp
	alter     func(*policyObservation)
	observeN  int
}

func (p *fakePolicyPort) checkScope(context.Context) error {
	if !p.allow {
		return fixtureFailure
	}
	return nil
}
func (p *fakePolicyPort) observe(context.Context) (policyObservation, error) {
	p.observeN++
	o := recordedObservation(p.phase)
	if p.alter != nil {
		p.alter(&o)
	}
	return o, nil
}
func (p *fakePolicyPort) change(op policyOp, adding bool) error {
	if op < addBase || op > removeBase || adding != (op <= addPilotLookup) {
		return fixtureFailure
	}
	s := policySteps()[int(op)-1]
	if p.phase != s.before {
		return fixtureFailure
	}
	p.calls = append(p.calls, op)
	if p.fail == op && !p.failAfter {
		return fixtureFailure
	}
	p.phase = s.after
	p.effects = append(p.effects, op)
	if p.fail == op {
		return fixtureFailure
	}
	return nil
}
func (p *fakePolicyPort) add(_ context.Context, op policyOp) error { return p.change(op, true) }
func (p *fakePolicyPort) remove(_ context.Context, op policyOp) error {
	return p.change(op, false)
}
func driverDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	return dir
}
func driverRun(dir string, p *fakePolicyPort, fault func(journalWritePoint) error) error {
	return withPolicyJournal(dir, func(j *policyJournal) error {
		j.fault = fault
		return runPolicyOnly(context.Background(), j, p, recordedObservation(RPDBAbsent))
	})
}
func driverRecover(dir string, p *fakePolicyPort, fault func(journalWritePoint) error) error {
	return withPolicyJournal(dir, func(j *policyJournal) error {
		j.fault = fault
		return recoverPolicyOnly(context.Background(), j, p, recordedObservation(RPDBAbsent))
	})
}
func driverLoad(t *testing.T, dir string) *policyRecord {
	t.Helper()
	var r *policyRecord
	if e := withPolicyJournal(dir, func(j *policyJournal) error {
		var e error
		r, e = j.load()
		return e
	}); e != nil {
		t.Fatal(e)
	}
	return r
}
func requireRestored(t *testing.T, dir string, p *fakePolicyPort) {
	t.Helper()
	r := driverLoad(t, dir)
	if p.phase != RPDBAbsent || r == nil || (r.recovering && (r.remaining != 0 || r.deleting)) || (!r.recovering && (r.completed != 6 || r.pending)) {
		t.Fatal("not terminal", p.phase, r)
	}
	n := len(p.calls)
	if e := driverRecover(dir, p, nil); e != nil || len(p.calls) != n || *driverLoad(t, dir) != *r {
		t.Fatal("terminal recovery changed state", e)
	}
	if driverRun(dir, p, nil) == nil || len(p.calls) != n {
		t.Fatal("terminal record reused")
	}
}
func TestPolicyDriverSixEffects(t *testing.T) {
	dir, p := driverDir(t), &fakePolicyPort{allow: true}
	if e := driverRun(dir, p, nil); e != nil {
		t.Fatal(e)
	}
	if !slices.Equal(p.effects, []policyOp{addBase, addVariant, addPilotLookup, removePilotLookup, removeVariant, removeBase}) {
		t.Fatal(p.effects)
	}
	requireRestored(t, dir, p)
}
func TestPolicyDriverInterruptedEffect(t *testing.T) {
	for _, s := range policySteps() {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/after=%t", s.op, after), func(t *testing.T) {
				dir, p := driverDir(t), &fakePolicyPort{allow: true, fail: s.op, failAfter: after}
				if driverRun(dir, p, nil) == nil || len(p.calls) != int(s.op) {
					t.Fatal("failed effect did not stop", p.calls)
				}
				r := driverLoad(t, dir)
				if r == nil || !r.pending || r.completed != uint8(s.op-1) {
					t.Fatal("lost intent", r)
				}
				p.fail = 0
				before := len(p.calls)
				count := int(p.phase)
				e := driverRecover(dir, p, nil)
				if s.op <= addPilotLookup && after {
					if e == nil || len(p.calls) != before || *driverLoad(t, dir) != *r {
						t.Fatal("uncertain add adopted")
					}
					return
				}
				if e != nil || len(p.calls)-before != count {
					t.Fatal(e, p.calls)
				}
				for i, op := range p.calls[before:] {
					if op != policySteps()[6-count+i].op {
						t.Fatal("recovery order", p.calls)
					}
				}
				requireRestored(t, dir, p)
			})
		}
	}
}
func injectWrite(point journalWritePoint, at int) func(journalWritePoint) error {
	n := 0
	return func(p journalWritePoint) error {
		if p == point {
			n++
			if n == at {
				return fixtureFailure
			}
		}
		return nil
	}
}
func TestPolicyDriverForwardIOUncertainty(t *testing.T) {
	for point := beforeTempSync; point <= afterDirectorySync; point++ {
		for w := 1; w <= 13; w++ {
			t.Run(fmt.Sprintf("%d/%d", point, w), func(t *testing.T) {
				dir, p := driverDir(t), &fakePolicyPort{allow: true}
				if driverRun(dir, p, injectWrite(point, w)) == nil || len(p.effects) != (w-1)/2 {
					t.Fatal("failed persistence did not stop", p.effects)
				}
				before := len(p.calls)
				r := driverLoad(t, dir)
				e := driverRecover(dir, p, nil)
				early := point < afterRename
				hold := early && (w == 1 || w == 3 || w == 5 || w == 7)
				if hold {
					got := driverLoad(t, dir)
					if e == nil || len(p.calls) != before || (r == nil) != (got == nil) || r != nil && *got != *r {
						t.Fatal("uncertain state adopted", w, r, got)
					}
					return
				}
				if e != nil {
					t.Fatal(e, r, p.phase)
				}
				for _, op := range p.calls[before:] {
					if op < removePilotLookup {
						t.Fatal("replayed add")
					}
				}
				requireRestored(t, dir, p)
			})
		}
	}
}
func activeRecoveryFixture(t *testing.T) (string, *fakePolicyPort) {
	t.Helper()
	dir, p := driverDir(t), &fakePolicyPort{allow: true, fail: removePilotLookup}
	if driverRun(dir, p, nil) == nil || p.phase != RPDBLookup {
		t.Fatal("setup")
	}
	p.fail = 0
	return dir, p
}
func TestPolicyDriverRecoveryIOUncertainty(t *testing.T) {
	for point := beforeTempSync; point <= afterDirectorySync; point++ {
		for w := 1; w <= 7; w++ {
			t.Run(fmt.Sprintf("%d/%d", point, w), func(t *testing.T) {
				dir, p := activeRecoveryFixture(t)
				if driverRecover(dir, p, injectWrite(point, w)) == nil || len(p.effects) != 3+(w-1)/2 {
					t.Fatal("failed persistence did not stop", p.effects)
				}
				if e := driverRecover(dir, p, nil); e != nil {
					t.Fatal(e, p.phase)
				}
				if !slices.Equal(p.effects, []policyOp{addBase, addVariant, addPilotLookup, removePilotLookup, removeVariant, removeBase}) {
					t.Fatal("duplicated or missing effect", p.effects)
				}
				requireRestored(t, dir, p)
			})
		}
	}
}
func TestPolicyDriverRecoveryScopeAndDrift(t *testing.T) {
	for name, change := range map[string]func(*fakePolicyPort){
		"scope": func(p *fakePolicyPort) { p.allow = false },
		"boot": func(p *fakePolicyPort) {
			p.alter = func(o *policyObservation) { o.boot = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" }
		},
		"index":     func(p *fakePolicyPort) { p.alter = func(o *policyObservation) { o.index++ } },
		"invariant": func(p *fakePolicyPort) { p.alter = func(o *policyObservation) { o.invariant[0]++ } },
		"rules": func(p *fakePolicyPort) {
			p.alter = func(o *policyObservation) { o.rules += "32767: from all lookup foreign\n" }
		},
		"contrast": func(p *fakePolicyPort) { p.alter = func(o *policyObservation) { o.base = routeUnknown } },
		"unstable": func(p *fakePolicyPort) {
			p.alter = func(o *policyObservation) { o.bound = routeOutcome(p.observeN % 2) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, p := activeRecoveryFixture(t)
			r := *driverLoad(t, dir)
			before := len(p.calls)
			change(p)
			if driverRecover(dir, p, nil) == nil || len(p.calls) != before || *driverLoad(t, dir) != r {
				t.Fatal("drift accepted")
			}
		})
	}
}
func TestPolicyRecoveryV2Transitions(t *testing.T) {
	b := recordedObservation(RPDBAbsent)
	r, _ := newPolicyRecord(b)
	for i := 0; i < 3; i++ {
		p, _ := r.begin()
		r, _ = p.confirm(true, b, recordedObservation(policySteps()[i].after))
	}
	v, ok := r.startRecovery(b, recordedObservation(RPDBLookup), true)
	if !ok || !legalJournalChange(&r, &v) || v.remaining != 3 {
		t.Fatal("recovery")
	}
	got, e := decodePolicyJournal(encodePolicyJournal(v))
	if e != nil || *got != v {
		t.Fatal("v2 codec", e)
	}
	if _, ok := v.begin(); ok || legalJournalChange(&v, &r) || legalJournalChange(nil, &v) {
		t.Fatal("recovery restart")
	}
	bad := v
	bad.remaining--
	if legalJournalChange(&v, &bad) || legalJournalChange(&r, &bad) {
		t.Fatal("skipped owned rule")
	}
	bad = v
	bad.pending = true
	bad.deleting = true
	if legalJournalChange(&v, &bad) {
		t.Fatal("rewrote original intent")
	}
}

// Actual local subprocess termination, at a persistence boundary only. No
// native effect, reboot, power-loss or flash durability claim.
func TestPolicyJournalProcessExit(t *testing.T) {
	if dir := os.Getenv("L03_TEST_EXIT_DIR"); dir != "" {
		e := withPolicyJournal(dir, func(j *policyJournal) error {
			r, e := j.load()
			if e != nil || r == nil {
				return fixtureFailure
			}
			next, ok := r.begin()
			if !ok {
				return fixtureFailure
			}
			j.fault = func(point journalWritePoint) error {
				if fmt.Sprint(point) == os.Getenv("L03_TEST_EXIT_POINT") {
					os.Exit(77)
				}
				return nil
			}
			return j.replace(r, &next)
		})
		t.Fatal("child did not exit", e)
	}
	for _, point := range []journalWritePoint{beforeRename, afterRename} {
		dir := driverDir(t)
		r := journalFixture(t)
		if e := withPolicyJournal(dir, func(j *policyJournal) error { return j.replace(nil, &r) }); e != nil {
			t.Fatal(e)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestPolicyJournalProcessExit$")
		cmd.Env = append(os.Environ(), "L03_TEST_EXIT_DIR="+dir, "L03_TEST_EXIT_POINT="+fmt.Sprint(point))
		var exit *exec.ExitError
		if e := cmd.Run(); !errors.As(e, &exit) || exit.ExitCode() != 77 {
			t.Fatal("unexpected subprocess", e)
		}
		got := driverLoad(t, dir)
		if got == nil || got.completed != 0 || got.pending != (point == afterRename) {
			t.Fatal("unexpected journal after exit", got)
		}
		p := &fakePolicyPort{allow: true}
		if e := driverRecover(dir, p, nil); e != nil || len(p.calls) != 0 {
			t.Fatal("recovery after subprocess exit", e)
		}
		requireRestored(t, dir, p)
	}
}

func TestPolicyDriverRecoveryInterruptedDelete(t *testing.T) {
	for op := removePilotLookup; op <= removeBase; op++ {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/after=%t", op, after), func(t *testing.T) {
				dir, p := activeRecoveryFixture(t)
				p.fail, p.failAfter = op, after
				if driverRecover(dir, p, nil) == nil {
					t.Fatal("uncertain removal continued")
				}
				r := driverLoad(t, dir)
				if r == nil || !r.recovering || !r.deleting || r.remaining != uint8(7-op) {
					t.Fatal("lost delete intent", r)
				}
				p.fail = 0
				if e := driverRecover(dir, p, nil); e != nil {
					t.Fatal(e)
				}
				if !slices.Equal(p.effects, []policyOp{addBase, addVariant, addPilotLookup, removePilotLookup, removeVariant, removeBase}) {
					t.Fatal("duplicate effect", p.effects)
				}
				requireRestored(t, dir, p)
			})
		}
	}
}

func TestPolicyDriverScopeLostAfterIntent(t *testing.T) {
	dir, p := driverDir(t), &fakePolicyPort{allow: true}
	writes := 0
	fault := func(point journalWritePoint) error {
		if point == afterDirectorySync {
			writes++
			if writes == 2 {
				p.allow = false
			}
		}
		return nil
	}
	if driverRun(dir, p, fault) == nil || len(p.calls) != 0 {
		t.Fatal("effect outside reservation")
	}
	r := driverLoad(t, dir)
	if r == nil || r.completed != 0 || !r.pending {
		t.Fatal("intent not retained", r)
	}
	if driverRecover(dir, p, nil) == nil || *driverLoad(t, dir) != *r {
		t.Fatal("recovery without scope")
	}
	p.allow = true
	if e := driverRecover(dir, p, nil); e != nil || len(p.calls) != 0 {
		t.Fatal(e, p.calls)
	}
	requireRestored(t, dir, p)
}
