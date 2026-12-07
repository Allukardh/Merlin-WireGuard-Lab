package coexistence

import (
	"slices"
	"testing"
)

func recordedObservation(p RPDBPhase) policyObservation {
	o := observedPolicy(p)
	o.boot = "12345678-1234-1234-1234-123456789abc"
	return o
}
func TestPolicyRecordTransitions(t *testing.T) {
	b := recordedObservation(RPDBAbsent)
	r, ok := newPolicyRecord(b)
	if !ok {
		t.Fatal("begin")
	}
	for _, s := range policySteps() {
		pending, ok := r.begin()
		if !ok || !pending.pending || pending.completed != r.completed {
			t.Fatal(s.op)
		}
		if _, ok := pending.begin(); ok {
			t.Fatal("double intent")
		}
		if _, ok := pending.confirm(false, b, recordedObservation(s.after)); ok {
			t.Fatal("unacknowledged")
		}
		if _, ok := pending.confirm(true, b, recordedObservation(s.before)); ok {
			t.Fatal("wrong phase")
		}
		r, ok = pending.confirm(true, b, recordedObservation(s.after))
		if !ok || r.pending {
			t.Fatal(s.op)
		}
	}
	if r.completed != 6 {
		t.Fatal(r)
	}
	if _, ok := r.begin(); ok {
		t.Fatal("restart completed record")
	}
}
func TestPolicyRecordRecoverySides(t *testing.T) {
	b := recordedObservation(RPDBAbsent)
	r, _ := newPolicyRecord(b)
	want := func(p RPDBPhase) []policyOp {
		switch p {
		case RPDBLookup:
			return []policyOp{removePilotLookup, removeVariant, removeBase}
		case RPDBGuardPair:
			return []policyOp{removeVariant, removeBase}
		case RPDBBaseGuard:
			return []policyOp{removeBase}
		}
		return nil
	}
	for i, s := range policySteps() {
		p, _ := r.begin()
		for _, v := range []struct {
			r     policyRecord
			phase RPDBPhase
			ok    bool
		}{{r, s.before, true}, {r, s.after, false}, {p, s.before, true}, {p, s.after, i >= 3}} {
			ops, e := planPolicyCleanup(v.r, b, recordedObservation(v.phase), true)
			if (e == nil) != v.ok || v.ok && !slices.Equal(ops, want(v.phase)) {
				t.Fatal(i, v.r.pending, v.phase, ops, e)
			}
		}
		r, _ = p.confirm(true, b, recordedObservation(s.after))
	}
	ops, e := planPolicyCleanup(r, b, b, true)
	if e != nil || len(ops) != 0 {
		t.Fatal(ops, e)
	}
}
func TestPolicyRecordRecoveryRefusesDrift(t *testing.T) {
	b := recordedObservation(RPDBAbsent)
	r, _ := newPolicyRecord(b)
	p, _ := r.begin()
	for _, edit := range []func(*policyObservation){
		func(o *policyObservation) { o.boot = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" },
		func(o *policyObservation) { o.index++ },
		func(o *policyObservation) { o.invariant[0]++ },
		func(o *policyObservation) { o.rules += "32767: from all lookup foreign\n" },
		func(o *policyObservation) { o.base = routeUnknown },
	} {
		o := b
		edit(&o)
		if _, e := planPolicyCleanup(p, b, o, true); e == nil {
			t.Fatal("observed drift")
		}
		if _, e := planPolicyCleanup(p, o, o, true); e == nil {
			t.Fatal("baseline substitution")
		}
	}
	if _, e := planPolicyCleanup(p, b, b, false); e == nil {
		t.Fatal("missing exclusion")
	}
	for _, bad := range []policyRecord{{}, {completed: 7}, {boot: r.boot, index: r.index, baseline: r.baseline, invariant: r.invariant, completed: 6, pending: true}} {
		if _, e := planPolicyCleanup(bad, b, b, true); e == nil {
			t.Fatal("invalid record")
		}
	}
}
