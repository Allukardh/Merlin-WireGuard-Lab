package coexistence

import "testing"

func observedPolicy(p RPDBPhase) policyObservation {
	o := policyObservation{rules: v6Base, boot: "fixture-boot", index: 5, invariant: [32]byte{1}, ordinary: routeWAN, base: routeWAN, variant: routeWAN}
	switch p {
	case RPDBBaseGuard:
		o.rules, o.base = withRows(10001), routeProhibited
	case RPDBGuardPair:
		o.rules, o.base, o.variant = withRows(10001, 10002), routeProhibited, routeProhibited
	case RPDBLookup:
		o.rules, o.base, o.variant, o.bound = withRows(10000, 10001, 10002), routeWGC5, routeProhibited, routeWGC5
	}
	return o
}
func fullTrace() []policyReceipt {
	var rs []policyReceipt
	for _, s := range policySteps() {
		rs = append(rs, policyReceipt{s.op, observedPolicy(s.before), observedPolicy(s.after), true, true, true})
	}
	return rs
}
func TestPolicyOnlyRoundTrip(t *testing.T) {
	if err := verifyPolicyTrace(observedPolicy(RPDBAbsent), fullTrace()); err != nil {
		t.Fatal(err)
	}
}
func TestPolicyOnlyUncertainReceipt(t *testing.T) {
	for i := range policySteps() {
		for mask := 0; mask < 7; mask++ {
			rs := fullTrace()
			rs[i].intent, rs[i].acknowledged, rs[i].committed = mask&1 != 0, mask&2 != 0, mask&4 != 0
			if verifyPolicyTrace(observedPolicy(RPDBAbsent), rs) == nil {
				t.Fatal(i, mask)
			}
		}
	}
}
func TestPolicyOnlyWrongRouteOrDrift(t *testing.T) {
	for i := range policySteps() {
		for _, corrupt := range []func(*policyObservation){
			func(o *policyObservation) { o.boot = "changed" },
			func(o *policyObservation) { o.index++ },
			func(o *policyObservation) { o.invariant[0]++ },
			func(o *policyObservation) { o.ordinary = routeUnknown },
			func(o *policyObservation) { o.base = routeUnknown },
			func(o *policyObservation) { o.variant = routeUnknown },
			func(o *policyObservation) { o.rules += "32767: from all lookup foreign\n" },
		} {
			for _, before := range []bool{true, false} {
				rs := fullTrace()
				if before {
					corrupt(&rs[i].before)
				} else {
					corrupt(&rs[i].after)
				}
				if verifyPolicyTrace(observedPolicy(RPDBAbsent), rs) == nil {
					t.Fatal(i, before)
				}
			}
		}
	}
	rs := fullTrace()
	rs[2].after.bound = routeWAN
	if verifyPolicyTrace(observedPolicy(RPDBAbsent), rs) == nil {
		t.Fatal("bound proof missing")
	}
}
func TestPolicyOnlyNoSkippedSteps(t *testing.T) {
	for i := range policySteps() {
		rs := fullTrace()
		rs[i].op = 0
		if verifyPolicyTrace(observedPolicy(RPDBAbsent), rs) == nil {
			t.Fatal(i)
		}
		rs = fullTrace()
		if verifyPolicyTrace(observedPolicy(RPDBAbsent), append(rs[:i:i], rs[i+1:]...)) == nil {
			t.Fatal(i)
		}
	}
}
