package coexistence

import "fmt"

// Closed policy-only experiment; deliberately no socket or native writer.
// Adapt B49's pilot ledger ordering, with reverse guard removal ONLY for
// the no-socket experiment. This does not grant cleanup of an active probe.
type policyOp uint8

const (
	addBase policyOp = iota + 1
	addVariant
	addPilotLookup
	removePilotLookup
	removeVariant
	removeBase
)

type policyStep struct {
	op            policyOp
	before, after RPDBPhase
}

func policySteps() [6]policyStep {
	return [6]policyStep{
		{addBase, RPDBAbsent, RPDBBaseGuard},
		{addVariant, RPDBBaseGuard, RPDBGuardPair},
		{addPilotLookup, RPDBGuardPair, RPDBLookup},
		{removePilotLookup, RPDBLookup, RPDBGuardPair},
		{removeVariant, RPDBGuardPair, RPDBBaseGuard},
		{removeBase, RPDBBaseGuard, RPDBAbsent},
	}
}

type routeOutcome uint8

const (
	routeUnknown routeOutcome = iota
	routeWAN
	routeProhibited
	routeWGC5
)

// These outcomes must eventually be derived from actual bounded route-get
// results, not from the phase. In this package they are fixtures only.
type policyObservation struct {
	rules                          string
	boot                           string
	index                          uint32
	invariant                      [32]byte
	ordinary, base, variant, bound routeOutcome // bound uses base mark
}

func (o policyObservation) matches(b policyObservation, phase RPDBPhase) bool {
	if b.boot == "" || b.index == 0 || b.invariant == ([32]byte{}) || o.boot != b.boot || o.index != b.index || o.invariant != b.invariant || !SameRPDBBaseline(b.rules, o.rules, phase) || o.ordinary != routeWAN {
		return false
	}
	switch phase {
	case RPDBAbsent:
		return o.base == routeWAN && o.variant == routeWAN
	case RPDBBaseGuard:
		return o.base == routeProhibited && o.variant == routeWAN
	case RPDBGuardPair:
		return o.base == routeProhibited && o.variant == routeProhibited
	case RPDBLookup:
		return o.base == routeWGC5 && o.variant == routeProhibited && o.bound == routeWGC5
	}
	return false
}

// Trace checker for the proposed B5 delta only. A future port must prove
// exclusivity/no-socket scope and durably record exact intent and receipt.
// These booleans model those facts, not native ownership. Any uncertain
// effect stops the experiment; a later matching shape cannot adopt it.
type policyReceipt struct {
	op                              policyOp
	before, after                   policyObservation
	intent, acknowledged, committed bool
}

func verifyPolicyTrace(b policyObservation, records []policyReceipt) error {
	if !b.matches(b, RPDBAbsent) || len(records) != len(policySteps()) {
		return fmt.Errorf("incomplete policy-only trace")
	}
	for i, s := range policySteps() {
		r := records[i]
		if r.op != s.op || !r.intent || !r.acknowledged || !r.committed || !r.before.matches(b, s.before) || !r.after.matches(b, s.after) {
			return fmt.Errorf("hold: policy step %d uncertain", i+1)
		}
	}
	return nil
}
