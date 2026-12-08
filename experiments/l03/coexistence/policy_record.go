package coexistence

import (
	"crypto/sha256"
	"fmt"
)

// Model of the B49 write-ahead contract for the no-socket experiment only.
// Not a durable receipt. A later adapter must establish an exclusive lock,
// persist records, and prove the absence of any measurement socket capability.
type policyRecord struct {
	boot                string
	index               uint32
	baseline, invariant [32]byte
	completed           uint8
	pending             bool
	recovering          bool
	remaining           uint8
	deleting            bool
}

func newPolicyRecord(b policyObservation) (policyRecord, bool) {
	if !bootValid(b.boot) || !b.matches(b, RPDBAbsent) {
		return policyRecord{}, false
	}
	return policyRecord{boot: b.boot, index: b.index, baseline: sha256.Sum256([]byte(b.rules)), invariant: b.invariant}, true
}
func (r policyRecord) valid() bool {
	if !bootValid(r.boot) || r.index == 0 || r.baseline == ([32]byte{}) || r.invariant == ([32]byte{}) || r.completed > 6 || r.pending && r.completed == 6 {
		return false
	}
	if !r.recovering {
		return r.remaining == 0 && !r.deleting
	}
	return r.completed < 6 && r.remaining <= ownedCount(r.completed) && (!r.deleting || r.remaining > 0)
}
func (r policyRecord) matchesBaseline(b policyObservation) bool {
	return r.valid() && r.boot == b.boot && r.index == b.index && r.invariant == b.invariant && r.baseline == sha256.Sum256([]byte(b.rules)) && b.matches(b, RPDBAbsent)
}
func (r policyRecord) begin() (policyRecord, bool) {
	if !r.valid() || r.recovering || r.pending || r.completed == 6 {
		return policyRecord{}, false
	}
	r.pending = true
	return r, true
}

// The caller must supply an independently confirmed mutation acknowledgement
// and readback, and durably persist the result. This is only the state transition.
func (r policyRecord) confirm(acknowledged bool, b, o policyObservation) (policyRecord, bool) {
	if !r.matchesBaseline(b) || r.recovering || !r.pending || !acknowledged || !o.matches(b, policySteps()[r.completed].after) {
		return policyRecord{}, false
	}
	r.completed++
	r.pending = false
	return r, true
}

// Plan, never execute, cleanup in reverse ownership order. An uncertain add
// observed on its after-side is NOT adopted. An interrupted delete of an
// already-owned rule can be classified on either exact side. No add resumes.
// The caller must separately establish exclusive ownership/no-socket scope;
// these fixture premises are not supplied by the B6 audit.
func planPolicyCleanup(r policyRecord, b, o policyObservation, exclusiveNoSocket bool) ([]policyOp, error) {
	hold := fmt.Errorf("policy recovery HOLD")
	if !exclusiveNoSocket || r.recovering || !r.matchesBaseline(b) {
		return nil, hold
	}
	phase := RPDBAbsent
	if r.completed > 0 {
		phase = policySteps()[r.completed-1].after
	}
	if !o.matches(b, phase) {
		if !r.pending || r.completed < 3 || !o.matches(b, policySteps()[r.completed].after) {
			return nil, hold
		}
		phase = policySteps()[r.completed].after
	}
	switch phase {
	case RPDBAbsent:
		return nil, nil
	case RPDBBaseGuard:
		return []policyOp{removeBase}, nil
	case RPDBGuardPair:
		return []policyOp{removeVariant, removeBase}, nil
	case RPDBLookup:
		return []policyOp{removePilotLookup, removeVariant, removeBase}, nil
	default:
		return nil, hold
	}
}
