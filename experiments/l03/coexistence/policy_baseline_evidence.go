package coexistence

import "fmt"

// Private pre-overlay evidence for the policy-only experiment. Preserve the
// original listing, not a projection of the live overlay. The structural
// fingerprint is a comparison domain, never authority or a B5 receipt.
// No persistence, native writer or socket capability is provided here.
type policyBaselineEvidence struct {
	original scopedPhaseRead
}

func validScopedPhase(o scopedPhaseRead) bool {
	if !bootValid(o.boot) || o.index == 0 || o.structural == ([32]byte{}) {
		return false
	}
	projected, phase, err := ProjectRPDB(o.rawRules)
	if err != nil || projected != o.routes.projected || phase != o.routes.phase {
		return false
	}
	// The capture has validated source/interface identities and exact route
	// outcomes. Preserve the bound evidence and mark presentation separately.
	// Never reconstruct marked outcomes from the phase or projected listing.
	if o.routes.ordinary.outcome != routeWAN || !o.routes.ordinary.source.IsValid() || o.routes.ordinary.device == "" {
		return false
	}
	return true
}

func newPolicyBaselineEvidence(o scopedPhaseRead) (policyBaselineEvidence, error) {
	if !validScopedPhase(o) || o.routes.phase != RPDBAbsent || o.rawRules != o.routes.projected || o.routes.base.outcome != routeWAN || o.routes.variant.outcome != routeWAN {
		return policyBaselineEvidence{}, fmt.Errorf("policy_baseline:absent_observation_required")
	}
	return policyBaselineEvidence{original: o}, nil
}

// Compare a separately captured observation with the actual pre-overlay
// snapshot. Do not construct a baseline by removing rows from current state.
// An expected phase constrains the comparison, not the reader or its results.
// This does NOT prove exclusive mark use, ownership or continuous stability.
func (b policyBaselineEvidence) compare(o scopedPhaseRead, expected RPDBPhase) error {
	base := b.original
	if _, e := newPolicyBaselineEvidence(base); e != nil || !validScopedPhase(o) || o.routes.phase != expected {
		return fmt.Errorf("policy_baseline:invalid_observation")
	}
	if o.boot != base.boot || o.index != base.index || o.structural != base.structural || !SameRPDBBaseline(base.rawRules, o.rawRules, expected) || o.lookups[0] != base.lookups[0] || o.routes.ordinary != base.routes.ordinary {
		return fmt.Errorf("policy_baseline:drift")
	}
	// Returning to the absent shape is not enough: the independent marked
	// and bound readbacks must also equal the original observed baseline.
	if expected == RPDBAbsent && (o.routes != base.routes || o.lookups != base.lookups) {
		return fmt.Errorf("policy_baseline:restore_contrast")
	}
	return nil
}
