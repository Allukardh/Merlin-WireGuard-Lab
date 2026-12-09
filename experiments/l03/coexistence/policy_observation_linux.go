//go:build linux && (amd64 || arm64)

package coexistence

import "context"

// The two domains share validated input reads, but the invariant is derived
// directly from the stable non-RPDB6 inputs. No historical/expected value
// enters this reader. Neither the result nor native access grants scope.
func observeBoundEvidence(ctx context.Context, p readPort, outer outerPort, wan phaseWANRead) (scopedPhaseRead, policyObservation, error) {
	o, e := observeScopedEvidence(ctx, p, outer, wan)
	if e != nil {
		return scopedPhaseRead{}, policyObservation{}, e
	}
	a := scopedPhaseRead{o.environment}
	return a, sharedPolicyFields(a, o.invariant), nil
}

// Read-only; intentionally not a complete boundReadScope implementation.
func nativeBoundEvidence(ctx context.Context) (scopedPhaseRead, policyObservation, error) {
	return observeBoundEvidence(ctx, nativeRead, nativeOuter, nativePhaseWAN)
}
