//go:build linux && (amd64 || arm64)

package coexistence

import "context"

// Diagnostic only; no rule mutation, measurement socket, or admission.
func AuditPhaseBaselineReadOnly(ctx context.Context) error {
	return observePolicyBaseline(ctx, nativeRead, nativeOuter, nativePhaseWAN)
}

// Private read-only route for the future no-socket coordinator. It is not
// a scope grant, an ownership receipt or a policy writer.
func nativeScopedPhase(ctx context.Context) (scopedPhaseRead, error) {
	return observeScopedPhase(ctx, nativeRead, nativeOuter, nativePhaseWAN)
}

// Directed reservation diagnostic using existing captures; never grants
// scope or accepts an existing pilot overlay as a new baseline.
func AuditReservationBaselineReadOnly(ctx context.Context) error {
	o, e := observeReservationEvidence(ctx, nativeRead, nativeOuter, nativePhaseWAN)
	if e != nil {
		return e
	}
	if o.environment.routes.phase != RPDBAbsent {
		return errPolicyJournal
	}
	return nil
}
