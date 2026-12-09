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
