//go:build linux && (amd64 || arm64)

package coexistence

import "context"

// Diagnostic only; no rule mutation, measurement socket, or admission.
func AuditPhaseBaselineReadOnly(ctx context.Context) error {
	return observePolicyBaseline(ctx, nativeRead, nativeOuter, nativePhaseWAN)
}
