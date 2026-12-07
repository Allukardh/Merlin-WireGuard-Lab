//go:build linux && (amd64 || arm64)

package coexistence

import "context"

// Closed read-only entry for the future phase driver. Still private: no CLI,
// writer, journal or socket capability is connected to this observation.
func nativePhaseEnvironment(ctx context.Context) (phaseEnvironmentRead, error) {
	return observePhaseEnvironment(ctx, nativeRead, nativeOuter, nativePhaseWAN)
}
