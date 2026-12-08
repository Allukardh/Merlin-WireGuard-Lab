package coexistence

// Count the known rules in a completed prefix of the six-step policy cycle.
// Pending adds do not increase ownership. Pending deletes can reduce it only
// after independently observing the exact after-side.
func ownedCount(completed uint8) uint8 {
	if completed <= 3 {
		return completed
	}
	return 6 - completed // caller validates completed <= 6
}

func (r policyRecord) startRecovery(b, o policyObservation, exclusiveNoSocket bool) (policyRecord, bool) {
	ops, e := planPolicyCleanup(r, b, o, exclusiveNoSocket)
	if e != nil || r.completed == 6 {
		return policyRecord{}, false
	}
	r.recovering, r.remaining = true, uint8(len(ops))
	return r, r.valid()
}

// The journal checks legal state changes; only the driver can establish the
// actual effect, baseline, reservation and no-socket scope. Keep the original
// forward intent immutable even after all owned rules have been removed.
func legalRecoveryChange(old, next policyRecord) bool {
	if !old.valid() || !next.valid() || !next.recovering || old.completed != next.completed || old.pending != next.pending || old.boot != next.boot || old.index != next.index || old.baseline != next.baseline || old.invariant != next.invariant {
		return false
	}
	if !old.recovering {
		n := ownedCount(old.completed)
		return !next.deleting && (next.remaining == n || old.pending && old.completed >= 3 && n > 0 && next.remaining == n-1)
	}
	if old.remaining == 0 {
		return false
	}
	if old.deleting {
		return !next.deleting && next.remaining == old.remaining-1
	}
	return next.deleting && next.remaining == old.remaining
}

func (r policyRecord) recoveryStep() (policyStep, bool) {
	if !r.valid() || !r.recovering || r.remaining == 0 {
		return policyStep{}, false
	}
	return policySteps()[6-int(r.remaining)], true
}
