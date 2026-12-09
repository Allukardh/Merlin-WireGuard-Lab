//go:build linux && (amd64 || arm64)

package coexistence

import "context"

// Closed, private offline contract. These ports have no socket or arbitrary
// command capability. Scope must independently establish reservation of the
// two marks, the pilot cell and exclusive no-socket execution. The existing
// read-only audit does NOT supply that evidence. No native implementation.
type policyScopeCheck interface {
	checkScope(context.Context) error
}
type policyReadScope interface {
	policyScopeCheck
	observe(context.Context) (policyObservation, error)
}
type policyRemovePort interface {
	policyReadScope
	remove(context.Context, policyOp) error
}
type policyCyclePort interface {
	policyRemovePort
	add(context.Context, policyOp) error
}

func scopeOK(ctx context.Context, p policyScopeCheck) bool {
	return p != nil && ctx.Err() == nil && p.checkScope(ctx) == nil && ctx.Err() == nil
}

func observePolicyPair(ctx context.Context, p policyReadScope) (policyObservation, error) {
	if !scopeOK(ctx, p) {
		return policyObservation{}, errPolicyJournal
	}
	a, e := p.observe(ctx)
	if e != nil || !scopeOK(ctx, p) {
		return policyObservation{}, errPolicyJournal
	}
	b, e := p.observe(ctx)
	if e != nil || a != b || !scopeOK(ctx, p) {
		return policyObservation{}, errPolicyJournal
	}
	return a, nil
}

// The driver reuses one transition engine for the historical fixture store
// and the reference-bound store. No native implementation is connected.
type policyStateStore interface {
	load() (*policyRecord, error)
	replace(*policyRecord, *policyRecord) error
}

func currentPolicyRecord(j policyStateStore, r policyRecord) bool {
	cur, e := j.load()
	return e == nil && cur != nil && *cur == r
}

func expectPolicy(ctx context.Context, p policyReadScope, b policyObservation, phase RPDBPhase) bool {
	o, e := observePolicyPair(ctx, p)
	return e == nil && o.matches(b, phase)
}

// b must be the independently captured pre-overlay baseline; the caller must
// preserve it privately for recovery. A projected live listing or a matching
// digest alone must not be substituted. Any uncertainty stops this invocation.
func runPolicyOnly(ctx context.Context, j policyStateStore, p policyCyclePort, b policyObservation) error {
	r, ok := newPolicyRecord(b)
	if !ok || j == nil || !expectPolicy(ctx, p, b, RPDBAbsent) || j.replace(nil, &r) != nil {
		return errPolicyJournal
	}
	for _, s := range policySteps() {
		if !expectPolicy(ctx, p, b, s.before) || !currentPolicyRecord(j, r) {
			return errPolicyJournal
		}
		intent, ok := r.begin()
		if !ok || j.replace(&r, &intent) != nil || !expectPolicy(ctx, p, b, s.before) || !currentPolicyRecord(j, intent) || !scopeOK(ctx, p) {
			return errPolicyJournal
		}
		var e error
		switch s.op {
		case addBase, addVariant, addPilotLookup:
			e = p.add(ctx, s.op)
		case removePilotLookup, removeVariant, removeBase:
			e = p.remove(ctx, s.op)
		default:
			return errPolicyJournal
		}
		if e != nil {
			return errPolicyJournal
		}
		o, e := observePolicyPair(ctx, p)
		if e != nil {
			return errPolicyJournal
		}
		next, ok := intent.confirm(true, b, o)
		if !ok || j.replace(&intent, &next) != nil {
			return errPolicyJournal
		}
		r = next
	}
	if !expectPolicy(ctx, p, b, RPDBAbsent) || !currentPolicyRecord(j, r) {
		return errPolicyJournal
	}
	return nil
}

// Recovery has a remove-only port and never resumes an add. An uncertain
// add present on its after-side is not ours to adopt. For a previously owned
// delete with durable intent, either exact side is valid: apply on before,
// commit without a second deletion on after. Drift or loss of scope is HOLD.
func recoverPolicyOnly(ctx context.Context, j policyStateStore, p policyRemovePort, b policyObservation) error {
	if j == nil {
		return errPolicyJournal
	}
	cur, e := j.load()
	if e != nil || cur == nil || !cur.matchesBaseline(b) {
		return errPolicyJournal
	}
	r := *cur
	if !r.recovering {
		o, e := observePolicyPair(ctx, p)
		if e != nil {
			return errPolicyJournal
		}
		if r.completed == 6 {
			if o.matches(b, RPDBAbsent) && currentPolicyRecord(j, r) {
				return nil
			}
			return errPolicyJournal
		}
		next, ok := r.startRecovery(b, o, true) // pair verified scope, not native proof
		if !ok || j.replace(&r, &next) != nil {
			return errPolicyJournal
		}
		r = next
	}
	for r.remaining > 0 {
		s, ok := r.recoveryStep()
		if !ok {
			return errPolicyJournal
		}
		if !r.deleting {
			if !expectPolicy(ctx, p, b, s.before) || !currentPolicyRecord(j, r) {
				return errPolicyJournal
			}
			next := r
			next.deleting = true
			if j.replace(&r, &next) != nil {
				return errPolicyJournal
			}
			r = next
		}
		o, e := observePolicyPair(ctx, p)
		if e != nil || !currentPolicyRecord(j, r) || !scopeOK(ctx, p) {
			return errPolicyJournal
		}
		switch {
		case o.matches(b, s.before):
			if p.remove(ctx, s.op) != nil || !expectPolicy(ctx, p, b, s.after) {
				return errPolicyJournal
			}
		case o.matches(b, s.after):
			// Durable delete intent and exact after-side: no second effect.
		default:
			return errPolicyJournal
		}
		next := r
		next.remaining--
		next.deleting = false
		if j.replace(&r, &next) != nil {
			return errPolicyJournal
		}
		r = next
	}
	if !expectPolicy(ctx, p, b, RPDBAbsent) || !currentPolicyRecord(j, r) {
		return errPolicyJournal
	}
	return nil
}
