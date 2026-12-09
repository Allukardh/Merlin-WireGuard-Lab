//go:build linux && (amd64 || arm64)

package coexistence

import "context"

// Scope is an external operational precondition, not a result of the route
// reads. Two independent observation domains must agree on shared fields.
// The B5 invariant still needs its own producer. No native implementation,
// scope grant, socket capability or arbitrary command port is supplied here.
type boundReadScope interface {
	policyReadScope
	observeScoped(context.Context) (scopedPhaseRead, error)
}
type boundRemovePort interface {
	boundReadScope
	remove(context.Context, policyOp) error
}
type boundCyclePort interface {
	boundRemovePort
	add(context.Context, policyOp) error
}

func sharedPolicyFields(o scopedPhaseRead, invariant [32]byte) policyObservation {
	return policyObservation{rules: o.rawRules, boot: o.boot, index: o.index, invariant: invariant,
		ordinary: o.routes.ordinary.outcome, base: o.routes.base.outcome, variant: o.routes.variant.outcome, bound: o.routes.bound.outcome}
}

func readBoundPair(ctx context.Context, p boundReadScope) (scopedPhaseRead, policyObservation, error) {
	fail := func() (scopedPhaseRead, policyObservation, error) {
		return scopedPhaseRead{}, policyObservation{}, errPolicyJournal
	}
	if !scopeOK(ctx, p) {
		return fail()
	}
	a, e := p.observeScoped(ctx)
	if e != nil || !validScopedPhase(a) || !scopeOK(ctx, p) {
		return fail()
	}
	b, e := p.observe(ctx)
	if e != nil || b.invariant == ([32]byte{}) || b != sharedPolicyFields(a, b.invariant) || !scopeOK(ctx, p) {
		return fail()
	}
	return a, b, nil
}

// Compare actual scoped reads to the durable original before the driver can
// consume a B5 observation. Never manufacture a current B5 observation from
// the historical reference, expected phase or B7c structural fingerprint.
type boundCheckedRead struct {
	p   boundReadScope
	ref policyBaselineEvidence
}

func (p boundCheckedRead) checkScope(ctx context.Context) error { return p.p.checkScope(ctx) }
func (p boundCheckedRead) observe(ctx context.Context) (policyObservation, error) {
	a, b, e := readBoundPair(ctx, p.p)
	if e != nil || p.ref.compare(a, a.routes.phase) != nil {
		return policyObservation{}, errPolicyJournal
	}
	return b, nil
}

type boundCheckedRemove struct {
	boundCheckedRead
	port boundRemovePort
}

func (p boundCheckedRemove) remove(ctx context.Context, op policyOp) error {
	return p.port.remove(ctx, op)
}

type boundCheckedCycle struct {
	boundCheckedRemove
	port boundCyclePort
}

func (p boundCheckedCycle) add(ctx context.Context, op policyOp) error { return p.port.add(ctx, op) }

// The driver still compares each expected state. The store additionally
// verifies the exact original reference at every load and replace.
type boundStateStore struct {
	j   *policyJournal
	ref policyBaselineEvidence
}

func (s boundStateStore) load() (*policyRecord, error) {
	b, e := s.j.loadBound()
	if e != nil || b == nil {
		return nil, e
	}
	if b.ref != s.ref {
		return nil, errPolicyJournal
	}
	return &b.state, nil
}
func (s boundStateStore) replace(old, next *policyRecord) error {
	if next == nil {
		return errPolicyJournal
	}
	var prior *boundPolicyRecord
	if old != nil {
		prior = &boundPolicyRecord{*old, s.ref}
	}
	return s.j.replaceBound(prior, boundPolicyRecord{*next, s.ref})
}

// Explicit new experiment only. A retained record is never overwritten or
// adopted, and recovery has a separate entry that cannot initialize state.
func runBoundPolicyOnly(ctx context.Context, j *policyJournal, p boundCyclePort) error {
	if j == nil || p == nil {
		return errPolicyJournal
	}
	cur, e := j.loadBound()
	if e != nil || cur != nil {
		return errPolicyJournal
	}
	a, b, e := readBoundPair(ctx, p)
	if e != nil {
		return errPolicyJournal
	}
	ref, e := newPolicyBaselineEvidence(a)
	if e != nil {
		return errPolicyJournal
	}
	return runPolicyOnly(ctx, boundStateStore{j, ref}, boundCheckedCycle{boundCheckedRemove{boundCheckedRead{p, ref}, p}, p}, b)
}

func recoverBoundPolicyOnly(ctx context.Context, j *policyJournal, p boundRemovePort) error {
	if j == nil || p == nil {
		return errPolicyJournal
	}
	cur, e := j.loadBound()
	if e != nil || cur == nil {
		return errPolicyJournal
	}
	// Historical baseline only; actual observations must come independently
	// from both read ports, including the fresh B5 invariant.
	b := sharedPolicyFields(cur.ref.original, cur.state.invariant)
	return recoverPolicyOnly(ctx, boundStateStore{j, cur.ref}, boundCheckedRemove{boundCheckedRead{p, cur.ref}, p}, b)
}
