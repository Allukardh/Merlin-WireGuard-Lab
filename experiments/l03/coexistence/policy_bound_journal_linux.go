//go:build linux && (amd64 || arm64)

package coexistence

import (
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"
)

// One atomic record, one lock and one retained terminal state. The inner
// journal keeps its existing state machine; the historical reference is
// carried unchanged through every transition. Neither checksum grants
// ownership, fresh observation or external exclusion. No native writer.
const boundJournalLimit = baselineRecordLimit + 1024
const boundJournalHeader = "l03-policy-bound-v1\n"

type boundPolicyRecord struct {
	state policyRecord
	ref   policyBaselineEvidence
}

func encodeBoundPolicyRecord(b boundPolicyRecord) (string, error) {
	r, o := b.state, b.ref.original
	if !r.valid() || r.boot != o.boot || r.index != o.index || r.baseline != sha256.Sum256([]byte(o.rawRules)) {
		return "", errPolicyJournal
	}
	ref, e := encodeBaselineReference(b.ref)
	if e != nil {
		return "", errPolicyJournal
	}
	// The complete canonical reference, not the B7c structural digest, is
	// bound to the existing state by an outer checksum and atomic replace.
	// The separate B5 invariant is retained without reinterpretation.
	state := encodePolicyJournal(r)
	body := boundJournalHeader + strconv.Itoa(len(state)) + "\n" + state + string(ref)
	return fmt.Sprintf("%s\n%x", body, sha256.Sum256([]byte(body))), nil
}

func decodeBoundPolicyRecord(raw string) (*boundPolicyRecord, error) {
	if len(raw) > boundJournalLimit || len(raw) <= 65 || !strings.HasPrefix(raw, boundJournalHeader) || raw[len(raw)-65] != '\n' {
		return nil, errPolicyJournal
	}
	body := raw[:len(raw)-65]
	if fmt.Sprintf("%x", sha256.Sum256([]byte(body))) != raw[len(raw)-64:] {
		return nil, errPolicyJournal
	}
	n, data, ok := strings.Cut(strings.TrimPrefix(body, boundJournalHeader), "\n")
	size, e := strconv.Atoi(n)
	if !ok || e != nil || size <= 0 || size > 512 || size >= len(data) || strconv.Itoa(size) != n {
		return nil, errPolicyJournal
	}
	r, e := decodePolicyJournal(data[:size])
	if e != nil {
		return nil, errPolicyJournal
	}
	ref, e := decodeBaselineReference([]byte(data[size:]))
	if e != nil {
		return nil, errPolicyJournal
	}
	b := boundPolicyRecord{*r, ref}
	canonical, e := encodeBoundPolicyRecord(b)
	if e != nil || canonical != raw {
		return nil, errPolicyJournal
	}
	return &b, nil
}

// The legacy reader rejects this envelope and the bound reader rejects
// legacy state without a reference. No silent upgrade or repair of old data.
func (j *policyJournal) loadBound() (*boundPolicyRecord, error) {
	raw, present, e := j.readRaw(boundJournalLimit)
	if e != nil || !present {
		return nil, e
	}
	return decodeBoundPolicyRecord(raw)
}

func (j *policyJournal) replaceBound(old *boundPolicyRecord, next boundPolicyRecord) error {
	var oldState *policyRecord
	if old != nil {
		oldState = &old.state
		if old.ref != next.ref {
			return errPolicyJournal
		}
	}
	if !legalJournalChange(oldState, &next.state) {
		return errPolicyJournal
	}
	raw, e := encodeBoundPolicyRecord(next)
	if e != nil {
		return errPolicyJournal
	}
	cur, e := j.loadBound()
	if e != nil || (cur == nil) != (old == nil) || old != nil && *cur != *old {
		return errPolicyJournal
	}
	if e = j.write(raw); e != nil {
		j.poisoned = true
		return errPolicyJournal
	}
	// Do not report a durable transition unless the complete pair is readable.
	cur, e = j.loadBound()
	if e != nil || cur == nil || *cur != next {
		j.poisoned = true
		return errPolicyJournal
	}
	return nil
}
