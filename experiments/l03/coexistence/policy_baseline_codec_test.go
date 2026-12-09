package coexistence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestBaselineReferenceCodecRoundTrip(t *testing.T) {
	for _, outer6 := range []bool{false, true} {
		b, e := newPolicyBaselineEvidence(scopedFixture(t, RPDBAbsent, outer6))
		if e != nil {
			t.Fatal(e)
		}
		raw, e := encodeBaselineReference(b)
		if e != nil {
			t.Fatal(e)
		}
		got, e := decodeBaselineReference(raw)
		if e != nil || got != b {
			t.Fatal("round trip", e)
		}
		for phase := RPDBAbsent; phase <= RPDBLookup; phase++ {
			if e := got.compare(scopedFixture(t, phase, outer6), phase); e != nil {
				t.Fatal(phase, e)
			}
		}
	}
}

func baselineReseal(payload []byte) []byte {
	sum := sha256.Sum256(payload)
	return append(append(bytes.Clone(payload), '\n'), hex.EncodeToString(sum[:])...)
}

func TestBaselineReferenceCodecRejectsCorruption(t *testing.T) {
	b, _ := newPolicyBaselineEvidence(scopedFixture(t, RPDBAbsent, false))
	raw, e := encodeBaselineReference(b)
	if e != nil {
		t.Fatal(e)
	}
	payload := raw[:len(raw)-65]
	changed := bytes.Clone(raw)
	changed[10] ^= 1
	for _, bad := range [][]byte{nil, changed, raw[:len(raw)-1], append(bytes.Clone(raw), '\n'), bytes.Repeat([]byte{'x'}, baselineRecordLimit+1), baselineReseal(append([]byte{' '}, payload...)), baselineReseal(bytes.Replace(payload, []byte(`"Index":5`), []byte(`"Index":0`), 1)), baselineReseal(bytes.Replace(payload, []byte(`"Index":5`), []byte(`"Index":5,"Index":5`), 1)), baselineReseal(bytes.Replace(payload, []byte("Network is unreachable"), []byte("Unexpected failure"), 1))} {
		if _, e := decodeBaselineReference(bad); e == nil {
			t.Fatal("accepted corrupt or noncanonical reference")
		}
	}
}

func TestBaselineReferenceCodecRefusesInconsistentEvidence(t *testing.T) {
	b, _ := newPolicyBaselineEvidence(scopedFixture(t, RPDBAbsent, false))
	for _, mutate := range []func(*policyBaselineEvidence){
		func(b *policyBaselineEvidence) {
			b.original.routes.base.markReported = !b.original.routes.base.markReported
		},
		func(b *policyBaselineEvidence) { b.original.lookups[1] = routeResult{} },
		func(b *policyBaselineEvidence) { b.original.routes.phase = RPDBLookup },
		func(b *policyBaselineEvidence) { b.original.boot = "" },
		func(b *policyBaselineEvidence) { b.original.structural = [32]byte{} },
	} {
		bad := b
		mutate(&bad)
		if _, e := encodeBaselineReference(bad); e == nil {
			t.Fatal("inconsistent reference encoded")
		}
	}
}
