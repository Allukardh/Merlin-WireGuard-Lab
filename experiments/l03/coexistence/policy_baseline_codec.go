package coexistence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Private comparison reference, not a live scoped observation or receipt.
// Only the original absent snapshot is serialized. Reparse its raw route
// responses instead of persisting independent, potentially inconsistent enums.
const baselineRecordLimit = 64 << 10

type baselineRouteWire struct {
	Code int
	Out  string
	Err  string
}

type baselineWire struct {
	Version    string
	Boot       string
	Index      uint32
	Structural string
	Rules      string
	WAN        string
	Lookups    [4]baselineRouteWire
}

func (w baselineWire) reference() (policyBaselineEvidence, error) {
	fail := fmt.Errorf("policy_baseline:record")
	if w.Version != "l03-policy-baseline-v1" || !label(w.WAN, 15) || w.WAN == "lo" || strings.HasPrefix(w.WAN, "wgc") || strings.HasPrefix(w.WAN, "tun") || strings.HasPrefix(w.WAN, "ovpn") {
		return policyBaselineEvidence{}, fail
	}
	d, e := hex.DecodeString(w.Structural)
	if e != nil || len(d) != 32 || hex.EncodeToString(d) != w.Structural {
		return policyBaselineEvidence{}, fail
	}
	if _, ok := baselineSelectors(w.Rules); !ok {
		return policyBaselineEvidence{}, fail
	}
	o := scopedPhaseRead{phaseEnvironmentRead{boot: w.Boot, index: w.Index, rawRules: w.Rules}}
	copy(o.structural[:], d)
	for i, r := range w.Lookups {
		if len(r.Out) > 8192 || len(r.Err) > 8192 {
			return policyBaselineEvidence{}, fail
		}
		o.lookups[i] = routeResult{code: r.Code, out: r.Out, err: r.Err}
	}
	r := o.lookups
	o.routes = phaseRouteRead{phase: RPDBAbsent, projected: w.Rules,
		ordinary: readPhaseRoute(r[0], 0, w.WAN), base: readPhaseRoute(r[1], 0x40000000, w.WAN),
		variant: readPhaseRoute(r[2], 0x40000001, w.WAN), bound: readPhaseRoute(r[3], 0x40000000, w.WAN)}
	if o.routes.ordinary.outcome != routeWAN || r[3].code != 2 || r[3].out != "" || (strings.TrimSpace(r[3].err) != "RTNETLINK answers: Network is unreachable" && strings.TrimSpace(r[3].err) != "RTNETLINK answers: Permission denied") {
		return policyBaselineEvidence{}, fail
	}
	for i, v := range []lookupRead{o.routes.base, o.routes.variant} {
		if v.outcome != routeWAN || v.source != o.routes.ordinary.source || (!v.markReported && r[i+1] != r[0]) || phaseWithoutMark(r[i+1].out) != phaseWithoutMark(r[0].out) {
			return policyBaselineEvidence{}, fail
		}
	}
	return newPolicyBaselineEvidence(o)
}

// Canonical payload and checksum detect accidental corruption, not ownership
// or hostile replacement. The eventual journal must bind the payload digest.
func encodeBaselineReference(b policyBaselineEvidence) ([]byte, error) {
	o := b.original
	w := baselineWire{Version: "l03-policy-baseline-v1", Boot: o.boot, Index: o.index, Structural: hex.EncodeToString(o.structural[:]), Rules: o.rawRules, WAN: o.routes.ordinary.device}
	for i, r := range o.lookups {
		w.Lookups[i] = baselineRouteWire{r.code, r.out, r.err}
	}
	payload, e := json.Marshal(w)
	if e != nil || len(payload)+65 > baselineRecordLimit {
		return nil, fmt.Errorf("policy_baseline:encode")
	}
	// Validate the actual serialized bytes, including any UTF-8 normalization.
	var check baselineWire
	if json.Unmarshal(payload, &check) != nil {
		return nil, fmt.Errorf("policy_baseline:encode")
	}
	got, e := check.reference()
	if e != nil || got != b {
		return nil, fmt.Errorf("policy_baseline:encode")
	}
	sum := sha256.Sum256(payload)
	return append(append(payload, '\n'), hex.EncodeToString(sum[:])...), nil
}

func decodeBaselineReference(raw []byte) (policyBaselineEvidence, error) {
	fail := fmt.Errorf("policy_baseline:decode")
	if len(raw) <= 65 || len(raw) > baselineRecordLimit || raw[len(raw)-65] != '\n' {
		return policyBaselineEvidence{}, fail
	}
	payload := raw[:len(raw)-65]
	sum := sha256.Sum256(payload)
	if string(raw[len(raw)-64:]) != hex.EncodeToString(sum[:]) {
		return policyBaselineEvidence{}, fail
	}
	var w baselineWire
	if json.Unmarshal(payload, &w) != nil {
		return policyBaselineEvidence{}, fail
	}
	b, e := w.reference()
	if e != nil {
		return policyBaselineEvidence{}, fail
	}
	canonical, e := encodeBaselineReference(b)
	if e != nil || !bytes.Equal(canonical, raw) {
		return policyBaselineEvidence{}, fail
	}
	return b, nil
}
