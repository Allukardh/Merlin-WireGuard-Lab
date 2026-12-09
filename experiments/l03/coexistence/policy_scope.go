package coexistence

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// A deliberately narrow check of the observed no-socket pilot environment.
// This does not evaluate packet verdicts or establish absence of mark users.
func emptyOutput(table, raw string) bool {
	if !completeFirewall(table, raw) {
		return false
	}
	policy := false
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[1] != "OUTPUT" {
			continue
		}
		if len(f) != 3 || f[0] != "-P" || f[2] != "ACCEPT" || policy {
			return false
		}
		policy = true
	}
	return policy
}

// IPv4 is not modified by this IPv6 pilot. Recognize only the historical
// local/main/default, early table 8437, and paired source Director shape.
// No claim about contents/ownership of 8437 or IPv4 packet delivery.
func sourcePolicy4(raw string) bool {
	if len(raw) == 0 || len(raw) > 256<<10 || !strings.HasSuffix(raw, "\n") {
		return false
	}
	rows := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	if len(rows) < 3 || strings.Join(strings.Fields(rows[0]), " ") != "0: from all lookup local" || strings.Join(strings.Fields(rows[len(rows)-2]), " ") != "32766: from all lookup main" || strings.Join(strings.Fields(rows[len(rows)-1]), " ") != "32767: from all lookup default" {
		return false
	}
	lookups, guards := map[netip.Addr]int{}, map[netip.Addr]int{}
	earlier := false
	last := 0
	for _, line := range rows[1 : len(rows)-2] {
		for _, c := range line {
			if c < 32 && c != '\t' || c == 127 {
				return false
			}
		}
		f := strings.Fields(line)
		if len(f) < 4 || f[1] != "from" {
			return false
		}
		p, e := strconv.Atoi(strings.TrimSuffix(f[0], ":"))
		if e != nil || f[0] != strconv.Itoa(p)+":" || p <= 0 || p < last || p >= 32766 {
			return false
		}
		last = p
		if p == 20 && strings.Join(f, " ") == "20: from all lookup 8437" && !earlier {
			earlier = true
			continue
		}
		a, e := netip.ParseAddr(f[2])
		if e != nil {
			pr, err := netip.ParsePrefix(f[2])
			if err != nil || pr.Bits() != 32 {
				return false
			}
			a = pr.Addr()
		}
		if !a.Is4() || !a.IsGlobalUnicast() {
			return false
		}
		switch {
		case len(f) == 5 && f[3] == "lookup" && len(f[4]) == 4 && strings.HasPrefix(f[4], "wgc") && f[4][3] >= '1' && f[4][3] <= '4':
			if lookups[a] != 0 {
				return false
			}
			lookups[a] = p
		case len(f) == 4 && f[3] == "prohibit":
			if guards[a] != 0 {
				return false
			}
			guards[a] = p
		default:
			return false
		}
	}
	if len(lookups) != len(guards) {
		return false
	}
	for a, p := range lookups {
		if guards[a] <= p {
			return false
		}
	}
	return true
}

// Refuse unexpected OUTPUT shape in raw/mangle/nat (and security when
// loaded). Filter remains structural only; no packet is sent in this pilot.
func policyOnlyCheck(q readQuery, r routeResult) bool {
	if q == qRules4 {
		return r.code == 0 && r.err == "" && sourcePolicy4(r.out)
	}
	switch q {
	case qNat4, qMangle4, qRaw4, qSecurity4, qNat6, qMangle6, qRaw6, qSecurity6:
		return r.code == 0 && r.err == "" && emptyOutput(firewallQueryTable(q), r.out)
	}
	return true
}

// A separate private evidence type avoids accidentally passing an unscoped
// phase capture to baseline comparison. It is not an exclusion grant.
type scopedPhaseRead struct{ phaseEnvironmentRead }

// Apply the same bounded scope checks in every phase, including recovery.
// This evidence is intentionally separate from policyObservation: the
// structural digest is not the B5 invariant and scope is not exclusive.
func observeScopedEvidence(ctx context.Context, p readPort, outer outerPort, wan phaseWANRead) (phaseEvidence, error) {
	if p == nil {
		return phaseEvidence{}, fmt.Errorf("policy_scope:reader")
	}
	rejected := ""
	o, e := observePhaseEvidence(ctx, func(ctx context.Context, q readQuery) routeResult {
		r := p(ctx, q)
		if !policyOnlyCheck(q, r) {
			if rejected == "" {
				rejected = queryName(q)
			}
			return routeResult{code: -1}
		}
		return r
	}, outer, wan)
	if rejected != "" {
		return phaseEvidence{}, fmt.Errorf("policy_scope:%s", rejected)
	}
	if e != nil {
		return phaseEvidence{}, e
	}
	return o, nil
}

func observeScopedPhase(ctx context.Context, p readPort, outer outerPort, wan phaseWANRead) (scopedPhaseRead, error) {
	o, e := observeScopedEvidence(ctx, p, outer, wan)
	return scopedPhaseRead{o.environment}, e
}

func observePolicyBaseline(ctx context.Context, p readPort, outer outerPort, wan phaseWANRead) error {
	o, e := observeScopedPhase(ctx, p, outer, wan)
	if e != nil {
		return e
	}
	if o.routes.phase != RPDBAbsent {
		return fmt.Errorf("policy_scope:overlay_present")
	}
	return nil
}
