package coexistence

import (
	"fmt"
	"strconv"
	"strings"
)

// IPv6 pilot only. The exact grammar is inherited from B49, not yet
// validated for insertion/readback with MWG6. No rule writer is provided.
type RPDBPhase uint8

const (
	RPDBAbsent RPDBPhase = iota
	RPDBBaseGuard
	RPDBGuardPair
	RPDBLookup
)

var pilotRows = map[int]string{
	10000: "10000: from all to 2606:4700:4700::1111 fwmark 0x40000000 iif lo lookup wgc5",
	10001: "10001: from all to 2606:4700:4700::1111 fwmark 0x40000000 iif lo prohibit",
	10002: "10002: from all to 2606:4700:4700::1111 fwmark 0x40000001 iif lo prohibit",
}

// ProjectRPDB strips only exact candidate rows from an independently
// observed listing, retaining all foreign bytes. It classifies shape only;
// an exact foreign object is not ownership. No admission or cleanup receipt.
func ProjectRPDB(raw string) (string, RPDBPhase, error) {
	fail := func() (string, RPDBPhase, error) { return "", RPDBAbsent, fmt.Errorf("unrecognized RPDB shape") }
	if len(raw) == 0 || len(raw) > 256<<10 || !strings.HasSuffix(raw, "\n") {
		return fail()
	}
	var kept strings.Builder
	seen := map[int]bool{}
	last := -1
	count := 0
	for _, line := range strings.SplitAfter(raw, "\n") {
		if line == "" {
			continue
		}
		for _, c := range strings.TrimSuffix(line, "\n") {
			if c < 32 && c != '\t' || c == 127 {
				return fail()
			}
		}
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasSuffix(f[0], ":") {
			return fail()
		}
		p, e := strconv.Atoi(strings.TrimSuffix(f[0], ":"))
		if e != nil || p < 0 || p < last || f[0] != strconv.Itoa(p)+":" {
			return fail()
		}
		last = p
		if want, ok := pilotRows[p]; ok {
			if seen[p] || strings.Join(f, " ") != want {
				return fail()
			}
			seen[p] = true
			continue
		}
		kept.WriteString(line)
		count++
	}
	if count == 0 {
		return fail()
	}
	switch {
	case len(seen) == 0:
		return kept.String(), RPDBAbsent, nil
	case len(seen) == 1 && seen[10001]:
		return kept.String(), RPDBBaseGuard, nil
	case len(seen) == 2 && seen[10001] && seen[10002]:
		return kept.String(), RPDBGuardPair, nil
	case len(seen) == 3:
		return kept.String(), RPDBLookup, nil
	default:
		return fail()
	}
}

// Compare against a separately captured pre-overlay baseline, never an
// expected reconstruction of native rows. Earlier lookup/mark/route and
// packet safety checks remain outside this projection.
func SameRPDBBaseline(before, observed string, phase RPDBPhase) bool {
	b, p, e := ProjectRPDB(before)
	if e != nil || p != RPDBAbsent || b != before {
		return false
	}
	current, p, e := ProjectRPDB(observed)
	return e == nil && p == phase && current == before
}
