package coexistence

import (
	"strings"
	"testing"
)

// A2f observed public policy structure, with exact spacing preserved.
const v6Local = "0:\tfrom all lookup local\n"
const v6Rest = "12101:\tfrom all fwmark 0x10000/0xf0000 lookup wgc1\n12102:\tfrom all fwmark 0x20000/0xf0000 lookup wgc2\n12103:\tfrom all fwmark 0x30000/0xf0000 lookup wgc3\n32766:\tfrom all lookup main\n"
const v6Base = v6Local + v6Rest

func withRows(priorities ...int) string {
	s := v6Local
	for _, p := range priorities {
		s += strings.Replace(pilotRows[p], ": ", ":\t", 1) + "\n"
	}
	return s + v6Rest
}
func TestRPDBProjectionPhases(t *testing.T) {
	for _, x := range []struct {
		raw   string
		phase RPDBPhase
	}{{v6Base, RPDBAbsent}, {withRows(10001), RPDBBaseGuard}, {withRows(10001, 10002), RPDBGuardPair}, {withRows(10000, 10001, 10002), RPDBLookup}} {
		b, p, e := ProjectRPDB(x.raw)
		if e != nil || b != v6Base || p != x.phase || !SameRPDBBaseline(v6Base, x.raw, x.phase) {
			t.Fatal(x.phase, b, p, e)
		}
	}
}
func TestRPDBProjectionRejectsPartialOrForeign(t *testing.T) {
	active := withRows(10000, 10001, 10002)
	for _, raw := range []string{withRows(10000), withRows(10002), withRows(10000, 10001), withRows(10001, 10001), withRows(10002, 10001), strings.Replace(active, "lookup wgc5", "lookup wgc4", 1), strings.Replace(active, "0x40000001", "0x40000001/0xff000000", 1), strings.Replace(active, "iif lo", "iif br0", 1), strings.Replace(active, "prohibit", "blackhole", 1), strings.TrimSuffix(active, "\n"), strings.Replace(active, "10000:", "10000:\x00", 1)} {
		if _, _, e := ProjectRPDB(raw); e == nil {
			t.Fatal("accepted", raw)
		}
	}
}
func TestRPDBProjectionPreservesForeignAndDrift(t *testing.T) {
	active := withRows(10000, 10001, 10002)
	for _, raw := range []string{strings.Replace(active, "lookup wgc2", "lookup wgc4", 1), strings.Replace(active, "12102:\t", "12102:  ", 1), strings.Replace(active, v6Rest, "12100: from all lookup foreign\n"+v6Rest, 1), strings.Replace(active, v6Local, v6Local+"20: from all lookup 8437\n", 1)} {
		if _, _, e := ProjectRPDB(raw); e != nil {
			t.Fatal(e)
		}
		if SameRPDBBaseline(v6Base, raw, RPDBLookup) {
			t.Fatal("drift erased")
		}
	}
	if SameRPDBBaseline(active, active, RPDBLookup) || SameRPDBBaseline(v6Base, active, RPDBGuardPair) {
		t.Fatal("invalid baseline or phase")
	}
}
