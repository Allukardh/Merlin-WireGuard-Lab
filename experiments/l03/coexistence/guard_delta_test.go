package coexistence

import (
	"net/netip"
	"testing"
)

func cells() []Cell {
	// Documentation addresses only; no endpoint is contacted.
	return []Cell{
		{netip.MustParseAddrPort("192.0.2.10:49152"), netip.MustParseAddrPort("198.51.100.1:443")},
		{netip.MustParseAddrPort("[2001:db8::10]:49152"), netip.MustParseAddrPort("[2001:db8:1::1]:443")},
	}
}

func packet(c Cell) Packet {
	return Packet{Local: c.Local, Target: c.Target, TCP: true, RouterOrigin: true, Device: "wgc5", Mark: candidate.Mark}
}

func TestTupleGuardBothFamilies(t *testing.T) {
	for _, c := range cells() {
		for _, mark := range []uint32{candidate.Mark, candidate.Mark | 1, 0, 0x10000, ^uint32(0)} {
			for _, dev := range []string{"wgc5", "wgc1", "wgc2", "wgc3", "wgc4", "ppp0", "eth0", "unknown0"} {
				p := packet(c)
				p.Mark, p.Device = mark, dev
				want := Drop
				if dev == "wgc5" {
					want = IntendedPath
				}
				if c.Evaluate(WrongPathGuard, p) != want || c.Evaluate(AllPathsGuard, p) != Drop {
					t.Fatal("guard mismatch", mark, dev)
				}
			}
		}
	}
}

func TestSelectorLimits(t *testing.T) {
	for _, c := range cells() {
		p := packet(c)
		p.Local = netip.AddrPortFrom(p.Local.Addr(), 49153)
		q := packet(c)
		q.Target = netip.AddrPortFrom(q.Target.Addr(), 444)
		r := packet(c)
		r.TCP = false
		s := packet(c)
		s.RouterOrigin = false
		u := packet(c)
		u.Local = netip.AddrPortFrom(c.Target.Addr(), c.Local.Port())
		for _, changed := range []Packet{p, q, r, s, u} {
			if c.Evaluate(WrongPathGuard, changed) != OutsideSelector {
				t.Fatal("scope widened")
			}
		}
		if c.Evaluate(NoGuard, packet(c)) != Uncertain {
			t.Fatal("missing guard")
		}
		p = packet(c)
		p.Device = ""
		if c.Evaluate(WrongPathGuard, p) != Uncertain {
			t.Fatal("unknown path")
		}
	}
}

func TestGuardInvalidScope(t *testing.T) {
	v4, v6 := cells()[0], cells()[1]
	for _, c := range []Cell{{}, {v4.Local, v6.Target}, {netip.MustParseAddrPort("[::ffff:192.0.2.10]:49152"), v4.Target}, {netip.MustParseAddrPort("[fe80::1%eth0]:49152"), v6.Target}, {v4.Local, netip.AddrPortFrom(v4.Target.Addr(), 80)}, {netip.AddrPortFrom(v4.Local.Addr(), 0), v4.Target}} {
		if c.Evaluate(AllPathsGuard, packet(c)) != Uncertain {
			t.Fatal("invalid scope")
		}
	}
}

func TestRetirementTruthTable(t *testing.T) {
	for bits := 0; bits < 32; bits++ {
		for _, mode := range []GuardMode{NoGuard, WrongPathGuard, AllPathsGuard, 255} {
			r := Retirement{bits&1 != 0, bits&2 != 0, bits&4 != 0, bits&8 != 0, bits&16 != 0, mode}
			if r.MayRemoveGuard() != (bits == 31 && mode == AllPathsGuard) {
				t.Fatal(bits, mode)
			}
		}
	}
}

func TestResidualAfterClose(t *testing.T) {
	for _, c := range cells() {
		p := packet(c)
		p.Mark = 0
		// Residual traffic could use a new peer on the same interface.
		if c.Evaluate(WrongPathGuard, p) != IntendedPath || c.Evaluate(AllPathsGuard, p) != Drop {
			t.Fatal("retirement guard")
		}
		if (Retirement{ExactOwnership: true, SameEnvironment: true, LookupAbsent: true, Closed: true, Guard: AllPathsGuard}).MayRemoveGuard() {
			t.Fatal("close is not quiescence")
		}
	}
}
