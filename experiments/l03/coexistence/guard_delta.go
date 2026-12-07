package coexistence

import "net/netip"

// Model-only adaptation of B49's pilotGuardJump: one reserved TCP tuple
// and WGC5, in either family. No native command or socket capability.
type Cell struct {
	Local, Target netip.AddrPort
}

func (c Cell) valid() bool {
	a, b := c.Local.Addr(), c.Target.Addr()
	return a.IsGlobalUnicast() && b.IsGlobalUnicast() && !a.Is4In6() && !b.Is4In6() &&
		a.Zone() == "" && b.Zone() == "" && a.BitLen() == b.BitLen() && a != b &&
		c.Local.Port() != 0 && c.Target.Port() == 443
}

type GuardMode uint8

const (
	NoGuard GuardMode = iota
	WrongPathGuard
	AllPathsGuard // proposed retirement shape; not an installed rule
)

type Packet struct {
	Local, Target     netip.AddrPort
	TCP, RouterOrigin bool
	Device            string
	Mark              uint32 // deliberately not consulted by tuple guard
}

type Decision uint8

const (
	OutsideSelector Decision = iota // NOT an allow or deny result
	Drop
	IntendedPath // NOT evidence of delivery or correct peer
	Uncertain
)

// Only the modeled first OUTPUT hook is evaluated. In particular, a
// changed tuple, fragmented packet or deleted hook may escape selection.
func (c Cell) Evaluate(mode GuardMode, p Packet) Decision {
	if !c.valid() || mode > AllPathsGuard {
		return Uncertain
	}
	if !p.RouterOrigin || !p.TCP || p.Local != c.Local || p.Target != c.Target {
		return OutsideSelector
	}
	if mode == NoGuard || p.Device == "" {
		return Uncertain
	}
	if mode == AllPathsGuard || p.Device != "wgc5" {
		return Drop
	}
	return IntendedPath
}

// This is a conditional model, NOT a native cleanup receipt. Reuse B49
// ownership and journal implementation in any future adapter. Never infer
// quiescence from close, timeout, elapsed time or absence of packets alone.
type Retirement struct {
	ExactOwnership, SameEnvironment, LookupAbsent, Closed, QuiescenceProven bool
	Guard                                                                   GuardMode
}

func (r Retirement) MayRemoveGuard() bool {
	return r.ExactOwnership && r.SameEnvironment && r.LookupAbsent && r.Closed &&
		r.QuiescenceProven && r.Guard == AllPathsGuard
}
