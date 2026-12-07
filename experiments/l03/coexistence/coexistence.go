// Package coexistence models only the new RPDB layout delta against B49.
// It cannot install rules, approve a socket, or prove packet containment.
package coexistence

import "fmt"

type Selector struct{ Value, Mask uint32 }

// Intersects reports whether any mark can match both masked selectors.
// The selectors must have canonical values; zero mask is wildcard.
func (s Selector) Intersects(t Selector) bool {
	return ((s.Value ^ t.Value) & s.Mask & t.Mask) == 0
}

type Baseline struct {
	Priorities []int
	Marks      []Selector
	// EarlierLookupReviewed is a fixture premise, NOT a native proof.
	// Includes the local table and any other earlier lookup (e.g. 8437).
	EarlierLookupReviewed bool
}

type Layout struct {
	Lookup, Guard, VariantGuard int
	Mark                        uint32
}

// CheckLayout checks the candidate's full-mask mark and low-bit variant,
// and priority availability. Other rule predicates, firewall rewrites,
// route coverage, and native ownership require separate evidence.
func CheckLayout(b Baseline, l Layout) error {
	if !b.EarlierLookupReviewed || len(b.Priorities) == 0 || l.Lookup <= 0 || l.Lookup >= l.Guard || l.Guard >= l.VariantGuard || l.VariantGuard >= 32766 || l.Mark == 0 || l.Mark&1 != 0 {
		return fmt.Errorf("invalid or unreviewed layout")
	}
	for _, p := range b.Priorities {
		if p < 0 || p == l.Lookup || p == l.Guard || p == l.VariantGuard {
			return fmt.Errorf("priority collision")
		}
	}
	for _, s := range b.Marks {
		if s.Value & ^s.Mask != 0 {
			return fmt.Errorf("noncanonical selector")
		}
		if s.Intersects(Selector{l.Mark, ^uint32(0)}) || s.Intersects(Selector{l.Mark | 1, ^uint32(0)}) {
			return fmt.Errorf("mark overlap")
		}
	}
	return nil
}
