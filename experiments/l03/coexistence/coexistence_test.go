package coexistence

import "testing"

var candidate = Layout{10000, 10001, 10002, 0x40000000}

// A2f sanitized structural fixture; earlier-lookups premise is synthetic.
func ipv4() Baseline {
	return Baseline{Priorities: []int{0, 20, 11210, 11410, 11610, 11611, 12215, 12216, 12217, 12217, 32766, 32767}, EarlierLookupReviewed: true}
}
func ipv6() Baseline {
	return Baseline{Priorities: []int{0, 12101, 12102, 12103, 32766}, Marks: []Selector{{0x10000, 0xf0000}, {0x20000, 0xf0000}, {0x30000, 0xf0000}}, EarlierLookupReviewed: true}
}
func TestObservedLayoutFixture(t *testing.T) {
	for _, b := range []Baseline{ipv4(), ipv6()} {
		if err := CheckLayout(b, candidate); err != nil {
			t.Fatal(err)
		}
	}
}
func TestPriorityConflicts(t *testing.T) {
	for _, p := range []int{10000, 10001, 10002} {
		b := ipv6()
		b.Priorities = append(b.Priorities, p)
		if CheckLayout(b, candidate) == nil {
			t.Fatal(p)
		}
	}
}
func TestMarkConflicts(t *testing.T) {
	for _, s := range []Selector{{0x40000000, 0xff000000}, {0x40000001, 0xffffffff}, {0, 0}, {0, 0xf0000}, {0x80000000, 0xf0000}} {
		b := ipv6()
		b.Marks = append(b.Marks, s)
		if CheckLayout(b, candidate) == nil {
			t.Fatal(s)
		}
	}
}
func TestUnknownEarlierLookup(t *testing.T) {
	b := ipv4()
	b.EarlierLookupReviewed = false
	if CheckLayout(b, candidate) == nil {
		t.Fatal("unknown admitted")
	}
}
func TestInvalidLayout(t *testing.T) {
	for _, l := range []Layout{{10001, 10000, 10002, 0x40000000}, {10000, 10001, 10001, 0x40000000}, {10000, 10001, 32766, 0x40000000}, {10000, 10001, 10002, 1}, {10000, 10001, 10002, 0}} {
		if CheckLayout(ipv6(), l) == nil {
			t.Fatal(l)
		}
	}
}
func TestLowBit(t *testing.T) {
	for _, s := range ipv6().Marks {
		for _, m := range []uint32{candidate.Mark, candidate.Mark | 1} {
			if s.Intersects(Selector{m, ^uint32(0)}) {
				t.Fatal(s, m)
			}
		}
	}
}
