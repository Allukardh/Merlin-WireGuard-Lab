package coexistence

import (
	"context"
	"strings"
	"testing"
)

// B6b.5 physical shape, sanitized gateway/source/device, no real address
// or router identity. Three successful route-get replies were identical.
const merlinUnreported = pilotTarget + " via fe80::1 dev wan-test proto ra src 2001:db8::9 metric 1024 pref medium\n"

func TestMerlinBaselineMarkPresentation(t *testing.T) {
	ordinary := routeResult{0, merlinUnreported, ""}
	for _, mark := range []uint32{0x40000000, 0x40000001} {
		got := readBaselineMarkedLookup(ordinary, ordinary, mark, "wan-test")
		if got.outcome != routeWAN || got.markReported {
			t.Fatal("missing token is not a reported mark")
		}
		if got := readLookup(ordinary, mark, "wan-test"); got.outcome != routeUnknown {
			t.Fatal("strict parser changed")
		}
	}
	marked := routeResult{0, strings.Replace(merlinUnreported, "pref medium", "mark 0x40000000 pref medium", 1), ""}
	if got := readBaselineMarkedLookup(marked, ordinary, 0x40000000, "wan-test"); got.outcome != routeWAN || !got.markReported {
		t.Fatal("explicit correct mark lost")
	}
}

func TestMerlinMarkOmissionRejectedOutsideExactBaseline(t *testing.T) {
	ordinary := routeResult{0, merlinUnreported, ""}
	for _, bad := range []routeResult{
		{0, strings.Replace(merlinUnreported, "fe80::1", "fe80::2", 1), ""},
		{0, strings.Replace(merlinUnreported, "2001:db8::9", "2001:db8::8", 1), ""},
		{0, strings.Replace(merlinUnreported, "wan-test", "wgc5", 1), ""},
		{0, strings.Replace(merlinUnreported, "pref medium", "mark 0x40000001 pref medium", 1), ""},
		{0, strings.Replace(merlinUnreported, "pref medium", "mark 0 pref medium", 1), ""},
		{2, "", "RTNETLINK answers: Network is unreachable\n"},
		{0, merlinUnreported, "warning"},
	} {
		if got := readBaselineMarkedLookup(bad, ordinary, 0x40000000, "wan-test"); got.outcome != routeUnknown {
			t.Fatal("unexpected acceptance", got.outcome)
		}
	}
	for _, bad := range []routeResult{
		{0, strings.Replace(merlinUnreported, "wan-test", "wgc5", 1), ""},
		{0, strings.Replace(merlinUnreported, "pref medium", "mark 0 pref medium", 1), ""},
		{2, merlinUnreported, ""},
	} {
		if got := readBaselineMarkedLookup(bad, bad, 0x40000000, "wan-test"); got.outcome != routeUnknown {
			t.Fatal("matching invalid result accepted")
		}
	}
	if got := readBaselineMarkedLookup(ordinary, ordinary, 0x10000, "wan-test"); got.outcome != routeUnknown {
		t.Fatal("outside pilot")
	}
}

func merlinFixture(ctx context.Context, q readQuery) routeResult {
	switch q {
	case qOrdinary, qBase, qVariant:
		return routeResult{0, merlinUnreported, ""}
	default:
		return outerFixture(ctx, q)
	}
}

func TestMerlinFullAuditFixture(t *testing.T) {
	if e := readFull(context.Background(), merlinFixture, outerLookup); e != nil {
		t.Fatal(e)
	}
}

func TestMerlinMarkPresentationDrift(t *testing.T) {
	n := 0
	_, e := readBaseline(context.Background(), func(ctx context.Context, q readQuery) routeResult {
		r := merlinFixture(ctx, q)
		if q == qBase {
			n++
			if n == 2 {
				r.out = strings.Replace(r.out, "pref medium", "mark 0x40000000 pref medium", 1)
			}
		}
		return r
	})
	if e == nil || e.Error() != "baseline:snapshot_drift" {
		t.Fatal(e)
	}
}
