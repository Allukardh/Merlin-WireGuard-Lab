package coexistence

import "testing"

func TestReadLookup(t *testing.T) {
	const wan = pilotTarget + " via fe80::1 dev wan-test proto ra src 2001:db8::1 metric 1024 pref medium\n"
	const wg = pilotTarget + " dev wgc5 src 2001:db8::2 metric 1024 mark 0x40000000 pref medium\n"
	for _, x := range []struct {
		r    routeResult
		mark uint32
		want routeOutcome
	}{
		{routeResult{0, wan, ""}, 0, routeWAN}, {routeResult{0, wg, ""}, 0x40000000, routeWGC5}, {routeResult{2, "", "RTNETLINK answers: Permission denied\n"}, 0x40000000, routeProhibited},
		{routeResult{1, "", "RTNETLINK answers: Permission denied\n"}, 0, routeUnknown}, {routeResult{2, "", "RTNETLINK answers: Network is unreachable\n"}, 0, routeUnknown}, {routeResult{0, wan, ""}, 0x40000000, routeUnknown}, {routeResult{0, wg, ""}, 0x40000001, routeUnknown}, {routeResult{0, wg + "foreign\n", ""}, 0x40000000, routeUnknown}, {routeResult{0, wan, "warning"}, 0, routeUnknown},
	} {
		if got := readLookup(x.r, x.mark, "wan-test").outcome; got != x.want {
			t.Fatal(got, x.want)
		}
	}
}
func TestReadSelectors(t *testing.T) {
	b, ok := baselineSelectors(v6Base)
	if !ok || b.EarlierLookupReviewed || len(b.Marks) != 3 {
		t.Fatal(b, ok)
	}
	for _, r := range []string{withRows(10001), v6Local + "20: from all lookup 8437\n" + v6Rest, v6Local + "12105: from all fwmark 0x50000/0xf0000 lookup wgc5\n32766: from all lookup main\n", v6Local + "12101: from all fwmark 0x10000/0xffffffff lookup wgc1\n32766: from all lookup main\n"} {
		if _, ok := baselineSelectors(r); ok {
			t.Fatal("unexpected baseline")
		}
	}
}
func TestReadTables(t *testing.T) {
	local := "local ::1 dev lo proto kernel metric 0 pref medium\nlocal 2001:db8::1 dev wgc5 proto kernel metric 0 pref medium\n"
	if !localNoMatch(local) || localNoMatch("") || localNoMatch(local+"local "+pilotTarget+" dev lo\n") || localNoMatch(local+"unknown row\n") {
		t.Fatal("local")
	}
	wg := "::/3 dev wgc5 metric 1024 pref medium\n2000::/4 dev wgc5 metric 1024 pref medium\n3000::/4 dev wgc5 metric 1024 pref medium\nfc00::/7 dev wgc5 metric 1024 pref medium\n"
	if !pilotTableCovers(wg) || pilotTableCovers(wg+"default dev ppp0\n") || pilotTableCovers("fc00::/7 dev wgc5 metric 1024 pref medium\n") || pilotTableCovers(wg+"::/3 dev wgc5 metric 1024 pref medium\n") {
		t.Fatal("table")
	}
}
