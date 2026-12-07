package coexistence

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

func outerFixture(ctx context.Context, q readQuery) routeResult {
	if q == qDefault4 {
		return routeResult{0, "default via 192.0.2.254 dev wan4-test\n", ""}
	}
	if table := firewallQueryTable(q); table != "" {
		return routeResult{0, firewallFixture(table), ""}
	}
	return extendedFixture(ctx, q)
}
func outerLookup(_ context.Context, a netip.Addr) routeResult {
	if a.Is4() {
		return routeResult{0, a.String() + " via 192.0.2.254 dev wan4-test src 198.51.100.2 uid 0\n    cache\n", ""}
	}
	return routeResult{0, a.String() + " via fe80::1 dev wan-test src 2001:db8::9 metric 1024 pref medium\n", ""}
}
func TestOuterFamilies(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		p := func(ctx context.Context, q readQuery) routeResult {
			r := outerFixture(ctx, q)
			if v6 && q == qEndpoints {
				r.out = strings.Replace(r.out, "192.0.2.1:51820", "[2001:db8:2::1]:51820", 1)
			}
			return r
		}
		if e := readFull(context.Background(), p, outerLookup); e != nil {
			t.Fatal(v6, e)
		}
	}
}
func TestOuterRejectsWrongPath(t *testing.T) {
	for _, edit := range []func(string) string{
		func(s string) string { return strings.Replace(s, "wan4-test", "wgc5", 1) },
		func(s string) string { return strings.Replace(s, "198.51.100.2", "192.0.2.1", 1) },
		func(s string) string { return strings.Replace(s, "192.0.2.1 via", "192.0.2.2 via", 1) },
		func(s string) string { return s + "foreign\n" },
	} {
		_, e := captureOuter(context.Background(), outerFixture, func(ctx context.Context, a netip.Addr) routeResult {
			r := outerLookup(ctx, a)
			r.out = edit(r.out)
			return r
		})
		if e == nil {
			t.Fatal("invalid path")
		}
	}
}
func TestOuterEndpointDrift(t *testing.T) {
	for _, changed := range []readQuery{qEndpoints, qPeers, qMark, qAddresses, qDefault4} {
		n := 0
		e := readFull(context.Background(), func(ctx context.Context, q readQuery) routeResult {
			r := outerFixture(ctx, q)
			if q == changed {
				n++
				if n == 2 {
					r.out += "\n"
				}
			}
			return r
		}, outerLookup)
		if e == nil {
			t.Fatal(changed)
		}
	}
}
func TestOuterCrossSnapshot(t *testing.T) {
	n := 0
	e := readFull(context.Background(), outerFixture, func(ctx context.Context, a netip.Addr) routeResult {
		n++
		r := outerLookup(ctx, a)
		if n == 2 {
			r.out = strings.Replace(r.out, "198.51.100.2", "198.51.100.3", 1)
		}
		return r
	})
	if e == nil {
		t.Fatal("outer source drift")
	}
}

func TestOuterGatewayDrift(t *testing.T) {
	n := 0
	e := readFull(context.Background(), outerFixture, func(ctx context.Context, a netip.Addr) routeResult {
		n++
		r := outerLookup(ctx, a)
		if n == 2 {
			r.out = strings.Replace(r.out, "192.0.2.254", "192.0.2.253", 1)
		}
		return r
	})
	if e == nil {
		t.Fatal("gateway drift")
	}
}
