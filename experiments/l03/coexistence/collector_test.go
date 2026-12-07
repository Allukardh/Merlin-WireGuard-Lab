package coexistence

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

func fixtureRead(_ context.Context, q readQuery) routeResult {
	client := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	peer := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	m := map[readQuery]string{qBoot: "12345678-1234-1234-1234-123456789abc\n", qIndex: "5\n", qRules: v6Base, qLocal: "local ::1 dev lo proto kernel metric 0 pref medium\n", qTunnel: "2000::/3 dev wgc5 metric 1024 pref medium\n", qDefault: "default via fe80::1 dev wan-test proto ra metric 1024 pref medium\n", qClient: client + "\n", qPeers: peer + "\n", qEndpoints: peer + "\t192.0.2.1:51820\n", qAllowed: peer + "\t0.0.0.0/0 ::/0\n", qMark: "off\n", qOrdinary: pilotTarget + " dev wan-test src 2001:db8::1 metric 1024 pref medium\n", qBase: pilotTarget + " dev wan-test src 2001:db8::1 metric 1024 mark 0x40000000 pref medium\n", qVariant: pilotTarget + " dev wan-test src 2001:db8::1 metric 1024 mark 0x40000001 pref medium\n"}
	if q == qBound {
		return routeResult{2, "", "RTNETLINK answers: Network is unreachable\n"}
	}
	return routeResult{0, m[q], ""}
}
func TestReadBaseline(t *testing.T) {
	b, e := readBaseline(context.Background(), fixtureRead)
	if e != nil || b.index != 5 || b.ordinary != routeWAN || b.bound != routeUnknown {
		t.Fatal(b, e)
	}
}
func TestReadBaselineMissingOrDrift(t *testing.T) {
	for q := qBoot; q <= qVariant; q++ {
		_, e := readBaseline(context.Background(), func(ctx context.Context, k readQuery) routeResult {
			if q == k {
				return routeResult{code: -1}
			}
			return fixtureRead(ctx, k)
		})
		if e == nil {
			t.Fatal(q)
		}
	}
	n := 0
	_, e := readBaseline(context.Background(), func(ctx context.Context, q readQuery) routeResult {
		r := fixtureRead(ctx, q)
		if q == qIndex {
			n++
			if n == 2 {
				r.out = "6\n"
			}
		}
		return r
	})
	if e == nil {
		t.Fatal("drift")
	}
}
func TestNativeReadRejectsUnknown(t *testing.T) {
	if r := nativeRead(context.Background(), 0); r.code != -1 {
		t.Fatal("unexpected query")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := nativeRead(ctx, qBoot); r.code != -1 {
		t.Fatal("cancelled query")
	}
}
