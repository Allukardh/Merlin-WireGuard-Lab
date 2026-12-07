package coexistence

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func extendedFixture(ctx context.Context, q readQuery) routeResult {
	if q <= qBound {
		return fixtureRead(ctx, q)
	}
	var s string
	switch q {
	case qSlotKeys, qSlotMarks:
		for i := 1; i <= 5; i++ {
			v := "off"
			if q == qSlotKeys {
				v = base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(rune('b'+i)), 32)))
				if i == 5 {
					v = strings.TrimSpace(fixtureRead(ctx, qClient).out)
				}
			}
			s += fmt.Sprintf("wgc%d\t%s\n", i, v)
		}
	case qAddresses:
		s = "192.0.2.1/32\n2001:db8::1/128\n"
	case qDirector:
		s = "<1>fixture>192.0.2.2>>WGC1<0>fixture>192.0.2.3>>WGC5"
	case qTables4, qTables6:
		s = "filter\nnat\nmangle\nraw\n"
	case qRules4:
		s = "0: from all lookup local\n32766: from all lookup main\n"
	default:
		s = "-P OUTPUT ACCEPT\n"
	}
	return routeResult{0, s, ""}
}
func TestRAExpiry(t *testing.T) {
	const row = "default via fe80::1 dev wan-test proto ra metric 1024 expires %dsec pref medium\n"
	a, ok := stableRADefault(fmt.Sprintf(row, 877))
	b, ok2 := stableRADefault(fmt.Sprintf(row, 870))
	if !ok || !ok2 || a != b {
		t.Fatal("countdown")
	}
	c, ok := stableRADefault(strings.Replace(fmt.Sprintf(row, 870), "fe80::1", "fe80::2", 1))
	if !ok || a == c {
		t.Fatal("gateway drift")
	}
	for _, bad := range []string{fmt.Sprintf(row, 0), fmt.Sprintf(row, 59), strings.Replace(fmt.Sprintf(row, 900), "proto ra", "proto static", 1), fmt.Sprintf(row, 900) + "extra\n"} {
		if _, ok := stableRADefault(bad); ok {
			t.Fatal("invalid expiry admitted")
		}
	}
}
func TestInventoryScope(t *testing.T) {
	ctx := context.Background()
	if _, e := inventory(ctx, extendedFixture); e != nil {
		t.Fatal(e)
	}
	for q, raw := range map[readQuery]string{
		qSlotKeys: "wgc1 invalid\n", qSlotMarks: "wgc5 0x40000000\n", qAddresses: "192.0.2.1/32\n", qDirector: "<1>fixture>192.0.2.3>>WGC5", qTables4: "filter\n", qTables6: "filter\nnat\nmangle\nraw\nunknown\n", qFilter6: "", qRules4: "",
	} {
		_, e := inventory(ctx, func(ctx context.Context, k readQuery) routeResult {
			if q == k {
				return routeResult{0, raw, ""}
			}
			return extendedFixture(ctx, k)
		})
		if e == nil {
			t.Fatal(q)
		}
	}
}
func TestExtendedDrift(t *testing.T) {
	ctx := context.Background()
	if e := readExtended(ctx, extendedFixture); e != nil {
		t.Fatal(e)
	}
	for _, changed := range []readQuery{qDirector, qFilter4, qMangle6, qRules4} {
		n := 0
		e := readExtended(ctx, func(ctx context.Context, q readQuery) routeResult {
			r := extendedFixture(ctx, q)
			if q == changed {
				n++
				if n == 2 {
					r.out += "\n"
				}
			}
			return r
		})
		if e == nil {
			t.Fatal(changed)
		}
	}
}
func TestOptionalSecurity(t *testing.T) {
	ctx := context.Background()
	for _, loaded := range []bool{false, true} {
		n := 0
		_, e := inventory(ctx, func(ctx context.Context, q readQuery) routeResult {
			r := extendedFixture(ctx, q)
			if loaded && q == qTables6 {
				r.out += "security\n"
			}
			if q == qSecurity6 {
				n++
			}
			return r
		})
		if e != nil || (n == 1) != loaded {
			t.Fatal(loaded, n, e)
		}
	}
}

func TestExtendedClientMismatch(t *testing.T) {
	e := readExtended(context.Background(), func(ctx context.Context, q readQuery) routeResult {
		if q == qClient {
			return routeResult{0, base64.StdEncoding.EncodeToString([]byte(strings.Repeat("z", 32))) + "\n", ""}
		}
		return extendedFixture(ctx, q)
	})
	if e == nil {
		t.Fatal("mismatched inventory and client read")
	}
}

func TestExtendedRACountdown(t *testing.T) {
	n := 877
	e := readExtended(context.Background(), func(ctx context.Context, q readQuery) routeResult {
		if q == qDefault {
			n--
			return routeResult{0, fmt.Sprintf("default via fe80::1 dev wan-test proto ra metric 1024 expires %dsec pref medium\n", n), ""}
		}
		return extendedFixture(ctx, q)
	})
	if e != nil {
		t.Fatal(e)
	}
}

func TestNativeBootRead(t *testing.T) {
	r := nativeRead(context.Background(), qBoot)
	if r.code != 0 || r.err != "" || !bootValid(strings.TrimSpace(r.out)) {
		t.Fatal("boot read unavailable")
	}
}
