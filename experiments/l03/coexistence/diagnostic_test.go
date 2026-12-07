package coexistence

import (
	"context"
	"strings"
	"testing"
)

func TestDiagnosticStages(t *testing.T) {
	for _, tc := range []struct {
		q    readQuery
		want string
	}{{qClient, "outer:client"}, {qDirector, "inventory:director"}, {qFilter6, "inventory:listing_filter6"}, {qAllowed, "baseline:allowed_peer"}, {qLocal, "baseline:local6_table"}} {
		e := readFull(context.Background(), func(ctx context.Context, q readQuery) routeResult {
			if q == tc.q {
				return routeResult{0, "private-fixture\n", ""}
			}
			return outerFixture(ctx, q)
		}, outerLookup)
		if e == nil || e.Error() != tc.want || strings.Contains(e.Error(), "private-fixture") {
			t.Fatal(tc.q, e)
		}
	}
}
func TestDiagnosticQueryNames(t *testing.T) {
	seen := map[string]bool{}
	for q := qBoot; q <= qDefault4; q++ {
		n := queryName(q)
		if n == "unknown_query" || seen[n] {
			t.Fatal(q, n)
		}
		seen[n] = true
	}
	if queryName(0) != "unknown_query" {
		t.Fatal("unknown")
	}
}
