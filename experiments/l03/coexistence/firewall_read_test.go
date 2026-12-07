package coexistence

import (
	"context"
	"strings"
	"testing"
)

func firewallFixture(table string) string {
	switch table {
	case "filter", "security":
		return "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-N TEST\n-A OUTPUT -j TEST\n-A TEST -m comment --comment \"fixture with spaces\" -j RETURN\n"
	case "nat":
		return "-P PREROUTING ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n"
	case "raw":
		return "-P PREROUTING ACCEPT\n-P OUTPUT ACCEPT\n"
	case "mangle":
		return "-P PREROUTING ACCEPT\n-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n"
	}
	return ""
}
func TestFirewallComplete(t *testing.T) {
	for _, table := range []string{"filter", "security", "nat", "raw", "mangle"} {
		if !completeFirewall(table, firewallFixture(table)) {
			t.Fatal(table)
		}
	}
	if !completeFirewall("nat", firewallFixture("nat")+"-P INPUT ACCEPT\n") {
		t.Fatal("optional input")
	}
}
func TestFirewallRejectsMalformed(t *testing.T) {
	raw := firewallFixture("filter")
	for _, s := range []string{"-P OUTPUT ACCEPT\n", strings.TrimSuffix(raw, "\n"), raw + "-A UNKNOWN -j DROP\n", raw + "-P OUTPUT ACCEPT\n", raw + "-N INPUT\n", raw + "-A TEST -m comment --comment \"unfinished\n", raw + "-A TEST -j DROP\\\n", raw + "-A TEST \x00\n"} {
		if completeFirewall("filter", s) {
			t.Fatal("invalid listing accepted")
		}
	}
}
func TestFullRejectsIncompleteFirewall(t *testing.T) {
	for _, q := range []readQuery{qFilter4, qMangle4, qRaw6, qNat6} {
		e := readFull(context.Background(), func(ctx context.Context, k readQuery) routeResult {
			if k == q {
				return routeResult{0, "-P OUTPUT ACCEPT\n", ""}
			}
			return outerFixture(ctx, k)
		}, outerLookup)
		if e == nil {
			t.Fatal(q)
		}
	}
}
