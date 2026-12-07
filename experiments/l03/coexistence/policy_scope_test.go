package coexistence

import (
	"context"
	"strings"
	"testing"
)

func TestSourcePolicy4Scope(t *testing.T) {
	raw := "0: from all lookup local\n20: from all lookup 8437\n11210: from 192.0.2.1 lookup wgc1\n11410: from 192.0.2.2/32 lookup wgc2\n12217: from 192.0.2.1 prohibit\n12217: from 192.0.2.2 prohibit\n32766: from all lookup main\n32767: from all lookup default\n"
	if !sourcePolicy4(raw) {
		t.Fatal("observed shape")
	}
	for _, s := range []string{
		strings.Replace(raw, "lookup wgc1", "lookup wgc5", 1), strings.Replace(raw, "from 192.0.2.1 lookup", "from all fwmark 0x40000000 lookup", 1), strings.Replace(raw, "12217: from 192.0.2.1 prohibit\n", "", 1), strings.Replace(raw, "from 192.0.2.2/32", "from 192.0.2.0/24", 1), strings.Replace(raw, "lookup 8437", "lookup 8438", 1), strings.Replace(raw, "12217: from 192.0.2.2", "1000: from 192.0.2.2", 1), strings.TrimSuffix(raw, "\n"),
	} {
		if sourcePolicy4(s) {
			t.Fatal("unexpected shape", s)
		}
	}
}
func TestEmptyOutputScope(t *testing.T) {
	for _, tab := range []string{"raw", "nat", "mangle", "security"} {
		raw := firewallFixture(tab)
		if tab == "security" {
			raw = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"
		}
		if !emptyOutput(tab, raw) {
			t.Fatal(tab)
		}
		for _, s := range []string{raw + "-A OUTPUT -j DROP\n", raw + "-A OUTPUT -j MARK --set-xmark 0x40000000/0xffffffff\n", strings.Replace(raw, "-P OUTPUT ACCEPT", "-P OUTPUT DROP", 1), "-P OUTPUT ACCEPT\n"} {
			if emptyOutput(tab, s) {
				t.Fatal(tab, s)
			}
		}
	}
	raw := firewallFixture("mangle") + "-A PREROUTING -i wgc5 -j MARK --set-xmark 0x1/0x1\n"
	if !emptyOutput("mangle", raw) {
		t.Fatal("unrelated ingress")
	}
}
func policyScopeFixture(phase RPDBPhase, v6 bool) readPort {
	p := envFixture(phase, v6)
	return func(ctx context.Context, q readQuery) routeResult {
		r := p(ctx, q)
		if q == qRules4 {
			r.out += "32767: from all lookup default\n"
		}
		return r
	}
}
func TestPolicyBaselineScope(t *testing.T) {
	ctx := context.Background()
	for _, v6 := range []bool{false, true} {
		if e := observePolicyBaseline(ctx, policyScopeFixture(RPDBAbsent, v6), envOuter, envWAN); e != nil {
			t.Fatal(e)
		}
	}
	for _, phase := range []RPDBPhase{RPDBBaseGuard, RPDBGuardPair, RPDBLookup} {
		if e := observePolicyBaseline(ctx, policyScopeFixture(phase, false), envOuter, envWAN); e == nil || e.Error() != "policy_scope:overlay_present" {
			t.Fatal(phase, e)
		}
	}
	for _, q := range []readQuery{qRules4, qNat4, qMangle6, qRaw6} {
		p := policyScopeFixture(RPDBAbsent, false)
		e := observePolicyBaseline(ctx, func(ctx context.Context, k readQuery) routeResult {
			r := p(ctx, k)
			if k == q {
				r.out += "-A OUTPUT -j DROP\n"
			}
			return r
		}, envOuter, envWAN)
		if e == nil || e.Error() != "policy_scope:"+queryName(q) {
			t.Fatal(q, e)
		}
	}
}
