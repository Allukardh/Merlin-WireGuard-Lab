package coexistence

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Additional observations, not ownership, firewall semantics or admission.
const (
	qSlotKeys readQuery = qBound + 1 + iota
	qSlotMarks
	qAddresses
	qDirector
	qTables4
	qTables6
	qFilter4
	qNat4
	qMangle4
	qRaw4
	qSecurity4
	qFilter6
	qNat6
	qMangle6
	qRaw6
	qSecurity6
	qRules4
)

// Normalize only a finite, sufficiently live RA default lifetime. All other
// fields remain byte-exact. A refresh is allowed, not a change of gateway.
func stableRADefault(raw string) (string, bool) {
	f := strings.Fields(raw)
	if !strings.Contains(raw, "expires") {
		return raw, true
	}
	if len(f) != 13 || f[0] != "default" || f[1] != "via" || f[3] != "dev" || f[5] != "proto" || f[6] != "ra" || f[7] != "metric" || f[9] != "expires" || f[11] != "pref" || !label(f[4], 15) || strings.Join(f, " ")+"\n" != raw {
		return "", false
	}
	gateway, e := netip.ParseAddr(f[2])
	if e != nil || !gateway.Is6() || !gateway.IsLinkLocalUnicast() || gateway.Zone() != "" {
		return "", false
	}
	if _, e := strconv.ParseUint(f[8], 10, 32); e != nil {
		return "", false
	}
	if !strings.HasSuffix(f[10], "sec") || (f[12] != "low" && f[12] != "medium" && f[12] != "high") {
		return "", false
	}
	n, e := strconv.ParseUint(strings.TrimSuffix(f[10], "sec"), 10, 32)
	if e != nil || n < 60 {
		return "", false
	}
	f[10] = "live"
	return strings.Join(f, " ") + "\n", true
}

func slotValues(raw string, key bool) (map[string]string, bool) {
	m, seen := map[string]string{}, map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || len(f[0]) != 4 || !strings.HasPrefix(f[0], "wgc") || f[0][3] < '1' || f[0][3] > '5' || m[f[0]] != "" {
			return nil, false
		}
		if key {
			if singleKey(f[1]) == "" || seen[f[1]] {
				return nil, false
			}
			seen[f[1]] = true
		} else if f[1] != "off" {
			return nil, false // unfamiliar transport mark remains HOLD
		}
		m[f[0]] = f[1]
	}
	return m, len(m) == 5
}

// Input is a native adapter's UP interface address inventory, one prefix
// per row, not an arbitrary route's selected source.
func dualStack(raw string) bool {
	v4, v6 := 0, 0
	for _, s := range strings.Fields(raw) {
		p, e := netip.ParsePrefix(s)
		if e != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" {
			return false
		}
		if !p.Addr().IsGlobalUnicast() {
			continue
		}
		if p.Addr().Is4() {
			v4++
		} else {
			v6++
		}
	}
	return v4 == 1 && v6 == 1
}

// Same Director grammar used by the earlier probe, rejecting unknown rows.
func directorFree(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return true
	}
	if raw[0] != '<' {
		return false
	}
	for _, line := range strings.Split(raw[1:], "<") {
		f := strings.Split(line, ">")
		if len(f) != 5 || (f[0] != "0" && f[0] != "1") {
			return false
		}
		t := f[4]
		if t != "WAN" && !(len(t) == 4 && strings.HasPrefix(t, "WGC") && t[3] >= '1' && t[3] <= '5') && !(len(t) == 5 && strings.HasPrefix(t, "OVPN") && t[4] >= '1' && t[4] <= '5') {
			return false
		}
		if t == "WGC5" && f[0] == "1" {
			return false
		}
	}
	return true
}

func loadedTables(raw string) (bool, bool) {
	m := map[string]bool{}
	for _, s := range strings.Fields(raw) {
		if m[s] || (s != "filter" && s != "nat" && s != "mangle" && s != "raw" && s != "security") {
			return false, false
		}
		m[s] = true
	}
	return m["security"], m["filter"] && m["nat"] && m["mangle"] && m["raw"]
}

// Framed snapshots are private; no raw strings or digests leave the collector.
type inventoryRead struct {
	digest [32]byte
	client string // private, never rendered
}

func inventory(ctx context.Context, p readPort) (inventoryRead, error) {
	var digest [32]byte
	fail := func(check string) (inventoryRead, error) {
		return inventoryRead{}, fmt.Errorf("inventory:%s", check)
	}
	h := sha256.New()
	read := func(q readQuery) (string, bool) {
		if ctx.Err() != nil {
			return "", false
		}
		r := p(ctx, q)
		if ctx.Err() != nil || r.code != 0 || r.err != "" || len(r.out) > 256<<10 || (q != qDirector && strings.TrimSpace(r.out) == "") {
			return "", false
		}
		fmt.Fprintf(h, "%d:%d:", q, len(r.out))
		h.Write([]byte(r.out))
		return r.out, true
	}
	keys, ok := read(qSlotKeys)
	keyMap, valid := slotValues(keys, true)
	if !ok || !valid {
		return fail("slot_keys")
	}
	marks, ok := read(qSlotMarks)
	if _, valid := slotValues(marks, false); !ok || !valid {
		return fail("slot_marks")
	}
	addresses, ok := read(qAddresses)
	if !ok || !dualStack(addresses) {
		return fail("wgc5_addresses")
	}
	director, ok := read(qDirector)
	if !ok || !directorFree(director) {
		return fail("director")
	}
	for _, family := range []struct{ tables, first, last readQuery }{{qTables4, qFilter4, qSecurity4}, {qTables6, qFilter6, qSecurity6}} {
		raw, ok := read(family.tables)
		security, valid := loadedTables(raw)
		if !ok || !valid {
			return fail("loaded_" + queryName(family.tables))
		}
		for q := family.first; q <= family.last; q++ {
			if q == family.last && !security {
				continue
			}
			if _, ok := read(q); !ok {
				return fail("listing_" + queryName(q))
			}
		}
		if after, ok := read(family.tables); !ok || after != raw {
			return fail("changed_" + queryName(family.tables))
		}
	}
	if _, ok := read(qRules4); !ok {
		return fail("rpdb4_read")
	}
	copy(digest[:], h.Sum(nil))
	return inventoryRead{digest, keyMap["wgc5"]}, nil
}

// At most 25s for cooperative readers. Snapshot equality is not continuous
// enforcement, and raw firewall fingerprinting is not semantic validation.
func readExtended(ctx context.Context, p readPort) error {
	if p == nil {
		return fmt.Errorf("reader unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	a, e := inventory(ctx, p)
	if e != nil {
		return e
	}
	_, e = readBaseline(ctx, func(ctx context.Context, q readQuery) routeResult {
		r := p(ctx, q)
		if q == qClient && singleKey(r.out) != a.client {
			return routeResult{code: -1}
		}
		if q == qDefault && r.code == 0 && r.err == "" {
			if normalized, ok := stableRADefault(r.out); ok {
				r.out = normalized
			} else {
				return routeResult{code: -1}
			}
		}
		return r
	})
	if e != nil {
		return e
	}
	b, e := inventory(ctx, p)
	if e != nil {
		return e
	}
	if a != b || ctx.Err() != nil {
		return fmt.Errorf("inventory:snapshot_drift")
	}
	return nil
}
