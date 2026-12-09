package coexistence

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// This checks only explicit, recognized mark-writing targets in existing
// IPv6 xtables listings. It is not a general firewall interpreter, a mark
// allocator, or a proof about SO_MARK, tc, BPF, kernel modules or packets.
const pilotReservationBit uint32 = 0x40000000

// iptables -S quotes/escapes arguments. Keep quoted comments as single
// tokens; never execute or expand the listing. Framing is checked separately.
func reservationWords(line string) ([]string, bool) {
	if !framedFirewallLine(line) {
		return nil, false
	}
	var words []string
	var word strings.Builder
	var quote rune
	escaped, started := false, false
	flush := func() {
		if started {
			words = append(words, word.String())
			word.Reset()
			started = false
		}
	}
	for _, c := range line {
		switch {
		case escaped:
			word.WriteRune(c)
			escaped = false
		case c == '\\' && quote != '\'':
			escaped, started = true, true
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				word.WriteRune(c)
			}
		case c == '\'' || c == '"':
			quote, started = c, true
		case c == ' ' || c == '\t':
			flush()
		default:
			word.WriteRune(c)
			started = true
		}
	}
	flush()
	return words, quote == 0 && !escaped
}

func reservationNumber(s string) (uint32, bool) {
	if s == "" || s[0] == '+' || s[0] == '-' || strings.Contains(s, "_") {
		return 0, false
	}
	n, e := strconv.ParseUint(s, 0, 32)
	return uint32(n), e == nil
}

// Reject operations that can set, clear or toggle the reserved high bit.
// The low bit is deliberately not reserved: the native WGC OR can set it.
// A full-mask assignment without an explicit mask is not safe here.
func markPreservesReservation(args []string) bool {
	if len(args) != 2 {
		return false
	}
	value, mask, masked := strings.Cut(args[1], "/")
	v, ok := reservationNumber(value)
	if !ok {
		return false
	}
	switch args[0] {
	case "--set-xmark", "--set-mark":
		m, ok := reservationNumber(mask)
		return masked && ok && (v|m)&pilotReservationBit == 0
	case "--or-mark", "--or", "--xor-mark":
		return !masked && v&pilotReservationBit == 0
	case "--and-mark":
		return !masked && v&pilotReservationBit != 0
	default:
		return false
	}
}

func explicitMarkScope(table, raw string) bool {
	if !completeFirewall(table, raw) {
		return false
	}
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		words, ok := reservationWords(line)
		if !ok {
			return false
		}
		if len(words) < 3 || words[0] != "-A" {
			continue
		}
		for i := 2; i+1 < len(words); i++ {
			if words[i] == "--comment" {
				i++
				continue
			}
			if words[i] != "-j" && words[i] != "--jump" && words[i] != "-g" && words[i] != "--goto" {
				continue
			}
			switch words[i+1] {
			case "MARK":
				if !markPreservesReservation(words[i+2:]) {
					return false
				}
			case "CONNMARK", "HMARK", "TPROXY", "NFQUEUE", "QUEUE":
				// These need separate semantic evidence before admission.
				return false
			case "SET":
				// SET can map a set's skbmark into the packet mark.
				for _, arg := range words[i+2:] {
					if arg == "--map-mark" || arg == "--map-set" {
						return false
					}
				}
			}
			break // the canonical -S rule has one jump/goto target
		}
	}
	return true
}

// No new native queries; layer the directed explicit-mark check over the
// existing scoped reader. Any result is still diagnostic only.
func observeReservationEvidence(ctx context.Context, p readPort, outer outerPort, wan phaseWANRead) (phaseEvidence, error) {
	if p == nil {
		return phaseEvidence{}, fmt.Errorf("policy_reservation:reader")
	}
	rejected := ""
	o, e := observeScopedEvidence(ctx, func(ctx context.Context, q readQuery) routeResult {
		r := p(ctx, q)
		if q >= qFilter6 && q <= qSecurity6 && (r.code != 0 || r.err != "" || !explicitMarkScope(firewallQueryTable(q), r.out)) {
			if rejected == "" {
				rejected = queryName(q)
			}
			return routeResult{code: -1}
		}
		return r
	}, outer, wan)
	if rejected != "" {
		return phaseEvidence{}, fmt.Errorf("policy_reservation:%s", rejected)
	}
	return o, e
}
