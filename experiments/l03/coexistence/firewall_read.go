package coexistence

import "strings"

func firewallQueryTable(q readQuery) string {
	if q >= qFilter4 && q <= qSecurity4 {
		return []string{"filter", "nat", "mangle", "raw", "security"}[q-qFilter4]
	}
	if q >= qFilter6 && q <= qSecurity6 {
		return []string{"filter", "nat", "mangle", "raw", "security"}[q-qFilter6]
	}
	return ""
}

// Structural adaptation of B49 projectPilotFirewallTable. Preserve opaque
// arguments, including native extensions; this is not a verdict evaluator.
func completeFirewall(table, raw string) bool {
	var required []string
	optional := ""
	switch table {
	case "filter", "security":
		required = []string{"INPUT", "FORWARD", "OUTPUT"}
	case "nat":
		required = []string{"PREROUTING", "OUTPUT", "POSTROUTING"}
		optional = "INPUT"
	case "raw":
		required = []string{"PREROUTING", "OUTPUT"}
	case "mangle":
		required = []string{"PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"}
	default:
		return false
	}
	if len(raw) == 0 || len(raw) > 256<<10 || !strings.HasSuffix(raw, "\n") {
		return false
	}
	builtin, declared, policies := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, c := range required {
		builtin[c] = true
	}
	if optional != "" {
		builtin[optional] = true
	}
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		if !framedFirewallLine(line) {
			return false
		}
		f := strings.Fields(line)
		if len(f) < 2 || !label(f[1], 28) || f[1][0] == '-' {
			return false
		}
		c := f[1]
		switch f[0] {
		case "-P":
			if len(f) != 3 || !builtin[c] || declared[c] || (f[2] != "ACCEPT" && f[2] != "DROP") {
				return false
			}
			declared[c], policies[c] = true, true
		case "-N":
			if len(f) != 2 || builtin[c] || declared[c] {
				return false
			}
			declared[c] = true
		case "-A":
			if len(f) < 3 || !declared[c] {
				return false
			}
		default:
			return false
		}
	}
	for _, c := range required {
		if !policies[c] {
			return false
		}
	}
	return true
}
func framedFirewallLine(s string) bool {
	var quote rune
	escaped := false
	for _, c := range s {
		if c < 32 && c != '\t' || c == 127 {
			return false
		}
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
		}
	}
	return quote == 0 && !escaped
}
