package coexistence

// Only fixed labels; never include native command output, paths, addresses,
// or keys in diagnostics. These describe the first failed check, not causes.
func queryName(q readQuery) string {
	switch q {
	case qBoot:
		return "boot"
	case qIndex:
		return "ifindex"
	case qRules:
		return "rpdb6"
	case qLocal:
		return "local6"
	case qTunnel:
		return "wgc5_table6"
	case qDefault:
		return "default6"
	case qClient:
		return "client"
	case qPeers:
		return "peer"
	case qEndpoints:
		return "endpoint"
	case qAllowed:
		return "allowed_ips"
	case qMark:
		return "transport_mark"
	case qOrdinary:
		return "lookup6_unmarked"
	case qBase:
		return "lookup6_base"
	case qVariant:
		return "lookup6_variant"
	case qBound:
		return "lookup6_bound"
	case qSlotKeys:
		return "slot_keys"
	case qSlotMarks:
		return "slot_marks"
	case qAddresses:
		return "wgc5_addresses"
	case qDirector:
		return "director"
	case qTables4:
		return "tables4"
	case qTables6:
		return "tables6"
	case qRules4:
		return "rpdb4"
	case qDefault4:
		return "default4"
	}
	if t := firewallQueryTable(q); t != "" {
		if q >= qFilter6 {
			return t + "6"
		}
		return t + "4"
	}
	return "unknown_query"
}
