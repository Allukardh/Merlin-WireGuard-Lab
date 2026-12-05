package main

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

type routeReader func(string, ...string) (string, bool)

func endpointAddress(s string) (netip.Addr, bool) {
	f := strings.Fields(s)
	if len(f) != 2 {
		return netip.Addr{}, false
	}
	key, e := base64.StdEncoding.DecodeString(f[0])
	if e != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != f[0] {
		return netip.Addr{}, false
	}
	ep, e := netip.ParseAddrPort(f[1])
	if e != nil || ep.Port() == 0 {
		return netip.Addr{}, false
	}
	a := ep.Addr()
	if a.Zone() != "" || a.Is4In6() || !a.IsGlobalUnicast() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return netip.Addr{}, false
	}
	return a, true
}

func routeDevices(line string) ([]string, bool) {
	f := strings.Fields(line)
	var out []string
	for i, token := range f {
		if token != "dev" {
			continue
		}
		if i+1 >= len(f) || !safeLabel(f[i+1], 15) {
			return nil, false
		}
		out = append(out, f[i+1])
	}
	return out, len(out) > 0
}
func safeLabel(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
			return false
		}
	}
	return true
}
func defaultDevice(s string, ok bool) string {
	if !ok {
		return ""
	}
	var selected string
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		// Reject continuation/multipath output rather than infer a single WAN.
		if f[0] != "default" {
			return ""
		}
		devs, valid := routeDevices(line)
		if !valid || len(devs) != 1 || strings.Contains(line, "nexthop") || selected != "" {
			return ""
		}
		selected = devs[0]
	}
	return selected
}
func lookupRelation(s string, ok bool, target netip.Addr, defaultDev string) string {
	if !ok {
		return "unknown"
	}
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) == 0 {
		return "unknown"
	}
	f := strings.Fields(lines[0])
	if len(f) == 0 {
		return "unknown"
	}
	a, e := netip.ParseAddr(f[0])
	if e != nil || a != target {
		return "unknown"
	}
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) > 0 && f[0] != "cache" {
			return "unknown"
		}
	}
	devs, valid := routeDevices(lines[0])
	if !valid || len(devs) != 1 || strings.Contains(lines[0], "nexthop") {
		return "unknown"
	}
	dev := devs[0]
	if strings.HasPrefix(dev, "wgc") || strings.HasPrefix(dev, "tun") || strings.HasPrefix(dev, "ovpn") {
		return "vpn-device"
	}
	if dev == "lo" {
		return "loopback"
	}
	if defaultDev == "" {
		return "default-unknown"
	}
	if dev == defaultDev {
		return "main-default-match"
	}
	return "other-device"
}
func parseMark(s string, ok bool) (uint32, bool) {
	if !ok {
		return 0, false
	}
	s = strings.TrimSpace(s)
	if s == "off" {
		return 0, true
	}
	if !strings.HasPrefix(s, "0x") || len(s) < 3 || len(s) > 10 {
		return 0, false
	}
	n, e := strconv.ParseUint(s[2:], 16, 32)
	return uint32(n), e == nil
}
func lookupEndpoint(read routeReader, slot string, defaults map[string]string) string {
	if len(slot) != 4 || !strings.HasPrefix(slot, "wgc") || slot[3] < '1' || slot[3] > '5' {
		return "invalid-slot"
	}
	raw, ok := read("wg", "show", slot, "endpoints")
	a, valid := endpointAddress(raw)
	if !ok || !valid {
		return "endpoint=unknown unmarked=unknown marked=unknown"
	}
	family := "-6"
	if a.Is4() {
		family = "-4"
	}
	raw, ok = read("ip", family, "route", "get", a.String())
	unmarked := lookupRelation(raw, ok, a, defaults[family])
	raw, ok = read("wg", "show", slot, "fwmark")
	mark, valid := parseMark(raw, ok)
	marked := "unknown"
	if valid {
		if mark == 0 {
			marked = unmarked
		} else {
			raw, ok = read("ip", family, "route", "get", a.String(), "mark", fmt.Sprintf("0x%x", mark))
			marked = lookupRelation(raw, ok, a, defaults[family])
		}
	}
	return fmt.Sprintf("endpoint_family=%s unmarked=%s marked=%s", family, unmarked, marked)
}
func routeAudit(read routeReader) {
	fmt.Printf("probe_arch=%s go=%s\n", runtime.GOARCH, runtime.Version())
	var u syscall.Utsname
	if syscall.Uname(&u) == nil {
		b := make([]byte, 0, len(u.Release))
		for _, c := range u.Release {
			if c == 0 {
				break
			}
			b = append(b, byte(c))
		}
		if safeLabel(string(b), 64) {
			fmt.Printf("kernel=%s\n", b)
		} else {
			fmt.Println("kernel=unknown")
		}
	} else {
		fmt.Println("kernel=unknown")
	}
	for _, key := range []string{"productid", "firmver", "buildno", "extendno"} {
		s, ok := read("nvram", "get", key)
		s = strings.TrimSpace(s)
		if !ok || !safeLabel(s, 64) {
			s = "unknown"
		}
		fmt.Printf("%s=%s\n", key, s)
	}
	defaults := map[string]string{}
	for _, family := range []string{"-4", "-6"} {
		s, ok := read("ip", family, "route", "show", "table", "main", "default")
		defaults[family] = defaultDevice(s, ok)
		fmt.Printf("%s single_main_default_device=%t\n", family, defaults[family] != "")
	}
	for i := 1; i <= 5; i++ {
		slot := fmt.Sprintf("wgc%d", i)
		fmt.Println(slot, lookupEndpoint(read, slot, defaults))
	}
	fmt.Println("endpoint_lookup=kernel-only; main-default-match is not WAN verification; external_admission=HOLD")
}
