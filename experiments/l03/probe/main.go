//go:build linux && (amd64 || arm64)

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const directorPath = "/jffs/openvpn/vpndirector_rulelist"
const maxRead = 256 << 10

// No external dial mode. The only network connection is a loopback self-test.
func bindFD(fd int, dev string) error {
	if dev != "lo" && dev != "wgc5" {
		return errors.New("device outside experiment")
	}
	if err := syscall.BindToDevice(fd, dev); err != nil {
		return errors.New("bind failed")
	}
	var buf [16]byte
	n := uint32(len(buf))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0)
	if errno != 0 || n == 0 || n > uint32(len(buf)) || strings.TrimRight(string(buf[:n]), "\x00") != dev {
		return errors.New("bind readback failed")
	}
	return nil
}

func checkSocket(family int, dev string) error {
	fd, err := syscall.Socket(family, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return errors.New("socket unavailable")
	}
	defer syscall.Close(fd)
	return bindFD(fd, dev)
}

func loopback(network, address string) error {
	ln, err := net.Listen(network, address)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err = ln.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	d := net.Dialer{Timeout: 2 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
		var bindErr error
		if err := c.Control(func(fd uintptr) { bindErr = bindFD(int(fd), "lo") }); err != nil {
			return err
		}
		return bindErr
	}}
	c, err := d.Dial(network, ln.Addr().String())
	if err != nil {
		return err
	}
	defer c.Close()
	peer, err := ln.Accept()
	if err != nil {
		return err
	}
	defer peer.Close()
	if err = c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	if err = peer.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	if _, err = c.Write([]byte("LAB")); err != nil {
		return err
	}
	var b [3]byte
	if _, err = io.ReadFull(peer, b[:]); err != nil || string(b[:]) != "LAB" {
		return errors.New("payload mismatch")
	}
	return nil
}

// Fixed executable names, native paths only, no shell, bounded output and timeout.
type capWriter struct {
	b        []byte
	overflow bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if len(p) > maxRead-len(w.b) {
		w.overflow = true
		return 0, errors.New("output limit")
	}
	w.b = append(w.b, p...)
	return len(p), nil
}
func readNative(name string, args ...string) (string, bool) {
	switch name {
	case "ip", "wg", "nvram", "iptables", "ip6tables":
	default:
		return "", false
	}
	for _, dir := range []string{"/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/"} {
		path := dir + name
		st, e := os.Stat(path)
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.WaitDelay = 250 * time.Millisecond
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		var w capWriter
		cmd.Stdout = &w
		cmd.Stderr = io.Discard
		e = cmd.Run()
		cancel()
		if e != nil || w.overflow {
			return "", false
		}
		return string(w.b), true
	}
	return "", false
}
func flagValue(key string) string {
	s, ok := readNative("nvram", "get", key)
	if !ok {
		return "unknown"
	}
	switch strings.TrimSpace(s) {
	case "0":
		return "0"
	case "1":
		return "1"
	}
	return "unknown"
}
func countLines(s string, ok bool) string {
	if !ok {
		return "unknown"
	}
	return fmt.Sprint(len(strings.FieldsFunc(s, func(r rune) bool { return r == '\n' })))
}
func validPublicKey(s string) string {
	s = strings.TrimSpace(s)
	b, e := base64.StdEncoding.DecodeString(s)
	if e != nil || len(b) != 32 || bytes.Equal(b, make([]byte, 32)) || base64.StdEncoding.EncodeToString(b) != s {
		return ""
	}
	return s
}
func directorCounts(s string) ([5]int, bool) {
	var counts [5]int
	s = strings.TrimSpace(s)
	if s == "" {
		return counts, true
	}
	if !strings.HasPrefix(s, "<") {
		return counts, false
	}
	for _, rule := range strings.Split(s[1:], "<") {
		f := strings.Split(rule, ">")
		if len(f) != 5 || (f[0] != "0" && f[0] != "1") {
			return counts, false
		}
		t := f[4]
		if t == "WAN" {
			continue
		}
		if len(t) == 5 && strings.HasPrefix(t, "OVPN") && t[4] >= '1' && t[4] <= '5' {
			continue
		}
		if len(t) != 4 || !strings.HasPrefix(t, "WGC") || t[3] < '1' || t[3] > '5' {
			return counts, false
		}
		if f[0] == "1" {
			counts[t[3]-'1']++
		}
	}
	return counts, true
}
func directorRead() ([5]int, bool) {
	var zero [5]int
	fd, e := syscall.Open(directorPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return zero, false
	}
	f := os.NewFile(uintptr(fd), "director")
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > maxRead {
		return zero, false
	}
	b, e := io.ReadAll(io.LimitReader(f, maxRead+1))
	if e != nil || len(b) > maxRead {
		return zero, false
	}
	return directorCounts(string(b))
}
func tokenCount(s, token string) int {
	n := 0
	for _, l := range strings.Split(s, "\n") {
		for _, f := range strings.Fields(l) {
			if f == token {
				n++
				break
			}
		}
	}
	return n
}
func summaryToken(s string, ok bool, t string) string {
	if !ok {
		return "unknown"
	}
	return fmt.Sprint(tokenCount(s, t))
}
func duplicatePairs(sets [5][]string) int {
	n := 0
	for i := 0; i < 5; i++ {
		for j := i + 1; j < 5; j++ {
			found := false
			for _, a := range sets[i] {
				for _, b := range sets[j] {
					if a == b && a != "" {
						found = true
					}
				}
			}
			if found {
				n++
			}
		}
	}
	return n
}
func preflight() {
	fmt.Println("L03 PREFLIGHT read-only; unknown is not absent; no admission")
	routeAudit(readNative)
	counts, known := directorRead()
	fmt.Printf("director_read=%t\n", known)
	var keys, addrs, dns [5][]string
	var keyKnown, addrKnown, dnsKnown int
	for i := 0; i < 5; i++ {
		dev := fmt.Sprintf("wgc%d", i+1)
		assignment := "unknown"
		if known {
			assignment = fmt.Sprint(counts[i])
		}
		enabled := flagValue(dev + "_enable")
		enforce := flagValue(dev + "_enforce")
		nat := flagValue(dev + "_nat")
		fmt.Printf("%s enabled=%s enforce=%s nat=%s director_enabled_rules=%s", dev, enabled, enforce, nat, assignment)
		iface, e := net.InterfaceByName(dev)
		if e != nil {
			fmt.Print(" interface=unknown")
		} else {
			aa, e := iface.Addrs()
			v4, v6 := 0, 0
			valid := e == nil
			if valid {
				for _, a := range aa {
					p, e := netip.ParsePrefix(a.String())
					if e != nil {
						valid = false
						break
					}
					ip := p.Addr()
					if ip.Is4() {
						v4++
					} else {
						v6++
					}
					if !ip.IsLinkLocalUnicast() {
						addrs[i] = append(addrs[i], ip.String())
					}
				}
			}
			if valid {
				addrKnown++
			} else {
				addrs[i] = nil
				v4, v6 = 0, 0
			}
			fmt.Printf(" interface=present up=%t mtu=%d address_read=%t v4=%d v6=%d", iface.Flags&net.FlagUp != 0, iface.MTU, valid, v4, v6)
		}
		pk, ok := readNative("wg", "show", dev, "public-key")
		pk = validPublicKey(pk)
		if ok && pk != "" {
			keys[i] = []string{pk}
			keyKnown++
		}
		fmt.Printf(" public_key_read=%t", ok && pk != "")
		raw, ok := readNative("nvram", "get", dev+"_dns")
		if ok && strings.TrimSpace(raw) != "" {
			valid := true
			for _, a := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
				ip, e := netip.ParseAddr(a)
				if e != nil {
					valid = false
					break
				}
				dns[i] = append(dns[i], ip.String())
			}
			if valid {
				dnsKnown++
			} else {
				dns[i] = nil
				ok = false
			}
		} else {
			ok = false // Empty and unset cannot be distinguished by nvram get.
		}
		fmt.Printf(" dns_read=%t dns_count=%d\n", ok, len(dns[i]))
	}
	fmt.Printf("duplicate_slot_pairs public_keys=%d known=%d/5 addresses=%d known=%d/5 dns=%d known=%d/5\n", duplicatePairs(keys), keyKnown, duplicatePairs(addrs), addrKnown, duplicatePairs(dns), dnsKnown)
	for _, family := range []string{"-4", "-6"} {
		r, ok := readNative("ip", family, "rule", "show")
		fmt.Printf("%s rules=%s\n", family, countLines(r, ok))
		main, mainOK := readNative("ip", family, "route", "show", "table", "main")
		fmt.Printf("%s main_routes=%s\n", family, countLines(main, mainOK))
		for i := 1; i <= 5; i++ {
			dev := fmt.Sprintf("wgc%d", i)
			t, ok2 := readNative("ip", family, "route", "show", "table", dev)
			fmt.Printf("%s %s rules=%s routes=%s own_device_routes=%s main_device_routes=%s\n", family, dev, summaryToken(r, ok, dev), countLines(t, ok2), summaryToken(t, ok2, dev), summaryToken(main, mainOK, dev))
		}
	}
	for _, name := range []string{"iptables", "ip6tables"} {
		for _, table := range []string{"filter", "nat", "mangle"} {
			s, ok := readNative(name, "-t", table, "-S")
			fmt.Printf("%s %s rules=%s wgc5_mentions=%s\n", name, table, countLines(s, ok), summaryToken(s, ok, "wgc5"))
		}
	}
	fmt.Println("END; counts only; endpoint routes/identity eligibility/guard require separate verification")
}
func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: l03-probe selftest|preflight|bind-check")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "preflight":
		preflight()
	case "selftest":
		for _, p := range []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
			if e := loopback(p.network, p.addr); e != nil {
				fmt.Println(p.network, "FAIL")
				os.Exit(1)
			}
			fmt.Println(p.network, "PASS")
		}
	case "bind-check":
		failed := false
		for _, f := range []struct {
			name string
			id   int
		}{{"ipv4", syscall.AF_INET}, {"ipv6", syscall.AF_INET6}} {
			if e := checkSocket(f.id, "wgc5"); e != nil {
				fmt.Println(f.name, "FAIL")
				failed = true
			} else {
				fmt.Println(f.name, "PASS (no connect)")
			}
		}
		if failed {
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "unsupported mode")
		os.Exit(2)
	}
}
