//go:build linux && (amd64 || arm64)

package coexistence

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Fixed-path, bounded read adapter; not wired to a writer.
func nativeRead(ctx context.Context, q readQuery) routeResult {
	bad := routeResult{code: -1}
	if ctx.Err() != nil {
		return bad
	}
	switch q {
	case qAddresses:
		iface, e := net.InterfaceByName("wgc5")
		if e != nil || iface.Flags&net.FlagUp == 0 {
			return bad
		}
		addrs, e := iface.Addrs()
		if e != nil || len(addrs) > 64 {
			return bad
		}
		var rows []string
		for _, a := range addrs {
			rows = append(rows, a.String())
		}
		sort.Strings(rows)
		return routeResult{0, strings.Join(rows, "\n") + "\n", ""}
	case qDirector:
		fd, e := syscall.Open("/jffs/openvpn/vpndirector_rulelist", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if e != nil {
			return bad
		}
		f := os.NewFile(uintptr(fd), "director")
		defer f.Close()
		st, e := f.Stat()
		if e != nil || !st.Mode().IsRegular() || st.Size() > 256<<10 {
			return bad
		}
		b, e := io.ReadAll(io.LimitReader(f, (256<<10)+1))
		if e != nil || len(b) > 256<<10 {
			return bad
		}
		return routeResult{0, string(b), ""}
	case qBoot, qIndex, qTables4, qTables6:
		path := "/proc/sys/kernel/random/boot_id"
		if q == qIndex {
			path = "/sys/class/net/wgc5/ifindex"
		}
		if q == qTables4 {
			path = "/proc/net/ip_tables_names"
		}
		if q == qTables6 {
			path = "/proc/net/ip6_tables_names"
		}
		f, e := os.Open(path)
		if e != nil {
			return bad
		}
		defer f.Close()
		b, e := io.ReadAll(io.LimitReader(f, 129))
		if e != nil || len(b) > 128 {
			return bad
		}
		return routeResult{0, string(b), ""}
	}
	var name string
	var args []string
	switch q {
	case qSlotKeys, qSlotMarks:
		name = "wg"
		field := "public-key"
		if q == qSlotMarks {
			field = "fwmark"
		}
		args = []string{"show", "all", field}
	case qDefault4:
		name = "ip"
		args = []string{"-4", "route", "show", "table", "main", "default"}
	case qRules4:
		name = "ip"
		args = []string{"-4", "rule", "show"}
	case qFilter4, qNat4, qMangle4, qRaw4, qSecurity4, qFilter6, qNat6, qMangle6, qRaw6, qSecurity6:
		name, first := "iptables", qFilter4
		if q >= qFilter6 {
			name, first = "ip6tables", qFilter6
		}
		table := []string{"filter", "nat", "mangle", "raw", "security"}[q-first]
		// Recheck table availability immediately before any listing.
		// A concurrent unload can still race this read.
		inv := qTables4
		if q >= qFilter6 {
			inv = qTables6
		}
		r := nativeRead(ctx, inv)
		if r.code != 0 || r.err != "" {
			return bad
		}
		loaded := false
		for _, v := range strings.Fields(r.out) {
			loaded = loaded || v == table
		}
		if !loaded {
			return bad
		}
		args = []string{"-t", table, "-S"}
		return runRead(ctx, name, args)
	case qRules:
		name = "ip"
		args = []string{"-6", "rule", "show"}
	case qLocal, qTunnel, qDefault:
		name = "ip"
		table := "local"
		if q == qTunnel {
			table = "wgc5"
		}
		if q == qDefault {
			table = "main"
		}
		args = []string{"-6", "route", "show", "table", table}
		if q == qDefault {
			args = append(args, "default")
		}
	case qClient, qPeers, qEndpoints, qAllowed, qMark:
		name = "wg"
		field := map[readQuery]string{qClient: "public-key", qPeers: "peers", qEndpoints: "endpoints", qAllowed: "allowed-ips", qMark: "fwmark"}[q]
		args = []string{"show", "wgc5", field}
	case qOrdinary, qBase, qVariant, qBound:
		name = "ip"
		mark := "0x40000000"
		if q == qOrdinary {
			mark = "0"
		}
		if q == qVariant {
			mark = "0x40000001"
		}
		args = []string{"-6", "route", "get", pilotTarget, "mark", mark}
		if q == qBound {
			args = append(args, "oif", "wgc5")
		}
	default:
		return bad
	}
	return runRead(ctx, name, args)
}

func runRead(ctx context.Context, name string, args []string) routeResult {
	bad := routeResult{code: -1}
	path := ""
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		p := filepath.Join(dir, name)
		if st, e := os.Stat(p); e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			path = p
			break
		}
	}
	if path == "" {
		return bad
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.WaitDelay = 250 * time.Millisecond
	out, errout := &readBuffer{limit: 256 << 10, cancel: cancel}, &readBuffer{limit: 8192, cancel: cancel}
	cmd.Stdout = out
	cmd.Stderr = errout
	e := cmd.Run()
	if ctx.Err() != nil || out.overflow || errout.overflow {
		return bad
	}
	code := 0
	if e != nil {
		v, ok := e.(*exec.ExitError)
		if !ok || v.ExitCode() < 0 {
			return bad
		}
		code = v.ExitCode()
	}
	return routeResult{code, out.buf.String(), errout.buf.String()}
}

type readBuffer struct {
	buf      bytes.Buffer
	limit    int
	cancel   context.CancelFunc
	overflow bool
}

func (b *readBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buf.Len() {
		b.overflow = true
		b.cancel()
		return len(p), nil
	}
	return b.buf.Write(p)
}

// AuditReadOnly reports only success or a sanitized reason. No identity,
// address, hash or raw firewall listing is returned.
func AuditReadOnly(ctx context.Context) error {
	if e := readFull(ctx, nativeRead, nativeOuter); e != nil {
		return fmt.Errorf("read-only audit HOLD: %w", e)
	}
	return nil
}

// Only numeric endpoints independently read from the current WGC5 peer are
// supplied by readFull. No general command or DNS/network dial is exposed.
func nativeOuter(ctx context.Context, addr netip.Addr) routeResult {
	if ctx.Err() != nil || !addr.IsGlobalUnicast() || addr.Is4In6() || addr.Zone() != "" {
		return routeResult{code: -1}
	}
	family := "-6"
	if addr.Is4() {
		family = "-4"
	}
	return runRead(ctx, "ip", []string{family, "route", "get", addr.String(), "mark", "0"})
}
