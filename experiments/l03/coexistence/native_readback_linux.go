//go:build linux && (amd64 || arm64)

package coexistence

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Fixed-path, bounded read adapter; not wired to a CLI or a writer.
func nativeRead(ctx context.Context, q readQuery) routeResult {
	bad := routeResult{code: -1}
	if ctx.Err() != nil {
		return bad
	}
	switch q {
	case qBoot, qIndex:
		path := "/proc/sys/kernel/random/boot_id"
		if q == qIndex {
			path = "/sys/class/net/wgc5/ifindex"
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
