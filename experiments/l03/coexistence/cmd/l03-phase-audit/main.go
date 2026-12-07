//go:build linux && (amd64 || arm64)

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime"

	lab "merlin-wireguard-lab/l03-coexistence"
)

func run(args []string, out io.Writer, audit func(context.Context) error) int {
	if len(args) != 1 || args[0] != "audit" {
		fmt.Fprintln(out, "usage: l03-phase-audit audit")
		return 2
	}
	fmt.Fprintf(out, "L03 B7c.1 READ ONLY arch=%s\n", runtime.GOARCH)
	if e := audit(context.Background()); e != nil {
		fmt.Fprintf(out, "audit=HOLD check=%s\n", e)
		fmt.Fprintln(out, "external_admission=HOLD policy_write=DISABLED")
		return 1
	}
	fmt.Fprintln(out, "audit=OBSERVED_STABLE phase=ABSENT scope=policy_only_baseline")
	fmt.Fprintln(out, "external_admission=HOLD policy_write=DISABLED")
	return 0
}
func main() { os.Exit(run(os.Args[1:], os.Stdout, lab.AuditPhaseBaselineReadOnly)) }
