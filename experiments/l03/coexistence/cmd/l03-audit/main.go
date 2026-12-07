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

// Closed entry: no arbitrary arguments, no network dial mode, no writer.
func run(args []string, out io.Writer, audit func(context.Context) error) int {
	if len(args) != 1 || args[0] != "audit" {
		fmt.Fprintln(out, "usage: l03-audit audit")
		return 2
	}
	fmt.Fprintf(out, "L03 B6b.3 READ ONLY arch=%s\n", runtime.GOARCH)
	if e := audit(context.Background()); e != nil {
		// The production audit returns only fixed, sanitized check labels.
		fmt.Fprintf(out, "audit=HOLD check=%s\n", e)
		fmt.Fprintln(out, "external_admission=HOLD policy_write=DISABLED")
		return 1
	}
	fmt.Fprintln(out, "audit=OBSERVED_STABLE scope=partial_structural_baseline")
	fmt.Fprintln(out, "external_admission=HOLD policy_write=DISABLED")
	return 0
}
func main() { os.Exit(run(os.Args[1:], os.Stdout, lab.AuditReadOnly)) }
