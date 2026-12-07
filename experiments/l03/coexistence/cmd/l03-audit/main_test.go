package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestClosedEntry(t *testing.T) {
	for _, args := range [][]string{nil, {"connect"}, {"audit", "wgc1"}, {"write"}} {
		var b bytes.Buffer
		if code := run(args, &b, func(context.Context) error { t.Fatal("unexpected audit"); return nil }); code != 2 {
			t.Fatal(code)
		}
	}
}
func TestAuditReport(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
		want string
	}{{nil, 0, "audit=OBSERVED_STABLE"}, {errors.New("outer:lookup"), 1, "audit=HOLD check=outer:lookup"}} {
		var b bytes.Buffer
		if code := run([]string{"audit"}, &b, func(context.Context) error { return tc.err }); code != tc.code || !strings.Contains(b.String(), tc.want) || !strings.Contains(b.String(), "external_admission=HOLD policy_write=DISABLED") {
			t.Fatal(code, b.String())
		}
	}
}
