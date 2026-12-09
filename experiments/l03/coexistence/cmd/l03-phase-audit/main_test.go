package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestPhaseClosedEntry(t *testing.T) {
	for _, a := range [][]string{nil, {"connect"}, {"write"}, {"audit", "wgc1"}, {"reserve", "wgc1"}} {
		var b bytes.Buffer
		if run(a, &b, func(context.Context) error { t.Fatal("unexpected audit"); return nil }, func(context.Context) error { t.Fatal("unexpected reserve"); return nil }) != 2 {
			t.Fatal(a)
		}
	}
}
func TestPhaseReport(t *testing.T) {
	for _, tc := range []struct {
		e    error
		code int
		want string
	}{{nil, 0, "phase=ABSENT"}, {errors.New("policy_scope:mangle6"), 1, "audit=HOLD check=policy_scope:mangle6"}} {
		var b bytes.Buffer
		if run([]string{"audit"}, &b, func(context.Context) error { return tc.e }, func(context.Context) error { t.Fatal("unexpected reserve"); return nil }) != tc.code || !strings.Contains(b.String(), tc.want) || !strings.Contains(b.String(), "external_admission=HOLD policy_write=DISABLED") {
			t.Fatal(b.String())
		}
	}
}

func TestReservationReport(t *testing.T) {
	for _, tc := range []struct {
		e    error
		code int
		want string
	}{{nil, 0, "reservation=OBSERVED_STABLE phase=ABSENT scope=explicit_mark_targets"}, {errors.New("policy_reservation:mangle6"), 1, "reservation=HOLD check=policy_reservation:mangle6"}} {
		var b bytes.Buffer
		if run([]string{"reserve"}, &b, func(context.Context) error { t.Fatal("unexpected audit"); return nil }, func(context.Context) error { return tc.e }) != tc.code || !strings.Contains(b.String(), tc.want) || !strings.Contains(b.String(), "elapsed_ms=") || !strings.Contains(b.String(), "external_admission=HOLD policy_write=DISABLED") {
			t.Fatal(b.String())
		}
	}
}
