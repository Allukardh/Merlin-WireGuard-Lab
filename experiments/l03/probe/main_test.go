package main

import (
	"strings"
	"syscall"
	"testing"
)

func TestDirectorCounts(t *testing.T) {
	for _, tt := range []struct {
		in   string
		want [5]int
		ok   bool
	}{{"", [5]int{}, true}, {"<1>pc>192.0.2.1>>WGC5<0>disabled>>>WGC5<1>other>>>WGC1<1>wan>>>WAN", [5]int{1, 0, 0, 0, 1}, true}, {"<1>x>>>WGC6", [5]int{}, false}, {"<x>x>>>WGC5", [5]int{}, false}, {"garbage", [5]int{}, false}, {"<1>x>>WGC5", [5]int{}, false}} {
		got, ok := directorCounts(tt.in)
		if ok != tt.ok || ok && got != tt.want {
			t.Fatalf("unexpected parse result for fixture %q", tt.in)
		}
	}
}
func TestBindScope(t *testing.T) {
	for _, f := range []int{syscall.AF_INET, syscall.AF_INET6} {
		if e := checkSocket(f, "lo"); e != nil {
			t.Fatal(e)
		}
		for _, dev := range []string{"", "eth0", "wgc1", "lo\x00", "nonexistent"} {
			if checkSocket(f, dev) == nil {
				t.Fatalf("accepted %q", dev)
			}
		}
	}
}
func TestLoopback4(t *testing.T) {
	if e := loopback("tcp4", "127.0.0.1:0"); e != nil {
		t.Fatal(e)
	}
}
func TestLoopback6(t *testing.T) {
	if e := loopback("tcp6", "[::1]:0"); e != nil {
		t.Fatal(e)
	}
}
func TestBound(t *testing.T) {
	var w capWriter
	if _, e := w.Write([]byte(strings.Repeat("x", maxRead))); e != nil {
		t.Fatal(e)
	}
	if _, e := w.Write([]byte("x")); e == nil || !w.overflow {
		t.Fatal("overflow accepted")
	}
}
func TestSummaries(t *testing.T) {
	if summaryToken("lookup wgc5\nlookup wgc50\n", true, "wgc5") != "1" || summaryToken("", false, "wgc5") != "unknown" {
		t.Fatal("token count")
	}
	if duplicatePairs([5][]string{{"a", "a"}, {"a"}, {"b"}}) != 1 {
		t.Fatal("duplicate pairs")
	}
	if validPublicKey("invalid") != "" {
		t.Fatal("invalid key accepted")
	}
}
