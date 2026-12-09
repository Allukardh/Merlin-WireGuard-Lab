//go:build linux && (amd64 || arm64)

package coexistence

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func boundFixture(t *testing.T) boundPolicyRecord {
	t.Helper()
	o, e := observeScopedPhase(context.Background(), policyScopeFixture(RPDBAbsent, false), envOuter, envWAN)
	if e != nil {
		t.Fatal(e)
	}
	ref, e := newPolicyBaselineEvidence(o)
	if e != nil {
		t.Fatal(e)
	}
	// Independent synthetic B5 invariant; deliberately not the B7c digest.
	r := policyRecord{boot: o.boot, index: o.index, baseline: sha256.Sum256([]byte(o.rawRules)), invariant: sha256.Sum256([]byte("fixture B5 invariant"))}
	return boundPolicyRecord{r, ref}
}

func TestBoundJournalCycle(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	r := boundFixture(t)
	if e := withPolicyJournal(dir, func(j *policyJournal) error { return j.replaceBound(nil, r) }); e != nil {
		t.Fatal(e)
	}
	for range policySteps() {
		intent := r
		intent.state.pending = true
		next := intent
		next.state.pending = false
		next.state.completed++
		for _, pair := range [][2]boundPolicyRecord{{r, intent}, {intent, next}} {
			if e := withPolicyJournal(dir, func(j *policyJournal) error {
				got, e := j.loadBound()
				if e != nil || got == nil || *got != pair[0] {
					t.Fatal("lost reference", e)
				}
				if _, e := j.load(); e == nil {
					t.Fatal("legacy reader accepted bound record")
				}
				if e := j.replace(nil, &r.state); e == nil {
					t.Fatal("legacy writer replaced bound record")
				}
				return j.replaceBound(&pair[0], pair[1])
			}); e != nil {
				t.Fatal(e)
			}
		}
		r = next
	}
	if e := withPolicyJournal(dir, func(j *policyJournal) error {
		got, e := j.loadBound()
		if e != nil || got == nil || *got != r || r.state.completed != 6 || j.replaceBound(nil, boundFixture(t)) == nil {
			t.Fatal("terminal record", e)
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestBoundJournalFaults(t *testing.T) {
	for _, update := range []bool{false, true} {
		for point := beforeTempSync; point <= afterDirectorySync; point++ {
			dir := t.TempDir()
			if e := os.Chmod(dir, 0700); e != nil {
				t.Fatal(e)
			}
			initial := boundFixture(t)
			next := initial
			var old *boundPolicyRecord
			if update {
				if e := withPolicyJournal(dir, func(j *policyJournal) error { return j.replaceBound(nil, initial) }); e != nil {
					t.Fatal(e)
				}
				old, next.state.pending = &initial, true
			}
			if e := withPolicyJournal(dir, func(j *policyJournal) error {
				j.fault = func(p journalWritePoint) error {
					if p == point {
						return fmt.Errorf("injected")
					}
					return nil
				}
				if j.replaceBound(old, next) == nil || !j.poisoned || j.replaceBound(old, next) == nil {
					t.Fatal("uncertain write not held", update, point)
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
			if e := withPolicyJournal(dir, func(j *policyJournal) error {
				got, e := j.loadBound()
				want := old
				if point >= afterRename {
					want = &next
				}
				if e != nil || (got == nil) != (want == nil) || got != nil && *got != *want {
					t.Fatal("partial pair", update, point, e)
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
		}
	}
}

func TestBoundJournalRefusesReplacement(t *testing.T) {
	for _, mode := range []string{"missing", "legacy", "corrupt", "other-reference", "symlink", "unsafe-mode"} {
		dir := t.TempDir()
		if e := os.Chmod(dir, 0700); e != nil {
			t.Fatal(e)
		}
		r := boundFixture(t)
		if e := withPolicyJournal(dir, func(j *policyJournal) error { return j.replaceBound(nil, r) }); e != nil {
			t.Fatal(e)
		}
		p := filepath.Join(dir, policyJournalName)
		other := r
		other.ref.original.structural[0] ^= 1
		raw, e := encodeBoundPolicyRecord(other)
		if e != nil {
			t.Fatal(e)
		}
		switch mode {
		case "missing":
			e = os.Remove(p)
		case "legacy":
			e = os.WriteFile(p, []byte(encodePolicyJournal(r.state)), 0600)
		case "corrupt":
			e = os.WriteFile(p, []byte(raw[:len(raw)-1]), 0600)
		case "other-reference":
			e = os.WriteFile(p, []byte(raw), 0600)
		case "symlink":
			if e = os.Remove(p); e == nil {
				e = os.Symlink("nonexistent", p)
			}
		case "unsafe-mode":
			e = os.Chmod(p, 0644)
		}
		if e != nil {
			t.Fatal(e)
		}
		if e := withPolicyJournal(dir, func(j *policyJournal) error {
			next := r
			next.state.pending = true
			if j.replaceBound(&r, next) == nil {
				t.Fatal("replacement accepted", mode)
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
	}
}

func TestBoundJournalCodecAndRecovery(t *testing.T) {
	r := boundFixture(t)
	raw, e := encodeBoundPolicyRecord(r)
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{raw + "\n", raw[:len(raw)-1], strings.Repeat("x", boundJournalLimit+1), encodePolicyJournal(r.state)} {
		if _, e := decodeBoundPolicyRecord(bad); e == nil {
			t.Fatal("bad envelope accepted")
		}
	}
	bad := r
	bad.state.index++
	if _, e := encodeBoundPolicyRecord(bad); e == nil {
		t.Fatal("unbound identity")
	}
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := withPolicyJournal(dir, func(j *policyJournal) error {
		if e := j.replaceBound(nil, r); e != nil {
			return e
		}
		if withPolicyJournal(dir, func(*policyJournal) error { t.Fatal("nested lock"); return nil }) == nil {
			t.Fatal("second lock acquired")
		}
		next := r
		next.state.pending = true
		changed := next
		changed.ref.original.structural[0] ^= 1
		if j.replaceBound(&r, changed) == nil {
			t.Fatal("reference changed")
		}
		if e := j.replaceBound(&r, next); e != nil {
			return e
		}
		r = next
		next.state.pending = false
		next.state.completed = 1
		if e := j.replaceBound(&r, next); e != nil {
			return e
		}
		r = next
		next.state.recovering, next.state.remaining = true, 1
		if e := j.replaceBound(&r, next); e != nil {
			return e
		}
		r = next
		next.state.deleting = true
		if e := j.replaceBound(&r, next); e != nil {
			return e
		}
		r = next
		next.state.deleting, next.state.remaining = false, 0
		if e := j.replaceBound(&r, next); e != nil {
			return e
		}
		got, e := j.loadBound()
		if e != nil || got == nil || *got != next || j.replaceBound(&next, r) == nil {
			t.Fatal("recovery terminal", e)
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

// A real process exit around rename tests visible filesystem state, not
// sudden power loss or durability of the eventual router filesystem.
func TestBoundJournalProcessExit(t *testing.T) {
	if dir := os.Getenv("L03_BOUND_EXIT_DIR"); dir != "" {
		e := withPolicyJournal(dir, func(j *policyJournal) error {
			old, e := j.loadBound()
			if e != nil {
				return e
			}
			next := boundFixture(t)
			if old != nil {
				next = *old
				next.state.pending = true
			}
			j.fault = func(p journalWritePoint) error {
				if fmt.Sprint(p) == os.Getenv("L03_BOUND_EXIT_POINT") {
					os.Exit(77)
				}
				return nil
			}
			return j.replaceBound(old, next)
		})
		t.Fatal("child did not exit", e)
	}
	for _, update := range []bool{false, true} {
		for _, point := range []journalWritePoint{beforeRename, afterRename} {
			dir := t.TempDir()
			if e := os.Chmod(dir, 0700); e != nil {
				t.Fatal(e)
			}
			initial := boundFixture(t)
			if update {
				if e := withPolicyJournal(dir, func(j *policyJournal) error { return j.replaceBound(nil, initial) }); e != nil {
					t.Fatal(e)
				}
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestBoundJournalProcessExit$")
			cmd.Env = append(os.Environ(), "L03_BOUND_EXIT_DIR="+dir, "L03_BOUND_EXIT_POINT="+fmt.Sprint(point))
			var exit *exec.ExitError
			if e := cmd.Run(); !errors.As(e, &exit) || exit.ExitCode() != 77 {
				t.Fatal("unexpected subprocess exit", e)
			}
			if e := withPolicyJournal(dir, func(j *policyJournal) error {
				got, e := j.loadBound()
				if e != nil {
					return e
				}
				if !update && point == beforeRename {
					if got != nil {
						t.Fatal("uncommitted initial pair adopted")
					}
					return nil
				}
				want := initial
				want.state.pending = update && point == afterRename
				if got == nil || *got != want {
					t.Fatal("partial or changed pair", update, point)
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
		}
	}
}
