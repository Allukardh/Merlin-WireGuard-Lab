//go:build linux && (amd64 || arm64)

package coexistence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func journalFixture(t *testing.T) policyRecord {
	t.Helper()
	r, ok := newPolicyRecord(recordedObservation(RPDBAbsent))
	if !ok {
		t.Fatal("fixture")
	}
	return r
}
func TestJournalCanonical(t *testing.T) {
	r := journalFixture(t)
	raw := encodePolicyJournal(r)
	got, e := decodePolicyJournal(raw)
	if e != nil || *got != r {
		t.Fatal(e)
	}
	for _, bad := range []string{"", raw + "\n", strings.TrimSuffix(raw, "\n"), strings.Replace(raw, "wgc5", "wgc1", 1), strings.Replace(raw, "false", "true", 1), strings.Replace(raw, "l03-policy-only-v1", "l03-policy-only-v2", 1), strings.Repeat("x", 513)} {
		if _, e := decodePolicyJournal(bad); e == nil {
			t.Fatal("bad record accepted")
		}
	}
}
func TestJournalRestartEveryIntent(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	r := journalFixture(t)
	base := recordedObservation(RPDBAbsent)
	if e := withPolicyJournal(dir, func(j *policyJournal) error { return j.replace(nil, &r) }); e != nil {
		t.Fatal(e)
	}
	for _, s := range policySteps() {
		pending, _ := r.begin()
		if e := withPolicyJournal(dir, func(j *policyJournal) error { return j.replace(&r, &pending) }); e != nil {
			t.Fatal(e)
		}
		next, ok := pending.confirm(true, base, recordedObservation(s.after))
		if !ok {
			t.Fatal("fixture transition")
		}
		if e := withPolicyJournal(dir, func(j *policyJournal) error {
			got, e := j.load()
			if e != nil || got == nil || *got != pending {
				t.Fatal("lost intent", e)
			}
			if j.replace(&r, &next) == nil {
				t.Fatal("stale comparison accepted")
			}
			return j.replace(&pending, &next)
		}); e != nil {
			t.Fatal(e)
		}
		r = next
	}
	if e := withPolicyJournal(dir, func(j *policyJournal) error {
		got, e := j.load()
		if e != nil || got == nil || *got != r || r.completed != 6 {
			t.Fatal("final record", e)
		}
		if j.replace(&r, nil) == nil || j.replace(nil, &r) == nil {
			t.Fatal("terminal record replaced")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}
func TestJournalExclusiveLock(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	var saved *policyJournal
	if e := withPolicyJournal(dir, func(j *policyJournal) error {
		saved = j
		if withPolicyJournal(dir, func(*policyJournal) error { t.Fatal("second lock entered"); return nil }) == nil {
			t.Fatal("lock not exclusive")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if _, e := saved.load(); e == nil {
		t.Fatal("escaped handle")
	}
	if e := withPolicyJournal(dir, func(*policyJournal) error { return nil }); e != nil {
		t.Fatal("lock not released", e)
	}
}
func TestJournalRefusesUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"mode", "symlink", "hardlink", "corrupt", "lock-symlink", "directory-mode"} {
		dir := t.TempDir()
		os.Chmod(dir, 0700)
		name := filepath.Join(dir, policyJournalName)
		r := journalFixture(t)
		raw := []byte(encodePolicyJournal(r))
		other := filepath.Join(dir, "other")
		var e error
		switch kind {
		case "mode":
			e = os.WriteFile(name, raw, 0644)
		case "symlink":
			e = os.Symlink(other, name)
		case "hardlink":
			if e = os.WriteFile(other, raw, 0600); e == nil {
				e = os.Link(other, name)
			}
		case "corrupt":
			e = os.WriteFile(name, []byte("corrupt"), 0600)
		case "lock-symlink":
			e = os.Symlink(other, filepath.Join(dir, policyLockName))
		case "directory-mode":
			e = os.Chmod(dir, 0755)
		}
		if e != nil {
			t.Fatal(kind, e)
		}
		if e = withPolicyJournal(dir, func(j *policyJournal) error {
			if _, e := j.load(); e == nil {
				t.Fatal("unsafe record read", kind)
			}
			return j.replace(nil, &r)
		}); e == nil {
			t.Fatal("unsafe state overwritten", kind)
		}
	}
}
func TestJournalRejectsIllegalTransitions(t *testing.T) {
	r := journalFixture(t)
	p, _ := r.begin()
	bad := p
	bad.index++
	for _, pair := range [][2]*policyRecord{{nil, &p}, {&r, &r}, {&r, &bad}, {&p, &r}, {&p, &p}, {&r, nil}} {
		if legalJournalChange(pair[0], pair[1]) {
			t.Fatal("illegal transition")
		}
	}
}
