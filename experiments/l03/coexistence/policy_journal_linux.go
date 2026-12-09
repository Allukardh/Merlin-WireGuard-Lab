//go:build linux && (amd64 || arm64)

package coexistence

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const policyJournalName = "policy-only-v1.record"
const policyLockName = "policy-only.lock"

var errPolicyJournal = errors.New("policy journal HOLD")

// Fixed schema, bound to the one no-socket cell. A checksum detects accidental
// corruption, not a malicious privileged writer. No keys or raw routes stored.
func encodePolicyJournal(r policyRecord) string {
	body := fmt.Sprintf("l03-policy-only-v1\nwgc5\n%s\n%s\n%d\n%x\n%x\n%d\n%t\n", pilotTarget, r.boot, r.index, r.baseline, r.invariant, r.completed, r.pending)
	if r.recovering {
		body = strings.Replace(body, "l03-policy-only-v1", "l03-policy-only-v2", 1)
		body += fmt.Sprintf("%d\n%t\n", r.remaining, r.deleting)
	}
	return fmt.Sprintf("%s%x\n", body, sha256.Sum256([]byte(body)))
}

func decodePolicyJournal(raw string) (*policyRecord, error) {
	f := strings.Split(raw, "\n")
	v1 := len(f) == 11 && f[0] == "l03-policy-only-v1"
	v2 := len(f) == 13 && f[0] == "l03-policy-only-v2"
	if len(raw) > 512 || (!v1 && !v2) || f[1] != "wgc5" || f[2] != pilotTarget {
		return nil, errPolicyJournal
	}
	idx, e1 := strconv.ParseUint(f[4], 10, 32)
	base, e2 := hex.DecodeString(f[5])
	inv, e3 := hex.DecodeString(f[6])
	n, e4 := strconv.ParseUint(f[7], 10, 8)
	pending, e5 := strconv.ParseBool(f[8])
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || len(base) != 32 || len(inv) != 32 {
		return nil, errPolicyJournal
	}
	r := policyRecord{boot: f[3], index: uint32(idx), completed: uint8(n), pending: pending}
	copy(r.baseline[:], base)
	copy(r.invariant[:], inv)
	if v2 {
		remaining, e1 := strconv.ParseUint(f[9], 10, 8)
		deleting, e2 := strconv.ParseBool(f[10])
		if e1 != nil || e2 != nil {
			return nil, errPolicyJournal
		}
		r.recovering, r.remaining, r.deleting = true, uint8(remaining), deleting
	}
	if !r.valid() || encodePolicyJournal(r) != raw {
		return nil, errPolicyJournal
	}
	return &r, nil
}

// A v1 forward record can transition once to v2 cleanup. The original
// forward intent is retained; neither terminal record can be cleared.
func legalJournalChange(old, next *policyRecord) bool {
	if next == nil || !next.valid() {
		return false
	}
	if old == nil {
		return next.completed == 0 && !next.pending && !next.recovering
	}
	if !old.valid() || old.boot != next.boot || old.index != next.index || old.baseline != next.baseline || old.invariant != next.invariant {
		return false
	}
	if old.recovering || next.recovering {
		return legalRecoveryChange(*old, *next)
	}
	if old.pending {
		return !next.pending && next.completed == old.completed+1
	}
	return old.completed < 6 && next.pending && next.completed == old.completed
}

// Caller supplies an existing trusted private directory (including trusted
// ancestors). No production path or CLI is connected. flock excludes only
// cooperating instances, not Merlin, MWG6, or privileged external writers.
// The descriptor-relative store never follows the final component symlink.
type policyJournal struct {
	dir, lock *os.File
	poisoned  bool
	fault     func(journalWritePoint) error // offline failure injection; nil in normal use
}

func privateStat(st *syscall.Stat_t, kind, perm uint32) bool {
	return st.Mode&syscall.S_IFMT == kind && st.Mode&07777 == perm && st.Uid == uint32(os.Geteuid()) && (kind != syscall.S_IFREG || st.Nlink == 1)
}
func journalFileStat(f *os.File) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	if f == nil || syscall.Fstat(int(f.Fd()), &st) != nil || !privateStat(&st, syscall.S_IFREG, 0600) {
		return st, errPolicyJournal
	}
	return st, nil
}
func withPolicyJournal(root string, fn func(*policyJournal) error) error {
	if fn == nil || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return errPolicyJournal
	}
	fd, e := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return errPolicyJournal
	}
	d := os.NewFile(uintptr(fd), "policy-directory")
	defer d.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || !privateStat(&st, syscall.S_IFDIR, 0700) {
		return errPolicyJournal
	}
	lfd, e := syscall.Openat(fd, policyLockName, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return errPolicyJournal
	}
	l := os.NewFile(uintptr(lfd), "policy-lock")
	defer l.Close()
	if _, e = journalFileStat(l); e != nil || syscall.Flock(lfd, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errPolicyJournal
	}
	j := &policyJournal{dir: d, lock: l}
	defer func() { j.poisoned = true }()
	if !j.active() || d.Sync() != nil {
		return errPolicyJournal
	}
	return fn(j)
}
func (j *policyJournal) active() bool {
	if j == nil || j.poisoned || j.dir == nil || j.lock == nil {
		return false
	}
	var d syscall.Stat_t
	if syscall.Fstat(int(j.dir.Fd()), &d) != nil || !privateStat(&d, syscall.S_IFDIR, 0700) {
		return false
	}
	st, e := journalFileStat(j.lock)
	if e != nil {
		return false
	}
	fd, e := syscall.Openat(int(j.dir.Fd()), policyLockName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), "policy-lock-check")
	defer f.Close()
	now, e := journalFileStat(f)
	return e == nil && st.Dev == now.Dev && st.Ino == now.Ino
}
func (j *policyJournal) readRaw(limit int64) (string, bool, error) {
	if !j.active() {
		return "", false, errPolicyJournal
	}
	fd, e := syscall.Openat(int(j.dir.Fd()), policyJournalName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(e, syscall.ENOENT) {
		return "", false, nil
	}
	if e != nil {
		return "", false, errPolicyJournal
	}
	f := os.NewFile(uintptr(fd), "policy-record")
	defer f.Close()
	a, e := journalFileStat(f)
	if e != nil || a.Size > limit {
		return "", false, errPolicyJournal
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(raw)) > limit {
		return "", false, errPolicyJournal
	}
	b, e := journalFileStat(f)
	if e != nil || a.Dev != b.Dev || a.Ino != b.Ino || a.Size != b.Size || a.Mtim != b.Mtim || a.Ctim != b.Ctim || int64(len(raw)) != b.Size || !j.active() {
		return "", false, errPolicyJournal
	}
	return string(raw), true, nil
}
func (j *policyJournal) load() (*policyRecord, error) {
	raw, present, e := j.readRaw(512)
	if e != nil || !present {
		return nil, e
	}
	return decodePolicyJournal(raw)
}
func (j *policyJournal) replace(old, next *policyRecord) error {
	if !legalJournalChange(old, next) {
		return errPolicyJournal
	}
	cur, e := j.load()
	if e != nil || (cur == nil) != (old == nil) || old != nil && *cur != *old {
		return errPolicyJournal
	}
	// Any uncertainty during a write poisons this handle. Never retry a failed
	// persistence operation blindly; preserve whatever record reached disk.
	if e = j.write(encodePolicyJournal(*next)); e != nil {
		j.poisoned = true
		return errPolicyJournal
	}
	return nil
}

// Fixed boundaries model an uncertain I/O return, not sudden power loss.
type journalWritePoint uint8

const (
	beforeTempSync journalWritePoint = iota + 1
	beforeRename
	afterRename
	afterDirectorySync
)

func (j *policyJournal) failAt(point journalWritePoint) error {
	if j.fault != nil {
		return j.fault(point)
	}
	return nil
}

func (j *policyJournal) write(raw string) error {
	if !j.active() {
		return errPolicyJournal
	}
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return e
	}
	name := fmt.Sprintf(".policy-%x.tmp", nonce)
	d := int(j.dir.Fd())
	fd, e := syscall.Openat(d, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "policy-temp")
	defer f.Close()
	defer syscall.Unlinkat(d, name)
	if _, e = journalFileStat(f); e != nil {
		return e
	}
	n, e := f.WriteString(raw)
	if e != nil || n != len(raw) {
		return errPolicyJournal
	}
	if e = j.failAt(beforeTempSync); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if !j.active() {
		return errPolicyJournal
	}
	if e = j.failAt(beforeRename); e != nil {
		return e
	}
	if e = syscall.Renameat(d, name, d, policyJournalName); e != nil {
		return e
	}
	if e = j.failAt(afterRename); e != nil {
		return e
	}
	if e = j.dir.Sync(); e != nil {
		return e
	}
	return j.failAt(afterDirectorySync)
}
