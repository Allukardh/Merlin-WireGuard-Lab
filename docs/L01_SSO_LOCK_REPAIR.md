# L01.5.7a — SSO unchanged-state lock defect physically reproduced (02/12/2026 BRT)

Complete mounted RDM attachment read directly, 3319 bytes, ending END. 11/12 checks pass; isolated config/cache/logs/runtime, empty index, dummy index, restore, observer update, account lock located, changed-state lock released, temporary fixture removed. Unchanged-state lock released: FAIL; sso_probe_exit=1. No timeout, no second blocking acquire attempted after failure. No credentials or provider access, no VPN changes. This confirms the pinned Core 0.7.4 SSO path retains the account flock when state is unchanged; not proof about other revisions or all clients. Prior 20/20 offline Core probe and 76/76 synthetic unchanged.

## L01.5.7b — experimental minimal adapter
Pinned SSO implementation opens one account lock descriptor in _adv_locks and caches prior state in _session_data_cache; _release_session_lock returns early for identical state before unlock, or raises validation error before unlock. A process-local subclass wraps the existing release method in try/finally, drops its per-account cache entry and closes the stored descriptor (closing releases flock). Preserve upstream persistence and exception propagation. No installed Core source edits, no monkeypatch of provider behavior, no real tokens. This is version-specific use of private fields, not a supported production extension or complete concurrency/durability solution. It assumes serialized operations per SSO instance; does not address errors during acquisition, crash-atomic JSON, multi-process stale state, global lock lifecycle, or concurrent same-account calls. No new runtime tests executed by assistant. Physical probe repeats 50 no-change cycles, changed-state update, deliberate dummy account mismatch ValueError, validates lock and bookkeeping release, unchanged saved state after error, recovery update, new SSO instance restore, cleanup. Timeout30 prevents indefinite blocking; temp may remain on forced termination. Selected Python audit events blocked, not OS sandbox. No warning suppression, network, auth, provisioning or original repo modifications.

```sh
(
  /opt/libexec/timeout-coreutils 30 /opt/bin/python3 -I -B -u - <<'PY'
import sys, os, tempfile, fcntl
from pathlib import Path

base = Path("/opt/merlin-wireguard-lab")
sys.path[:0] = [str(base / "core"), str(base / "python-deps")]
os.umask(0o077)

def offline(event, args):
    if event in ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname",
                 "socket.gethostbyname_ex", "socket.sendto", "subprocess.Popen"):
        raise RuntimeError("Offline probe: operation blocked")

sys.addaudithook(offline)
from proton.utils import ExecutionEnvironment
"""Experimental adapter for pinned Core 0.7.4, not production code."""
from proton.sso import ProtonSSO


class LabSSO(ProtonSSO):
    def _release_session_lock(self, account_name, new_data):
        try:
            return super()._release_session_lock(account_name, new_data)
        finally:
            if account_name:
                self._session_data_cache.pop(account_name, None)
                lock = self._adv_locks.pop(account_name, None)
                if lock is not None:
                    # Closing this descriptor also releases its flock.
                    lock.close()

def check(label, ok):
    if not ok:
        raise RuntimeError(label)
    print(label + ": PASS", flush=True)

def lock_free(path):
    with path.open("r+") as fd:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True

with tempfile.TemporaryDirectory(prefix="sso-adapter-", dir=base) as tmp:
    root = Path(tmp)
    env = ExecutionEnvironment()
    for name in ("config", "cache", "logs", "runtime"):
        setattr(env, "_path_" + name, str(root / name))
        check("Isolated " + name, Path(getattr(env, "path_" + name)) == root / name)

    sso = LabSSO(keyring_backend_name="json")
    check("Empty index", sso.sessions == [])
    account = "lab-fixture"
    fixture = {"AccountName": account, "UID": "OFFLINE-FIXTURE", "LabRevision": 1}
    sso._release_session_lock(account, fixture)
    s = sso.get_session(account)
    state = s.__getstate__()
    check("Restore dummy", s.AccountName == account and state.get("LabRevision") == 1
          and state.get("AccessToken") is None and state.get("RefreshToken") is None)
    s._requests_lock()
    s.__setstate__(dict(state, LabRevision=2))
    s._requests_unlock()
    locks = list((root / "runtime").glob("proton-sso-*.lock"))
    check("Account lock found", len(locks) == 1)
    check("Changed-state release", lock_free(locks[0]))
    check("Changed-state persisted", sso.get_session(account).__getstate__().get("LabRevision") == 2)

    for i in range(50):
        s._requests_lock()
        s._requests_unlock()
        if not lock_free(locks[0]) or sso._adv_locks or sso._session_data_cache:
            raise RuntimeError("Unchanged-state cycle " + str(i + 1))
    print("Unchanged-state cycles: 50/50 PASS", flush=True)

    state = s.__getstate__()
    sso._acquire_session_lock(account, state)
    try:
        sso._release_session_lock(account, dict(state, AccountName="wrong-fixture"))
    except ValueError:
        check("Exception propagated", True)
    else:
        raise RuntimeError("Expected validation error")
    check("Exception lock released", lock_free(locks[0]))
    check("Exception bookkeeping cleared", not sso._adv_locks and not sso._session_data_cache)
    check("Previous state preserved", sso.get_session(account).__getstate__().get("LabRevision") == 2)

    s._requests_lock()
    s.__setstate__(dict(state, LabRevision=3))
    s._requests_unlock()
    check("Recovery update", lock_free(locks[0]) and
          sso.get_session(account).__getstate__().get("LabRevision") == 3)
    check("No retained account handles", not sso._adv_locks and not sso._session_data_cache)
    reopened = LabSSO(keyring_backend_name="json")
    check("Fresh SSO restore", reopened.get_session(account).__getstate__().get("LabRevision") == 3)

check("Temporary fixture removed", not root.exists())
PY
  rc=$?
  printf 'adapter_probe_exit=%s\n' "$rc"
  echo '=== END ==='
  exit "$rc"
)
```

Next verify actual output; no move to real login until evidence and scope. Actions zero.
