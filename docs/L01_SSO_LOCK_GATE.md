# L01.5.6c — full offline Core gate PASS; L01.5.7 SSO observer investigation

Actual mounted operator attachment read in full (4150 characters, complete through END). 20 PASS lines after command, including seven entry points (cli, prod, json, aiohttp, alternativerouting, auto, requests), Core version, JSON loader, blank unauthenticated Session, dummy JSON persistence/0600/reopen/update/removal/missing/corrupt rejection, flock contention/reacquisition, temporary directory removal. plugin_failures=0, offline_probe_exit=0. No account, live transport activation or API request; no network/provision/VPN changes. Audit hook selected operations only, not OS sandbox. Previous 76/76 synthetic tests unchanged, 11/11 earlier runtime checks separate. No raw terminal identifiers committed.

## Source finding: potentially unreleased lock on unchanged state
Pinned official source [SSO](https://github.com/ProtonVPN/python-proton-core/blob/9bd4662ddde2d439e4e8c900f0431e23958bd512/proton/sso/sso.py), _acquire_session_lock opens and exclusively flocks account lock; _release_session_lock returns early when cached data equals new data, before final account unlock. Possible held lock on unchanged state, not yet reproduced on ASUS. Do not attempt repeated blocking lock operations if observed. [Session](https://github.com/ProtonVPN/python-proton-core/blob/9bd4662ddde2d439e4e8c900f0431e23958bd512/proton/session/api.py) persistence observer methods and state serialization, [ExecutionEnvironment](https://github.com/ProtonVPN/python-proton-core/blob/9bd4662ddde2d439e4e8c900f0431e23958bd512/proton/utils/environment.py) root path defaults, [Singleton](https://github.com/ProtonVPN/python-proton-core/blob/9bd4662ddde2d439e4e8c900f0431e23958bd512/proton/utils/metaclasses.py) process-local instance. Test temporarily overrides private path fields of instance only, not a supported configuration API or final integration. All paths inside temporary isolated lab directory. No system path access requested, no environment overrides of provider endpoints, no real credentials or tokens; dummy identifier is only a serialized local fixture, not authentication evidence. Actual Core source unchanged. Test internal observer update, restore, changed-state unlock and unchanged-state unlock via a separate nonblocking descriptor; on failure exit without another blocking acquisition. timeout-coreutils path from historical native inventory, 30s bound, temporary fixture may remain if killed (inspect only, no automatic broad deletion). No GnuPG subprocess, selected socket and subprocess audit guard retained. If bug confirmed, prefer evaluating a small isolated persistence adapter via documented observer registration, not patching global Core; production design pending. No real auth, provisioning, VPN/original changes or CI. Keep pip warnings visible. 

## L01.5.7a — operator executes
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
from proton.sso import ProtonSSO

def check(label, ok):
    if not ok:
        raise RuntimeError(label)
    print(label + ": PASS", flush=True)

def lock_released(path):
    with path.open("r+") as fd:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True

with tempfile.TemporaryDirectory(prefix="sso-probe-", dir=base) as tmp:
    root = Path(tmp)
    env = ExecutionEnvironment()
    # Process-local test override of pinned implementation, not a production API.
    for name in ("config", "cache", "logs", "runtime"):
        setattr(env, "_path_" + name, str(root / name))
        check("Isolated " + name, Path(getattr(env, "path_" + name)) == root / name)
    sso = ProtonSSO(keyring_backend_name="json")
    check("Empty index", sso.sessions == [])
    account = "lab-fixture"
    # Artificial identifier only; no access/refresh tokens or real account.
    fixture = {"AccountName": account, "UID": "OFFLINE-FIXTURE",
               "LabRevision": 1}
    sso._release_session_lock(account, fixture)
    check("Dummy index", sso.sessions == [account])
    s = sso.get_session(account)
    state = s.__getstate__()
    check("Restore dummy state", s.AccountName == account and
          state.get("LabRevision") == 1 and
          state.get("AccessToken") is None and state.get("RefreshToken") is None)
    s._requests_lock()
    s.__setstate__(dict(state, LabRevision=2))
    s._requests_unlock()
    check("Observer update", sso.get_session(account).__getstate__().get("LabRevision") == 2)
    locks = list((root / "runtime").glob("proton-sso-*.lock"))
    check("Account lock located", len(locks) == 1)
    check("Changed-state lock released", lock_released(locks[0]))
    # Important: do not attempt another blocking acquisition after this check.
    s._requests_lock()
    s._requests_unlock()
    released = lock_released(locks[0])
    print("Unchanged-state lock released:", "PASS" if released else "FAIL", flush=True)
print("Temporary fixture removed:", "PASS" if not root.exists() else "FAIL", flush=True)
sys.exit(0 if released and not root.exists() else 1)
PY
  rc=$?
  printf 'sso_probe_exit=%s\n' "$rc"
  echo '=== END ==='
  exit "$rc"
)
```
Script reviewed against pinned source, not physically executed by assistant. New physical results pending. On timeout report exit124 or actual error. No claim of SSO correctness until result.
