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
