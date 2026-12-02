# L01.5.6 — offline plugin, JSON and lock functional gate (02/12/2026)

Operator explicitly prefers all pip warnings visible; do not use --root-user-action=ignore merely for cosmetic suppression. Prior optional suggestion superseded. No additional encryption required for local JSON prototype. Proton VPN Plus, autonomous router target.

Pinned source 9bd4662ddde2d439e4e8c900f0431e23958bd512:
- [environment](https://github.com/ProtonVPN/python-proton-core/blob/9bd4662ddde2d439e4e8c900f0431e23958bd512/proton/utils/environment.py): root defaults /etc/Proton, /var/cache/Proton, /var/log/Proton, /run/Proton; HOME/XDG changes alone do not relocate root. Do not instantiate default SSO yet: constructor opens global lock in default runtime path. Need scoped path integration for actual SSO, not modify original global dirs.
- [JSON backend](https://github.com/ProtonVPN/python-proton-core/blob/9bd4662ddde2d439e4e8c900f0431e23958bd512/proton/keyring/textfile.py): path_config constructor permits explicit directory; direct JSON write, corrupt JSON read deletes entry. Dummy corruption test only; real state recovery remains unvalidated. [Keyring](https://github.com/ProtonVPN/python-proton-core/blob/9bd4662ddde2d439e4e8c900f0431e23958bd512/proton/keyring/_base.py) public mapping API validates keys and values.
- [Loader](https://github.com/ProtonVPN/python-proton-core/blob/9bd4662ddde2d439e4e8c900f0431e23958bd512/proton/loader/loader.py) loads entry points, explicit class name skips validation; test explicit JSON class, not default factory path creation. [Session](https://github.com/ProtonVPN/python-proton-core/blob/9bd4662ddde2d439e4e8c900f0431e23958bd512/proton/session/api.py) constructor initializes blank lazy transport/session state; no network call requested. Actual async_api_request may retry and refresh automatically (up to three attempts in pinned source); previous pure model not a representation of exact provider behavior; assess before live use. [SSO](https://github.com/ProtonVPN/python-proton-core/blob/9bd4662ddde2d439e4e8c900f0431e23958bd512/proton/sso/sso.py) uses advisory fcntl.flock; test primitive on two descriptors, not SSO observer lifecycle or cross-process/crash durability.

## Operator action — offline probe
No installs, credentials, actual API, real session read, VPN changes. Python audit hook blocks selected socket connection/DNS/sendto and subprocess events for this diagnostic (not comprehensive OS sandbox). Create temporary private directory under existing lab only and delete it by TemporaryDirectory on normal/exception exit; no real state touched. Test all installed distribution entry point imports, explicit JSON loader, unauthenticated blank Session, dummy JSON persistence/reopen/update/delete/missing/corrupt behavior, permissions and flock contention/reacquire. Entry point import not transport activation, flock primitive not proof of SSO correctness. If a plugin fails, report failure and continue JSON tests; final nonzero. No assertion count claimed until execution. Script syntax checked by inspection only, not run on router by assistant. Prior 76/76 synthetic unchanged. No original changes or CI.

```sh
(
  /opt/bin/python3 -I -B - <<'PY'
import sys, os, json, tempfile, stat, fcntl
from pathlib import Path
from importlib.metadata import distribution
base = Path("/opt/merlin-wireguard-lab")
sys.path[:0] = [str(base / "core"), str(base / "python-deps")]
os.umask(0o077)

def no_network(event, args):
    if event in ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex", "socket.sendto", "subprocess.Popen"):
        raise RuntimeError("Offline probe: operation blocked")

sys.addaudithook(no_network)
from proton.loader import Loader
from proton.session import Session
from proton.keyring.textfile import KeyringBackendJsonFiles

def check(label, condition):
    if not condition:
        raise RuntimeError(label)
    print(label + ": PASS")

dist = distribution("proton-core")
check("Core version", dist.version == "0.7.4")
failed = 0
for ep in sorted(dist.entry_points, key=lambda e: (e.group, e.name)):
    try:
        ep.load()
        print("Plugin", ep.group, ep.name, "PASS")
    except Exception as e:
        print("Plugin", ep.group, ep.name, "FAIL", type(e).__name__, str(e))
        failed += 1
check("JSON loader", Loader.get("keyring", class_name="json") is KeyringBackendJsonFiles)
s = Session()
check("Fresh session unauthenticated", not s.authenticated)
with tempfile.TemporaryDirectory(prefix="offline-probe-", dir=base) as tmp:
    path = Path(tmp)
    k = KeyringBackendJsonFiles(path_config=tmp)
    k["lab-fixture"] = {"revision": 1, "kind": "dummy"}
    f = path / "keyring-lab-fixture.json"
    check("JSON persistence", json.loads(f.read_text()) == {"revision": 1, "kind": "dummy"})
    check("JSON permissions", stat.S_IMODE(f.stat().st_mode) == 0o600)
    k2 = KeyringBackendJsonFiles(path_config=tmp)
    check("Fresh backend read", k2["lab-fixture"]["revision"] == 1)
    k2["lab-fixture"] = {"revision": 2}
    check("JSON update", k["lab-fixture"] == {"revision": 2})
    del k2["lab-fixture"]
    check("JSON removal", not f.exists())
    try:
        k["lab-fixture"]
    except KeyError:
        print("Missing entry: PASS")
    else:
        raise RuntimeError("Missing entry not detected")
    f.write_text("{invalid")
    try:
        k["lab-fixture"]
    except KeyError:
        check("Corrupt dummy JSON rejected", not f.exists())
    else:
        raise RuntimeError("Corruption not detected")
    with open(path / "dummy.lock", "w") as a, open(path / "dummy.lock", "r+") as b:
        fcntl.flock(a, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            try:
                fcntl.flock(b, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print("Lock contention: PASS")
            else:
                raise RuntimeError("Unexpected simultaneous lock")
        finally:
            fcntl.flock(a, fcntl.LOCK_UN)
        fcntl.flock(b, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(b, fcntl.LOCK_UN)
        print("Lock reacquisition: PASS")
check("Temporary fixture removed", not path.exists())
print("plugin_failures=" + str(failed))
sys.exit(1 if failed else 0)
PY
  rc=$?
  printf 'offline_probe_exit=%s\n' "$rc"
  echo '=== END ==='
  exit "$rc"
)
```

Next analyze output, then design actual isolated SSO environment and scope normal authentication, respecting provider compatibility and unsupported API support finding; no authentication or provisioning performed now.
