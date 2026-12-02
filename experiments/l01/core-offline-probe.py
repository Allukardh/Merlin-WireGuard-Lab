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
