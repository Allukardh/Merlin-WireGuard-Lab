import sys, os, tempfile, shutil, asyncio, getpass, termios
from pathlib import Path

base = Path("/opt/merlin-wireguard-lab")
sys.path[:0] = [str(base / "core"), str(base / "python-deps")]
os.umask(0o077)
os.environ["PATH"] = "/opt/bin:" + os.environ.get("PATH", "")
gpg = shutil.which("gpg")
if not gpg or Path(gpg).parent != Path("/opt/bin"):
    raise RuntimeError("Entware GPG not found")

def offline(event, args):
    if event in ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname",
                 "socket.gethostbyname_ex", "socket.sendto"):
        raise RuntimeError("Offline probe: network operation blocked")
    if event == "subprocess.Popen" and shutil.which(os.fsdecode(args[0])) != gpg:
        raise RuntimeError("Offline probe: unexpected executable")

sys.addaudithook(offline)
from proton.utils import ExecutionEnvironment
from proton.session.api import Session, SRP_MODULUS_KEY, SRP_MODULUS_KEY_FINGERPRINT
from proton.session.exceptions import ProtonCryptoError
import gnupg

def check(label, ok):
    if not ok:
        raise RuntimeError(label)
    print(label + ": PASS", flush=True)

async def event_check():
    await asyncio.sleep(0)
    return True

check("Async event loop", asyncio.run(event_check()))
check("Local password prompt modules", callable(getpass.getpass) and hasattr(termios, "tcgetattr"))
with tempfile.TemporaryDirectory(prefix="crypto-probe-", dir=base) as tmp:
    root = Path(tmp)
    env = ExecutionEnvironment()
    for name in ("config", "cache", "logs", "runtime"):
        setattr(env, "_path_" + name, str(root / name))
    home = Path(env.path_cache) / "gnupg"
    home.mkdir(mode=0o700)
    (home / "gpg.conf").write_text("no-auto-key-retrieve\nauto-key-locate local\nno-autostart\n")
    g = gnupg.GPG(gpgbinary=gpg, gnupghome=str(home))
    result = g.import_keys(SRP_MODULUS_KEY)
    check("Proton public key import", SRP_MODULUS_KEY_FINGERPRINT.upper() in
          [x.upper() for x in result.fingerprints])
    check("Public key fingerprint", SRP_MODULUS_KEY_FINGERPRINT.upper() in
          [x["fingerprint"].upper() for x in g.list_keys()])
    s = Session()
    try:
        s._verify_modulus("OFFLINE INVALID MODULUS FIXTURE")
    except ProtonCryptoError:
        print("Invalid modulus rejected by Core: PASS", flush=True)
    else:
        raise RuntimeError("Invalid modulus accepted")
    check("Session still unauthenticated", not s.authenticated)
check("Temporary fixture removed", not root.exists())
