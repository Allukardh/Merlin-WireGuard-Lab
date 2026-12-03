# L01.5.7b — physical SSO adapter regression PASS; next crypto gate
Actual mounted RDM attachment read directly in full, 5003 bytes, through END. 18 PASS output lines, one includes 50/50 individual unchanged-state cycles (do not add that count again to 18 as independent lines). adapter_probe_exit=0. Isolated 4 paths, empty index, dummy restoration, changed-state release and persisted state, 50 no-change cycles, deliberate account mismatch exception propagated, per-account lock and bookkeeping released, prior state retained, recovery update, no retained account handles, fresh SSO restore, temp cleanup all PASS. This supports the version-specific release adapter under serialized dummy operations, not all concurrency, crash durability or real refresh. No library modifications, tokens, real login, provisioning or original edits. 76/76 prior synthetic unchanged; 20/20 prior physical gate separate. No raw logs/host identifiers committed. Warnings remain visible.

## L01.5.8 — native cryptographic preflight
Pinned Core 0.7.4 source at 9bd4662ddde2d439e4e8c900f0431e23958bd512, proton/session/api.py lines 932 onward: _verify_modulus lazily imports python-gnupg, creates separate keyring under ExecutionEnvironment.path_cache/gnupg, imports bundled public SRP modulus signing key, decrypts signed modulus, validates signature and pinned fingerprint, raises ProtonCryptoError if invalid. async_authenticate calls this before challenge proof, then validates server proof. No real authentication attempted. Test actual GPG integration on bundled PUBLIC key only, no credentials, no signed valid modulus fixture supplied; negative fixture verifies rejection only. Temporary isolated config/cache/log/runtime paths, process-local PATH prefix, GPG config prohibits auto key retrieval and auto-start; actual GPG options/runtime behavior to be observed. Selected Python audit hook blocks network operations and subprocesses except Entware GPG, not OS sandbox for native child. Timeout30, cleanup via TemporaryDirectory on normal/exception exit; forced timeout may leave isolated files. No new packages or downloads. Test basic asyncio and imports for future local no-echo prompt; no actual prompt or input. No valid signed server proof, full SRP authentication, live API compatibility or refresh demonstrated. No altered installed Core, no provider bypass. Next assess actual result and separately scope normal single login using user's own Plus account (provider support unverified, stop on denial/MFA requiring operator, no password in logs or Git). No new synthetic/physical results claimed before execution.

```sh
(
  /opt/libexec/timeout-coreutils 30 /opt/bin/python3 -I -B -u - <<'PY'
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
PY
  rc=$?
  printf 'crypto_probe_exit=%s\n' "$rc"
  echo '=== END ==='
  exit "$rc"
)
```
