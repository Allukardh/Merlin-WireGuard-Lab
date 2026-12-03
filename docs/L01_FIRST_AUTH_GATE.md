# L01.5.8a — native crypto PASS; first scoped login experiment
Actual mounted attachment 3258 bytes, complete through END. Seven PASS output lines: asyncio event loop, getpass/termios availability, Proton bundled public key import/fingerprint, invalid modulus rejection via Core, session remains unauthenticated, temporary cleanup. crypto_probe_exit=0. Negative cryptographic fixture only; no valid signed server modulus, actual credentials, TLS exchange, account session, live catalogue or refresh tested. Previous 76/76 synthetic, 20/20 offline physical, 18/18 SSO adapter (50/50 cycles) separate.

## L01.5.9a — first direct authentication gate
User previously authorized own Proton VPN Plus account for Lab and simple local JSON, no extra encryption. User executes explicitly on local interactive terminal. Normal official Core Session.async_authenticate, direct official AiohttpTransport and prod environment, retains upstream TLS pinning, signed modulus and server proof verification. Truthful Lab user agent and documented default appversion Other; no impersonation, alternate route, header tricks, retry-on-denial or verification bypass. Unsupported router API finding remains; no guarantee provider accepts this client. Source review pinned api.py authenticate/2FA/verify_modulus and transports/aiohttp.py/environment. One auth invocation on fresh Session, one normal TOTP validation if needed (no FIDO2/human verification support in probe; stop on rejection, unsupported challenge, timeout). Timeout bounds async wait, not blocking native GPG/TTY time. No credentials in args, source, Git or report; prompt via /dev/tty, getpass fallback treated as error. If terminal capture exposes secret do not upload raw log. New auth-lab directory only, refuses existing; process-local path override and GPG settings from prior tests. No SSO adapter activation for first login; single direct Session to separate provider authentication evidence from persistence observer behavior. Only after completed auth and session fields present, write own session state as JSON to fresh 0600 file using same-directory temp/fsync/replace, no main password stored, no raw state output. File fsync not full directory durability, no multi-process writer handling; this is experimental, not final persistence integration. Login creates server-side session; even if local save fails or MFA incomplete, possible remote session remains; inspect account via official settings if needed. No automatic logout, retry or cleanup after failure. No catalogue query, certificate, tunnel or VPN configuration changes. No existing client session read. This is an operator action, no actual login performed by assistant. Sanitized exception type and numeric HTTP/provider status only, no response bodies. No claims of physical execution or validation of this new script. Warnings visible. No original edits or CI.
```sh
(
  /opt/bin/python3 -I -B -u - <<'PY'
import sys, os, json, asyncio, getpass, warnings, tempfile, shutil
from pathlib import Path

base = Path("/opt/merlin-wireguard-lab")
sys.path[:0] = [str(base / "core"), str(base / "python-deps")]
os.umask(0o077)
os.environ["PATH"] = "/opt/bin:" + os.environ.get("PATH", "")
from proton.session import Session
from proton.session.transports import AiohttpTransport
from proton.session.exceptions import ProtonAPIError
from proton.utils import ExecutionEnvironment

def secret(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(prompt)

async def main():
    if shutil.which("gpg") != "/opt/bin/gpg":
        raise RuntimeError("GPG unavailable")
    with open("/dev/tty", "rb", buffering=0) as tty:
        if not os.isatty(tty.fileno()):
            raise RuntimeError("No interactive terminal")
    root = base / "auth-lab"
    if root.exists() or root.is_symlink():
        print("STOP: auth-lab already exists")
        return 1
    root.mkdir(mode=0o700)
    env = ExecutionEnvironment()
    for name in ("config", "cache", "logs", "runtime"):
        setattr(env, "_path_" + name, str(root / name))
    home = Path(env.path_cache) / "gnupg"
    home.mkdir(mode=0o700)
    (home / "gpg.conf").write_text("no-auto-key-retrieve\nauto-key-locate local\nno-autostart\n")
    s = Session(appversion="Other", user_agent="Merlin-WireGuard-Lab/0.1 (Linux; Asuswrt-Merlin)")
    s.transport_factory = AiohttpTransport
    s.environment = "prod"
    username = secret("Proton username (hidden): ").strip()
    password = secret("Proton password (hidden): ")
    if not username or not password:
        print("STOP: empty input")
        return 1
    try:
        ok = await asyncio.wait_for(s.async_authenticate(username, password), timeout=90)
    finally:
        del password, username
    if not ok or not s.authenticated:
        print("STOP: authentication not accepted")
        return 1
    if s.needs_twofa:
        print("Two-factor authentication required")
        code = secret("TOTP code (hidden; Enter to stop): ").strip()
        if len(code) != 6 or not code.isascii() or not code.isdigit():
            print("STOP: no valid TOTP input")
            return 1
        try:
            ok = await asyncio.wait_for(s.async_validate_2fa_code(code), timeout=60)
        finally:
            del code
        if not ok or s.needs_twofa or not s.authenticated:
            print("STOP: two-factor authentication incomplete")
            return 1
    state = s.__getstate__()
    if not all(state.get(k) for k in ("UID", "AccessToken", "RefreshToken", "AccountName", "Scopes")):
        print("STOP: incomplete session state")
        return 1
    fd, tmp = tempfile.mkstemp(prefix=".session-", dir=root)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, root / "session.json")
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    print("Authentication: PASS")
    print("Session saved locally: PASS")
    return 0

try:
    rc = asyncio.run(main())
except ProtonAPIError as e:
    print("STOP: provider response", type(e).__name__, "HTTP", e.http_code)
    try:
        print("Provider code:", int(e.body_code))
    except (KeyError, TypeError, ValueError):
        pass
    rc = 1
except (KeyboardInterrupt, EOFError):
    print("STOP: interrupted")
    rc = 1
except Exception as e:
    print("STOP:", type(e).__name__)
    rc = 1
sys.exit(rc)
PY
  rc=$?
  printf 'auth_probe_exit=%s\n' "$rc"
  echo '=== END ==='
  exit "$rc"
)
```
