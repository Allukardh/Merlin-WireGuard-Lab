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
