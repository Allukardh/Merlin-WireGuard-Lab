# L01.5.12 — self-directed auth research, official Core vs Go vs device authorization
Operator explicitly prefers exhausting accessible options without seeking provider support. Support is no longer a mandatory prerequisite; prior provider disposition retained as evidence, not universal technical impossibility. L01 exclusive, downstream suspended. No new live requests, no credentials, no client impersonation, no bypass of required challenge or browser origin restrictions.

## Sources actually inspected
- Official Python Core stable branch verified 9bd4662ddde2d439e4e8c900f0431e23958bd512, 2026-04-27, setup.py 0.7.4. api.py lines 214–219 maps 422/9001 in public API wrapper; direct async_authenticate invokes internal request and generic error retains json_data; async_human_verif_provide_token stub lines 545–546 unchanged. async_fork and async_import_fork lines 549–602 exist, sender needs parent session, import requires valid selector; import sets UID/tokens/scopes but does not set AccountName. Not a full TV device enrollment, no independent client ID proven. No extracting existing app session.
- Official Go library ProtonMail/go-proton-api master pin c1213d030749f710cc0ac4d2e2a4ad2ff62bc3c4, MIT. manager_auth.go exposes NewClientWithLoginWithHVToken and NewClientWithRefresh; server SRP proof check conditional on configuration (must retain verification). manager_user.go GetCaptcha exists. Interface accepting real verification proof is not proof of browser integration or VPN-scoped session. go.mod Go1.26.1/toolchain1.26.11; current local container Go1.23.2 amd64, not enough for actual build. No toolchain download or build attempted. Candidate for audit, not install or credential entry.
- Official Android VPN pin ebc6b75397e387145ba2b107c0acf844aa319d2a: TvQrLoginViewModel.kt, PollSessionFork.kt. App uses authRepository.getSessionForks, user code, explicit polling and 10-minute timeout, account setup. This is genuine device authorization; not simply a TOTP, not a CAPTCHA solver. No public independent client registration established. Inspect supported client identification and scope before actual enrollment; no official TV impersonation.
- https://github.com/ProtonMail/WebClients/issues/473 — community feature request for CLI-compatible human verification. Proposed redirects/polling are not implemented vendor contracts in the retrieved issue.
- https://pkg.go.dev/github.com/Arsylk/proton-auth — third-party library claims browser-assisted human verification but explicitly removes browser framing protection and alters origin/cookie behavior; do not adopt this technique. No executable downloaded, no credentials entered.
- https://proton-cli.lerchster.dev/help/troubleshooting/ — third-party documentation claims human-completed challenge in normal browser and continuation; repository roman-16/proton-cli pin 32658758c36317e1b9f9e6b3233eef3531c23e51 includes auth and QR/fork code; exact verification contract and VPN scope not proven, not a recommendation to install. https://github.com/roman-16/proton-cli describes Mail/Drive/Calendar/Pass/Contacts, not VPN. Need review actual contract, do not treat a challenge handle as proof by assumption.
- https://protonvpn.com/support/android-tv confirms official TV authorization. No new evidence of a supported paid catalog API.

## L01.5.12a — first offline installed-Core challenge diagnostic
Use fabricated error and transport only, no real login or real tokens. Direct auth test challenges at mock auth/info (actual prior failing endpoint unknown), verifies generic error retains structured details and does not retry. Public API fixture checks typed error/methods/handle and no retry. Confirm fork/import methods exist but do not call them or manufacture session. Selected Python audit guard, not OS sandbox. Test script prepared, not executed by assistant; physical result pending. No new tests credited. Exact command below. Next: audit legitimate browser handoff and QR initiation for independent client identity, then scope a real interactive test only if feasible without evading provider restrictions. No support prerequisite. No original projects, CI or new packages. Prior L01 76/76 synthetic, L02.1 19/19 suspended.

```sh
(
  /opt/bin/python3 -I -B -u - <<'PY'
import sys, asyncio
from pathlib import Path
base = Path("/opt/merlin-wireguard-lab")
sys.path[:0] = [str(base / "core"), str(base / "python-deps")]

def offline(event, args):
    if event in ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname",
                 "socket.gethostbyname_ex", "socket.sendto", "subprocess.Popen"):
        raise RuntimeError("Offline probe: blocked operation")

sys.addaudithook(offline)
from proton.session import Session
from proton.session.exceptions import ProtonAPIError, ProtonAPIHumanVerificationNeeded

def check(label, ok):
    if not ok:
        raise RuntimeError(label)
    print(label + ": PASS", flush=True)

calls = []
class FixtureTransport:
    def __init__(self, session):
        pass
    async def async_api_request(self, endpoint, *args, **kwargs):
        calls.append(endpoint)
        raise ProtonAPIError(422, {}, {
            "Code": 9001, "Error": "Offline fixture",
            "Details": {"HumanVerificationToken": "DUMMY-NOT-A-TOKEN",
                        "HumanVerificationMethods": ["captcha"],
                        "WebUrl": "https://example.invalid/fixture"}
        })

async def main():
    s = Session()
    s.transport_factory = FixtureTransport
    try:
        await s.async_authenticate("dummy", "dummy")
    except ProtonAPIError as e:
        check("Direct auth preserves challenge", e.http_code == 422 and e.body_code == 9001)
        check("Direct auth retains details", e.json_data["Details"]["HumanVerificationMethods"] == ["captcha"])
    else:
        raise RuntimeError("Missing challenge")
    check("No retry on auth challenge", calls == ["/auth/info"])
    check("No session created", not s.authenticated and s.__getstate__() == {})
    calls.clear()
    try:
        await s.async_api_request("/lab-fixture")
    except ProtonAPIHumanVerificationNeeded as e:
        check("Public API typed challenge", e.HumanVerificationMethods == ["captcha"])
        check("Challenge handle preserved internally", e.HumanVerificationToken == "DUMMY-NOT-A-TOKEN")
    else:
        raise RuntimeError("Missing typed challenge")
    check("No retry on public challenge", calls == ["/lab-fixture"])
    check("Fork/import methods present", callable(s.async_fork) and callable(s.async_import_fork))
    check("Still unauthenticated", not s.authenticated)

asyncio.run(main())
PY
  rc=$?
  printf 'hv_probe_exit=%s\n' "$rc"
  echo '=== END ==='
  exit "$rc"
)
```
