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
