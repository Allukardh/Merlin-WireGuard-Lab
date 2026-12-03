# L01.5.12a — partial physical HV fixture result and correction
Complete mounted operator log read: four checks PASS (direct auth preserves challenge, retains details, no retry, no session created). Public API wrapper raises ProtonAPIHumanVerificationNeeded as expected, but assertion Public API typed challenge fails; hv_probe_exit=1, END present. Subsequent checks did not execute. Source at pinned ProtonVPN/python-proton-core 9bd4662ddde2d439e4e8c900f0431e23958bd512 proton/session/exceptions.py: HumanVerificationMethods property reads Details.Methods, not Details.HumanVerificationMethods. Our synthetic fixture used wrong key; direct test also checked wrong key. Correct both, leave property assertion unchanged. No evidence of additional provider/library defect. Mock endpoint auth/info does not establish real failing endpoint or challenge method. No real network/auth; four PASS are physical executions of mock tests, no increment to earlier 76/76 synthetic. No claim rerun yet. Exact corrected command:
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
                        "Methods": ["captcha"],
                        "WebUrl": "https://example.invalid/fixture"}
        })

async def main():
    s = Session()
    s.transport_factory = FixtureTransport
    try:
        await s.async_authenticate("dummy", "dummy")
    except ProtonAPIError as e:
        check("Direct auth preserves challenge", e.http_code == 422 and e.body_code == 9001)
        check("Direct auth retains details", e.json_data["Details"]["Methods"] == ["captcha"])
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

## L01 — resiliência entre alternativas de aquisição e autorização (02/12/2026)
Determinação do operador: investigar e dar disposição fundamentada a todas as cinco linhas (Python Core + verificação humana interativa; Go oficial; código de dispositivo; QR Code; aquisição sem autenticação), inclusive se a primeira funcionar. Não encerrar as restantes por sucesso inicial. Esgotar opções legítimas ao alcance, sem exigir consulta ao suporte como pré-requisito; não contornar desafios/controles nem repetir login negado. Separar evidência documental, fixture, execução física, acesso autorizado, completude/freshness do catálogo e renovação real. Identificar dependências compartilhadas (QR e código podem usar a mesma autorização; Go/Python podem compartilhar backend), falhas correlacionadas e alternativas realmente independentes; não prometer cinco fallbacks. Se linha inviável/sem interface legítima comprovada, registrar limite e evidência, não forçar teste real. Avaliar contratos, mudanças, detecção de indisponibilidade, preservação do último catálogo válido e estado stale/desconhecido antes de eventual escolha principal/reserva, sem failover para evadir bloqueio do provedor. L01 permanece exclusiva e deliberação conjunta obrigatória antes de L02–L06.
