# L01.5.9e — controlled single login comparison after operator account setting change
Operator supplied complete recursive listing of both previous attempt directories. Both contain only cache/gnupg with gpg.conf 56B, pubring.kbx 573B, pubring.kbx~ 32B, random_seed 600B, trustdb.gpg 1200B. No session.json or .session-* listed; directories 0700, files 0600. GPG keyring creation consistent with Core reaching modulus verification; does not prove signature accepted, credentials valid, exact endpoint, or remote session outcome. No raw artifacts collected.
Operator explicitly reports Windows official app login succeeded without human verification while 2FA disabled, then enabled 2FA shortly before Lab tests, and already disabled it again. Requests one ordinary authentication comparison to examine correlation. This is not a controlled causal comparison with Windows (client and network/risk context may differ), and 422/9001 remains human verification, not a 2FA error. Permit only one normal unchanged first-auth probe invocation with current account settings, no alternate routing, modified identity, challenge bypass or automatic retries. Stop on any provider challenge/denial. Recommend re-enable 2FA after test. If no process running, preserve current auth-lab with guarded rename to auth-lab-attempt-02, preserving attempt-01. No deletion or secrets printed. Then run unchanged first-auth-probe.py from L01_FIRST_AUTH_GATE.md once if both guard PASS. No new physical test result yet; no real session verified, no CI/original changes.
```sh
/opt/bin/python3 -I -B - <<'PY'
from pathlib import Path
p = Path("/opt/merlin-wireguard-lab/auth-lab")
q = p.with_name("auth-lab-attempt-02")
if not p.is_dir() or p.is_symlink():
    print("STOP: unexpected directory")
elif any(x.name == "session.json" or x.name.startswith(".session-") for x in p.iterdir()):
    print("STOP: session artifact exists; do not retry")
elif q.exists() or q.is_symlink():
    print("STOP: archive already exists")
else:
    p.rename(q)
    print("Second attempt preserved: PASS")
    print("Fresh auth-lab available: PASS")
PY
```
