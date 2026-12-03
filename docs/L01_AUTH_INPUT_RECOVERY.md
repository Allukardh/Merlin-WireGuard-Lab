# L01.5.9a — operator input error and directory guard

Operator pasted second-run STOP: auth-lab already exists, auth_probe_exit=1, END. Reports mistyped hidden input in first run. No first-run output supplied, so provider response, authentication result and possible remote session unknown. Second run stopped before login by existing-directory guard. No reason to treat this as provider rejection or successful login. No automatic retries, no bypass. Inspect only local artifact names; do not print contents. If first attempt was known incorrect input or interrupted, no running probe, and no session.json or .session-* artifact, preserve the entire old directory by rename, not deletion. If any session artifact or unexpected directory, stop. Archive name fixed and refuses existing. Run this scoped command only under these conditions:

```sh
/opt/bin/python3 -I -B - <<'PY'
from pathlib import Path
p = Path("/opt/merlin-wireguard-lab/auth-lab")
q = p.with_name("auth-lab-attempt-01")
if not p.is_dir() or p.is_symlink():
    print("STOP: unexpected directory")
elif any(x.name == "session.json" or x.name.startswith(".session-") for x in p.iterdir()):
    print("STOP: session artifact exists; do not retry")
elif q.exists() or q.is_symlink():
    print("STOP: archive already exists")
else:
    p.rename(q)
    print("Previous attempt preserved: PASS")
    print("Fresh auth-lab available: PASS")
PY
```

On PASS, operator may rerun original probe once for corrected input; if first response was provider denial other than incorrect credentials, challenge or unknown, report actual sanitized STOP first rather than retry. Can use local password manager paste. To show username without exposing password, replace original username line with two lines using /dev/tty (stdin is heredoc): with open("/dev/tty", "r+", encoding="utf-8") as tty: then indented tty.write("Proton username: "); tty.flush(); username = tty.readline().strip(). Redact visible username before sharing logs. No password/OTP display or persistence, no change to auth protocol. Existing remote session possible even without local JSON. No actual first attempt status verified, no new physical or synthetic PASS, no original changes or CI.
