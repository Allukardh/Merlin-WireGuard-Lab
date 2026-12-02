# L01.5.4 — Entware feasibility and simple local state (02/12/2026)

Operator explicitly accepts local JSON session storage in router for lab, no extra encryption required now, may revisit later. This supersedes prior "not approved" for local JSON in L01_CORE_AUTH_AND_WIRE_SCHEMA; not approval to publish secret or store main password unnecessarily. Use local nonshared private location, basic restrictive permissions, no secret printing/backups/Git, no additional crypto subsystem in prototype. Operator account Proton VPN Plus; full autonomy remains goal. Proton Core candidate, not final architecture. No auth, install, router or original repo action performed.

## Public Entware feed feasibility
https://bin.entware.net/aarch64-k3.10/Packages.html consulted 02/12/2026. Public feed: python3 3.14.7-2; python3-requests 2.34.2-2; python3-bcrypt 5.0.0-1; python3-pyopenssl 26.4.0-1; python3-cryptography 50.0.2-1; gnupg2 2.5.21-2; python3-pip 26.2.1-1; ca-bundle and ca-certificates 20260816-2. python3-aiohttp and python3-gnupg not found by exact text search; not proof unavailable via other packages or versions. python3-openssl is stdlib SSL, not PyOpenSSL. Core 0.7.4 requires requests,bcrypt,python-gnupg,pyopenssl,aiohttp. Need actual existing runtime and dependency plan before install; newer Python/bcrypt/crypto compatibility untested, ABI/glibc and transitive wheels unknown. No blind upgrades, no pip global installs, no custom registry credentials. Consider isolated dependency path, only if native feasibility proven. Existing Entware metadata may differ from current feed. No package size or RAM estimate yet.

## Offline mock lifecycle
[session-lifecycle.mjs](../experiments/l01/session-lifecycle.mjs) pure abstract model, no live requests, credentials, JSON implementation or retries. A successful session refresh allows catalogue update; denied refresh/MFA needs operator; explicit deny/rate limit holds; invalid/network response retains old catalogue marked stale; storage failure doesn't silently create sessions. Stale inventory is not proof of live eligibility. State recovery, bounded backoff, persistence and actual provider semantics still unimplemented; no automatic recovery from held state in this simple model. 13/13 V8 assertions:
- PASS normal catalog update
- PASS expiry does not trigger catalogue request
- PASS successful refresh resumes normal operation
- PASS refresh denied requires operator
- PASS MFA requires interaction
- PASS access denial stops automatic queries
- PASS rate limit holds automatic queries
- PASS storage loss does not initiate authentication
- PASS corrupt storage requires explicit intervention
- PASS network failure preserves last catalogue as stale
- PASS invalid response cannot replace usable catalogue
- PASS no catalogue does not become usable after failure
- PASS refresh success cannot unlock denied state

## Next physical observation — operator runs in router SSH/RDM
Read-only installed-package/metadata and import-discovery probe. No opkg update, package install, TLS network connection, credential or config reads. python -I isolates user-site/PYTHONPATH; find_spec indicates discoverability not successful import. SSL CA bool is local trust store loading only, not TLS handshake. If python missing/fails, return output, do not upgrade/reinstall. Package info may be stale; no global inventory or paths with account data. If a package is missing, separate simulation/approval before install. 
```sh
(
  echo '=== PROTON CORE PREFLIGHT ==='
  /bin/busybox uname -m
  /bin/busybox df -h /opt
  if [ -x /opt/bin/python3 ]; then
    /opt/bin/python3 -I -c 'import sys, ssl, importlib.util; print("Python:",sys.version.split()[0]); print("TLS:",ssl.OPENSSL_VERSION); print("CA:",bool(ssl.create_default_context().get_ca_certs())); print("\n".join(n+": "+str(importlib.util.find_spec(n) is not None) for n in ("requests","bcrypt","gnupg","OpenSSL","aiohttp","pip")))'
    printf 'python_probe_exit=%s\n' "$?"
  else
    echo 'python3=not found at /opt/bin/python3'
  fi
  for p in python3 python3-requests python3-bcrypt python3-pyopenssl python3-aiohttp python3-gnupg python3-pip gnupg2 ca-bundle ca-certificates; do
    echo "=== $p ==="
    /opt/bin/opkg list-installed "$p"
    /opt/bin/opkg info "$p" | /bin/busybox grep -E '^(Package|Version|Depends|Status|Architecture|Size|Installed-Size):'
  done
  echo '=== END ==='
)
```
No need to repeat old general native inventory. Actual output determines minimal dependencies. L02 offline identity/provisioning lifecycle still independent; no provider/auth requests until scoped next experiment and compatibility assessed. No Actions, no original modifications.
