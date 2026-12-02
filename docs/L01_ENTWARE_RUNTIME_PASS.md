# L01.5.4e — dependency recovery and physical runtime PASS (02/12/2026)

Actual mounted RDM attachment read in full, 4429 characters; complete through END. libzstd 1.5.7-1 configured, install_exit=0, final list 80 package entries (count from output), 44 added relative to historical 36-package base. All 11 runtime exit markers zero: Python --version, ssl, requests, bcrypt, OpenSSL, cryptography, compression.zstd, pip imports, TLS CA load, pip --version, GnuPG --version. Python 3.14.7, OpenSSL 3.5.9 (29 Sep 2026), CA_count=120, pip 26.2.1, GnuPG 2.5.21/libgcrypt 1.12.4. No TLS connection tested; no GnuPG operation/signing/key handling; no Proton Core or account operations. /opt 3.6G total, 76.6M used, 3.3G available, 2%. Difference 53.0M from prior 23.6M observed storage (not exact per-package accounting). No raw prompt, device/mount identity, home path or raw logs committed. No original project modifications. Prior synthetic tests 76/76, separate 11/11 physical exit checks.

## L01.5.4f — isolated PyPI dependency experiment
Public PyPI project pages verified: https://pypi.org/project/aiohttp/ lists aiohttp 3.14.5 CPython 3.14 standard ABI cp314-cp314 manylinux2014_aarch64/manylinux_2_17_aarch64/manylinux_2_28_aarch64 wheel, 1.9 MB, uploaded 2026-10-11. https://pypi.org/project/python-gnupg/ lists 0.5.7 py2.py3-none-any wheel. Historical actual Entware libc 2.27-12. Tags are promising, not proof of loader, dependency closure or imports. No compiler stack, no source build, no global pip modifications. Pin these two direct dependencies for test; resolver selects transitive wheel versions, record actual list. pip can fail due to Entware's own ABI detection or missing compatible transitive wheels; stop on failure. No forced platforms or replacing libraries. Public PyPI only, finite timeout per connection (not total duration), no cache, one retry. Isolated target under /opt/merlin-wireguard-lab/python-deps, fail if already exists; may leave partial directory on failure, inspect before retry. No automatic cleanup. --target isolates package files, -I -B with explicit sys.path for local import. pip may install additional copies of transitive modules into target; no global overwrite, evaluate list. Import validation only, no session, no account, no actual connection to Proton. Next source installation of pinned official Core in same lab scope after dependency confirmation, assess packaging/build requirements separately. Operator accepts local JSON without extra encryption, no secrets in Git/logs. 

Operator executes:
```sh
(
  echo '=== LAB PYTHON DEPENDENCIES ==='
  d=/opt/merlin-wireguard-lab/python-deps
  if [ -e "$d" ]; then
    echo 'Target already exists; stop and inspect'
    exit 1
  fi
  umask 077
  /bin/busybox mkdir -p "$d" || exit 1
  /opt/bin/python3 -I -B -m pip --isolated --disable-pip-version-check --no-cache-dir --timeout 30 --retries 1 install --index-url https://pypi.org/simple --only-binary=:all: --target "$d" 'aiohttp==3.14.5' 'python-gnupg==0.5.7'
  rc=$?
  printf 'pip_install_exit=%s\n' "$rc"
  [ "$rc" -eq 0 ] || exit "$rc"
  echo '=== ISOLATED IMPORT TEST ==='
  /opt/bin/python3 -I -B -c 'import sys; sys.path.insert(0,sys.argv[1]); import aiohttp,gnupg; print("aiohttp:",aiohttp.__version__); print("python-gnupg:",gnupg.__version__)' "$d"
  printf 'import_exit=%s\n' "$?"
  echo '=== LAB PACKAGE INVENTORY ==='
  /opt/bin/python3 -I -B -m pip --isolated --disable-pip-version-check list --path "$d" --format freeze
  /bin/busybox du -sh "$d"
  echo '=== END ==='
)
```
