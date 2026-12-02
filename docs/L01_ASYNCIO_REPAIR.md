# L01.5.4i — decimal repair PASS; essential asyncio pending (02/12/2026)

Actual RDM attachment read fully through Python. python3-decimal 3.14.7-2 downloaded and configured successfully. Independent probe: 8/12 imports pass (decimal, xmlrpc.client, concurrent.futures, email, zipfile, compileall, sysconfig, pip._internal.operations.install.wheel); 4 fail with exact ModuleNotFoundError (asyncio, multiprocessing, sqlite3, lzma). Direct pip wheel installer import now passes; previous masked error resolved at import level, actual installation not yet verified. Guard halted before wheelhouse creation or downloads; no further pip action. No final opkg inventory in this log; do not infer exact installed count. No raw terminal log or identifiers committed.

Official public feed https://bin.entware.net/aarch64-k3.10/Packages.html confirms python3-asyncio, python3-multiprocessing, python3-sqlite3, python3-lzma each 3.14.7-2. asyncio is required by Proton Core and aiohttp. Other three were conservative diagnostic probes, not evidenced requirements for this experiment; defer rather than make optional absences blocking. Reassess on actual import/runtime errors. No global upgrades, reinstall, audit hook bypass, compiler, or extra packages unnecessarily. This is targeted dependency repair, not complete runtime closure proof.

## L01.5.4j — install only asyncio, then gated retained-wheelhouse install
Operator command installs only python3-asyncio (and opkg dependencies), checks required asyncio and pip wheel imports before network download. Reuses empty isolated target, requires absent wheelhouse; retain downloaded files, use offline installation. Stop on any critical error. No global pip modifications. Record actual import exit, transitive package list and size. If later failures occur, reuse wheelhouse rather than download again; inspect partial target before reuse. No Proton Core install, account login, provisioning, VPN changes, original projects edits, or CI. Previous 76/76 synthetic and 11/11 physical checks unchanged; today's additional 8/12 preflight separately recorded.
```sh
(
  /opt/bin/opkg install python3-asyncio || exit 1
  /opt/bin/python3 -I -B -c 'import asyncio; import pip._internal.operations.install.wheel; print("asyncio + wheel installer: OK")' || exit 1
  d=/opt/merlin-wireguard-lab/python-deps
  w=/opt/merlin-wireguard-lab/wheelhouse
  contents=$(/bin/busybox ls -A "$d") || exit 1
  [ -z "$contents" ] || { echo 'Target not empty; stop'; exit 1; }
  [ ! -e "$w" ] || { echo 'Wheelhouse already exists; stop'; exit 1; }
  umask 077
  /bin/busybox mkdir -p "$w" || exit 1
  echo '=== DOWNLOAD WHEELS ==='
  /opt/bin/python3 -I -B -m pip --isolated --disable-pip-version-check --no-cache-dir --timeout 30 --retries 1 download --index-url https://pypi.org/simple --only-binary=:all: --dest "$w" 'aiohttp==3.14.5' 'python-gnupg==0.5.7' || exit 1
  echo '=== OFFLINE INSTALL ==='
  /opt/bin/python3 -I -B -m pip --isolated --disable-pip-version-check install --no-index --find-links "$w" --only-binary=:all: --target "$d" 'aiohttp==3.14.5' 'python-gnupg==0.5.7'
  rc=$?
  printf 'pip_install_exit=%s\n' "$rc"
  [ "$rc" -eq 0 ] || exit "$rc"
  /opt/bin/python3 -I -B -c 'import sys; sys.path.insert(0,sys.argv[1]); import aiohttp,gnupg; print("aiohttp:",aiohttp.__version__); print("python-gnupg:",gnupg.__version__)' "$d"
  printf 'import_exit=%s\n' "$?"
  /opt/bin/python3 -I -B -m pip --isolated --disable-pip-version-check list --path "$d" --format freeze
  /bin/busybox du -sh "$d" "$w"
  echo '=== END ==='
)
```
