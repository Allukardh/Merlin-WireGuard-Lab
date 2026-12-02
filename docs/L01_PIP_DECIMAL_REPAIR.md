# L01.5.4h — XML installed, missing decimal identified (02/12/2026)

Actual mounted operator attachment read directly in full with Python. python3-xml 3.14.7-2 installed and configured successfully. The direct import now reaches /opt/lib/python3.14/xmlrpc/client.py line 135 and raises ModuleNotFoundError: No module named 'decimal'. The conditional guard stopped before the wheelhouse creation, downloads and pip install. Prior target was empty; this run does not repeat its inspection. No new successful import checks, no final installed inventory. This confirms modular stdlib dependency gap, not architecture incompatibility. Official Entware public aarch64-k3.10 package index https://bin.entware.net/aarch64-k3.10/Packages.html lists python3-decimal 3.14.7-2. Do not reinstall Python or globally upgrade pip.

## L01.5.4i — decimal repair, broad import preflight and conditional offline install
Install only evidenced missing python3-decimal. Probe 12 standard library / pip modules independently, so all failures are visible rather than one per round; sqlite3/lzma/multiprocessing are conservative runtime diagnostics, not proven direct Proton Core requirements. Stop before downloads if any probe fails; evaluate whether each missing optional module is necessary, do not blindly install all. Continue with existing isolated target and fresh persistent wheelhouse only if all checks pass. No source builds, no global pip writes, no auth/provision or VPN changes. Record actual transitive versions. Prior 76/76 synthetic and 11/11 physical checks unchanged.
```sh
(
  echo '=== DECIMAL DEPENDENCY ==='
  /opt/bin/opkg install python3-decimal || exit 1
  echo '=== PYTHON IMPORT PREFLIGHT ==='
  fail=0
  for m in decimal xmlrpc.client asyncio concurrent.futures multiprocessing sqlite3 lzma email zipfile compileall sysconfig pip._internal.operations.install.wheel; do
    /opt/bin/python3 -I -B -c "import $m"
    rc=$?
    printf '%s import_exit=%s\n' "$m" "$rc"
    [ "$rc" -eq 0 ] || fail=1
  done
  [ "$fail" -eq 0 ] || exit 1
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
