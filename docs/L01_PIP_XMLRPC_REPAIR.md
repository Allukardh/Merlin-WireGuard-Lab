# L01.5.4g — masked pip failure resolved to missing xmlrpc (02/12/2026)

Full actual mounted operator log read directly. pip 26.2.1; direct import failed exit1: wheel.py line32 -> vendored distlib/scripts.py line17 -> distlib/compat.py line77 -> ModuleNotFoundError: No module named 'xmlrpc'. opkg files python3-pip confirms install/wheel.pyc and __init__.pyc present. Lab python-deps directory exists, mode 0700, empty (only . and ..). Confirms prior masked import hypothesis. No changes in this observation.

Public Entware aarch64-k3.10 index https://bin.entware.net/aarch64-k3.10/Packages.html lists python3-xml 3.14.7-2. Related OpenWrt packaging https://raw.githubusercontent.com/openwrt/packages/master/lang/python/python3/files/python3-package-xml.mk explicitly includes xmlrpc alongside xml and native XML modules. Not an exact Entware installed manifest, so install only candidate and verify actual direct import before proceeding. No pip global upgrade or hook bypass. No compiler. 

## L01.5.4h — scoped repair and retained wheelhouse
If xml install and direct wheel installer import succeed, reuse verified empty target, require fresh wheelhouse. Download wheels to persistent isolated lab directory (no source builds, public PyPI, same two direct pins; actual transitive versions may change), install offline with no index, preserve wheels for future recovery so network downloads need not repeat. Prior pip run used no-cache-dir and did not preserve wheelhouse; downloads must be repeated once. If any step fails, stop and inspect; no automatic deletion, retry, or global upgrade. No credentials/auth/Proton Core or VPN changes. Prior 76/76 synthetic, 11/11 physical checks unchanged. No new successful checks, no CI or originals modified. 
```sh
(
  echo '=== XML DEPENDENCY ==='
  /opt/bin/opkg install python3-xml || exit 1
  /opt/bin/python3 -I -B -c 'import xmlrpc.client; import pip._internal.operations.install.wheel; print("wheel installer: OK")' || exit 1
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
