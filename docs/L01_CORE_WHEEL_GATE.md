# L01.5.4j — isolated wheels installed and import PASS (02/12/2026)

Actual operator RDM attachment read from mounted file, 8270 bytes, complete through END. python3-asyncio 3.14.7-2 configured. asyncio + pip wheel installer direct import PASS. Persistent wheelhouse downloaded ten wheels; offline installation --no-index into /opt/merlin-wireguard-lab/python-deps succeeded (pip_install_exit=0). aiohttp 3.14.5 and python-gnupg 0.5.7 imported, import_exit=0. Actual retained packages:
| Package | Version |
|---|---|
| aiohappyeyeballs | 2.7.1 |
| aiohttp | 3.14.5 |
| aiosignal | 1.4.0 |
| attrs | 26.1.0 |
| frozenlist | 1.8.0 |
| idna | 3.20 |
| multidict | 7.2.1 |
| propcache | 0.5.4 |
| python-gnupg | 0.5.7 |
| yarl | 1.25.1 |

15.2M target, 3.0M wheelhouse, sum 18.2M as reported by du (rounded, not exact bytes). aiohttp download 1.9MB, reported 63.2kB/s and 29s, no full execution time. pip root warning acknowledged; --target isolated, no global pip install. All five direct Core dependencies now have successful import evidence across current and prior physical rounds. Does not demonstrate every optional compiled extension or live operation, GnuPG key operation, TLS to Proton or actual Core behavior. No full updated opkg count or memory measurement. No login, provisioning, VPN changes, original projects edits or CI. 76/76 previous synthetic unchanged, 11/11 earlier runtime, additional successful asyncio/wheel/install/import checks separately.

## L01.5.5 — pinned official Core build and import-only gate
Official Core source https://github.com/ProtonVPN/python-proton-core/tree/9bd4662ddde2d439e4e8c900f0431e23958bd512, setup.py version 0.7.4, setuptools package/entrypoints, GPLv3. Entware public aarch64-k3.10 index lists python3-setuptools 84.0.0-1 (https://bin.entware.net/aarch64-k3.10/Packages.html). Choose package build backend via opkg, then pinned public GitHub archive direct URL to build a wheel locally with no deps, no build isolation, no index. No compiler intended (pure Python setup.py); build backend/optional stdlib compatibility remains untested. No forced install, no global pip upgrade, no downloaded third-party auth wrapper. Retain resulting wheel in existing wheelhouse; install into new separate core target offline, no deps because already validated isolated/global deps. Explicit sys.path for both targets and metadata/entrypoint registration. Import only, no instantiation or session creation; no actual credential input, network/auth/provisioning or API requests apart from public package/source downloads. Stop on any failure and inspect existing artifacts; no auto removal or retries. Source archive bytes/hash not independently downloaded/verified here; pinned commit URL and TLS, no claim of reproducible artifact digest yet. Future compatibility test of normal supported session handling only after import gate, explicit scope. Operator accepts JSON local without additional encryption in prototype, plan Plus. No unsupported access bypass. 
```sh
(
  d=/opt/merlin-wireguard-lab/python-deps
  w=/opt/merlin-wireguard-lab/wheelhouse
  c=/opt/merlin-wireguard-lab/core
  [ -d "$d" ] && [ -d "$w" ] && [ ! -e "$c" ] || { echo 'Unexpected lab directory state; stop'; exit 1; }
  umask 077
  echo '=== BUILD BACKEND ==='
  /opt/bin/opkg install python3-setuptools || exit 1
  /opt/bin/python3 -I -B -c 'import setuptools.build_meta; print("setuptools backend: OK")' || exit 1
  echo '=== BUILD PINNED PROTON CORE WHEEL ==='
  /opt/bin/python3 -I -B -m pip --isolated --disable-pip-version-check --timeout 30 --retries 1 wheel --no-index --no-deps --no-build-isolation --wheel-dir "$w" 'https://github.com/ProtonVPN/python-proton-core/archive/9bd4662ddde2d439e4e8c900f0431e23958bd512.tar.gz' || exit 1
  echo '=== OFFLINE CORE INSTALL ==='
  /opt/bin/python3 -I -B -m pip --isolated --disable-pip-version-check install --no-index --find-links "$w" --no-deps --target "$c" 'proton-core==0.7.4' || exit 1
  echo '=== OFFLINE CORE IMPORT TEST ==='
  /opt/bin/python3 -I -B -c 'import sys,importlib.metadata as m; sys.path[:0]=sys.argv[1:3]; from proton.session import Session; from proton.sso import ProtonSSO; from proton.keyring.textfile import KeyringBackendJsonFiles; print("Proton Core:",m.version("proton-core")); print("Session, SSO, JSON backend: OK"); print("Plugins:",len(m.distribution("proton-core").entry_points))' "$c" "$d"
  rc=$?
  printf 'core_import_exit=%s\n' "$rc"
  /bin/busybox du -sh "$c" "$d" "$w"
  echo '=== END ==='
  exit "$rc"
)
```
