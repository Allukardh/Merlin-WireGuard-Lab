# L01.5.4a — physical preflight and dependency simulation gate (02/12/2026)

Operator returned actual SSH output; original attachment read in full (no raw log, username, hostname, mount label or local private identifiers published). Firmware 3006.102.9_0, aarch64. Entware storage 3.6G total, 23.6M used, 3.4G available, 1%. /opt/bin/python3 not executable/found; the package python3 explicitly not-installed. No Python import or SSL probe executed. Do not infer no Python at every path. All 8 named available packages report not-installed and exact architecture as below. aiohttp/gnupg Python package exact-name queries returned no lines; not proof of absence from all package names/feeds, no exit code recorded per query. No account/network/router config changes, no installation, no CI.

| Package | Version | Size bytes (archive) | Architecture |
|---|---|---:|---|
| python3 | 3.14.7-2 | 1462 | aarch64-3.10 |
| python3-requests | 2.34.2-2 | 122946 | aarch64-3.10 |
| python3-bcrypt | 5.0.0-1 | 181771 | aarch64-3.10 |
| python3-pyopenssl | 26.4.0-1 | 101016 | aarch64-3.10 |
| python3-pip | 26.2.1-1 | 2447006 | aarch64-3.10 |
| gnupg2 | 2.5.21-2 | 510791 | aarch64-3.10 |
| ca-bundle | 20260816-2 | 107102 | all |
| ca-certificates | 20260816-2 | 115905 | all |

python3 meta package pulls python3-light and multiple stdlib modules. Requests pulls charset-normalizer/idna/urllib3/certifi; PyOpenSSL pulls python3-openssl, cryptography, typing-extensions; GnuPG pulls libgpg-error, libnpth, libassuan, libksba, libgcrypt, zlib, ncurses, readline, iconv/intl. Archive sizes not installed storage or complete dependency download. pip requires full python3. Existing installed inventory may have changed since historical Nexus observation; actual used storage lower, do not infer which packages removed. Both CA packages included in simulation as candidates, not proof both necessary. Python-gnupg is a distinct binding, gnupg2 does not supply it. aiohttp may require native extension/transitive wheels; Entware libc ABI and Python 3.14 compatibility not verified. No pip install or compiler stack yet. Core source pin 9bd4662ddde2d439e4e8c900f0431e23958bd512; GPLv3. Operator accepts local JSON in prototype without extra encryption (basic permission restriction, no secret output/Git). No password or account session extraction.

## Next operator action L01.5.4b: simulate package dependency closure
Prior physical Nexus tests verified opkg --noaction syntax. Read installed package base (names/versions only) and simulate, without index update or actual install. No force/upgrade flags. If simulation errors, stop and return output. Inspect proposed updates/replacements and full dependency set before authorizing install. Do not assume metadata availability equals successful installation.
```sh
(
  echo '=== INSTALLED ENTWARE BASE ==='
  /opt/bin/opkg list-installed
  echo '=== PROTON CORE DEPENDENCY SIMULATION ==='
  /opt/bin/opkg --noaction install python3 python3-requests python3-bcrypt python3-pyopenssl python3-pip gnupg2 ca-bundle ca-certificates
  rc=$?
  printf 'simulation_exit=%s\n' "$rc"
  echo '=== END ==='
)
```
Then choose minimal installed set, isolate pip dependencies under lab directory if needed after verifying wheel availability, confirm harmless imports and versions offline; do not activate connection manager. Potential need for Python 3.14 wheels (aiohttp transitive binary dependencies) or alternate minimal architecture remains open. No real login, new certificate, VPN change or original repository change. Prior synthetic tests 76/76 unchanged. No new tests in this checkpoint.
