# L01.5.4d — partial installation and single-package recovery (02/12/2026)

Actual mounted RDM attachment read completely (9760 characters); post-run list parsed: 79 packages, all 36 previous package names retained, 43 added. Previous versions consistent with earlier baseline as observed. Installation exit 255. Download of libzstd_1.5.7-1_aarch64-3.10.ipk failed, wget returned 8; libzstd absent in final list. All other attempted new packages listed/configured, including python3 and python3-light. This is package-manager evidence, not successful runtime/import evidence. No actual duration recorded. Prior targeted simulation passed; current delivery failure is intermittent, cause not confirmed. User had asked not to spend more time diagnosing WAN slowness. No repeated broad install or simulation, no blanket update, force flags or automatic rollback.

| Package | Installed version |
|---|---|
| python3 / python3-base / python3-light / libpython3 | 3.14.7-2 |
| python3-requests | 2.34.2-2 |
| python3-bcrypt | 5.0.0-1 |
| python3-pyopenssl | 26.4.0-1 |
| python3-cryptography | 50.0.2-1 |
| python3-pip | 26.2.1-1 |
| gnupg2 | 2.5.21-2 |
| libopenssl | 3.5.9-3 |
| ca-bundle / ca-certificates | 20260816-2 |
| libzstd | absent (failed download of 1.5.7-1) |

No python-gnupg or aiohttp installed yet. Proton Core itself not installed; no login, provisioning, VPN mutation requested or evidenced. Do not conflate package count with readiness. Prior synthetic 76/76 unchanged.

## L01.5.4e — next scoped operator action
Install only missing libzstd. Capture package listing even on failure; if install fails, stop. If successful, proceed in same block with harmless local interpreter/import checks and storage observation. Python -I -B avoids user site and bytecode writes; modules imported from installed runtime. compression.zstd check specifically tests the missing dependency; may fail if not packaged. TLS probe loads CA certificates locally, no handshake. GnuPG version only. No pip download/install, no new authentication or network request apart from opkg package download. No actual runtime success assumed until output. Exact command:

```sh
(
  echo '=== LIBZSTD RECOVERY ==='
  /opt/bin/opkg install libzstd
  rc=$?
  printf 'install_exit=%s\n' "$rc"
  echo '=== INSTALLED PACKAGES ==='
  /opt/bin/opkg list-installed
  [ "$rc" -eq 0 ] || exit "$rc"
  echo '=== LOCAL PYTHON SMOKE TEST ==='
  /opt/bin/python3 -I -B --version
  printf 'python_exit=%s\n' "$?"
  for m in ssl requests bcrypt OpenSSL cryptography compression.zstd pip; do
    /opt/bin/python3 -I -B -c "import $m"
    printf '%s import_exit=%s\n' "$m" "$?"
  done
  /opt/bin/python3 -I -B -c 'import ssl; print("TLS:",ssl.OPENSSL_VERSION); print("CA_count:",len(ssl.create_default_context().get_ca_certs()))'
  printf 'tls_probe_exit=%s\n' "$?"
  /opt/bin/python3 -I -B -m pip --version
  printf 'pip_exit=%s\n' "$?"
  echo '=== GNUPG VERSION ==='
  if [ -x /opt/bin/gpg ]; then
    /opt/bin/gpg --version
    printf 'gpg_exit=%s\n' "$?"
  elif [ -x /opt/bin/gpg2 ]; then
    /opt/bin/gpg2 --version
    printf 'gpg_exit=%s\n' "$?"
  else
    echo 'GnuPG executable not found at expected paths'
  fi
  echo '=== STORAGE ==='
  /bin/busybox df -h /opt
  echo '=== END ==='
)
```

Next inspect status of each import and versions, then determine minimal isolated Python dependencies for aiohttp/python-gnupg; check ABI and resolver without unnecessary broad downloads. No extra JSON encryption at lab stage per operator, Proton VPN Plus, autonomous router goal. Original projects untouched, no Actions.
