# L01.5.4c — targeted recovery PASS and installation gate (02/12/2026)

Actual operator RDM log read from mounted attachment, complete through END. Index update succeeded. python3-light 3.14.7-2 aarch64-3.10, not-installed before simulation, archive 3499712 bytes, dependencies libc/libssp/librt/libpthread/python3-base/libbz2/zlib/libzstd. Targeted --noaction simulation finished exit 0, six packages downloaded with no reported errors: python3-light, libpython3, python3-base (all 3.14.7-2), libbz2 1.0.8-2, zlib 2.3.3-2, libzstd 1.5.7-1. No installed inventory after simulation, no actual installation claimed. User observes WAN also slow, suspects peak-hour internet congestion, explicitly asks to skip diagnosis and continue. Cause not independently established; successful targeted recovery proves observed failure no longer present in this run, not full install or ABI compatibility.

## L01.5.4d — scoped real dependency installation
Decision: do not repeat broad --noaction (it downloads packages); targeted blocker resolved and prior broad simulation was incomplete. Eight previously inspected candidates, no force/upgrade/index refresh flags. Remaining closure not fully validated; installation may fail or partially change installed package set. Operator opts in by running. Capture installed package listing even on failure and stop; compare with 36-package prior baseline, inspect unexpected upgrades/removals, no auto-retry or rollback. No service start requested, no VPN/router policy writes, no Proton account login, no pip installs, no Proton Core installation. Both CA candidates retained from previous scope; may prove redundant. Next smoke-test Python and imports/SSL locally; then resolve aiohttp/python-gnupg in isolated path after checking compatibility. No original repo changes or Actions. Prior synthetic tests 76/76 unchanged.

```sh
(
  echo '=== PROTON CORE DEPENDENCIES ==='
  /opt/bin/opkg install python3 python3-requests python3-bcrypt python3-pyopenssl python3-pip gnupg2 ca-bundle ca-certificates
  rc=$?
  printf 'install_exit=%s\n' "$rc"
  echo '=== INSTALLED PACKAGES ==='
  /opt/bin/opkg list-installed
  echo '=== END ==='
  exit "$rc"
)
```
