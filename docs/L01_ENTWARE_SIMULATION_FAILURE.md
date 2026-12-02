# L01.5.4b — failed simulation, narrow recovery (02/12/2026)

Actual RDM attachment read in full. Operator reported excessive duration. Initial installed list contains 36 packages, matches historical diagnostic baseline names/versions; no Python in that list. The --noaction run attempted downloads despite simulation mode. It ended simulation_exit=255. First failure: download of python3-light 3.14.7-2 aarch64-3.10, wget returned 8; subsequent checksum/size mismatch for same package and failures of python3, python3-requests, python3-bcrypt, python3-pyopenssl. No actual installation authorized or claimed; installed inventory was captured BEFORE simulation, not after. No upgrade or removal shown in observed output, but failed resolution is not a complete dependency closure. No elapsed timing recorded in log; cannot quantify delay or prove cause exclusively. Possible stale index/feed inconsistency or delivery failure, not confirmed router ABI incompatibility. Do not use force-checksum, force-depends or global upgrades.

## Narrow next action
Refresh package index (writes package metadata only, network required), inspect python3-light metadata, then simulate only failing dependency. This avoids repeating eight-package downloads before resolving the root failure. Targeted simulation may still download its dependency closure; no time guarantee. If update fails, stop; if targeted simulation fails, stop, diagnose feed response and integrity, no retries or actual installation. If successful, inspect full install plan and current installed base before proceeding. No fresh login, account access, VPN changes, original repo modifications, Actions or new synthetic tests. Local JSON lab decision and Proton Plus preserved.

```sh
(
  echo '=== ENTWARE INDEX REFRESH ==='
  /opt/bin/opkg update || exit 1
  echo '=== PYTHON3-LIGHT METADATA ==='
  /opt/bin/opkg info python3-light | /bin/busybox grep -E '^(Package|Version|Depends|Status|Architecture|Size|Installed-Size):'
  echo '=== TARGETED SIMULATION ==='
  /opt/bin/opkg --noaction install python3-light
  rc=$?
  printf 'simulation_exit=%s\n' "$rc"
  echo '=== END ==='
)
```
