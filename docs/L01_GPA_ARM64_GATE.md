# L01.5.19 — Windows linked fixture PASS; ARM64 physical gate
Read actual complete mounted saida(5).md, 4641 bytes, directly. all modules verified; Runtime windows/amd64; 5/5 PASS: No client created, Typed API error, Challenge status and code, Challenge details, Exactly one simulated request; GPA OFFLINE END. ARM64 BUILD END present. go version -m output confirms dependency v0.0.0-20261202100823-c1213d030749 h1:cuUsQpmhhIVg8zfrbIEMXbszW9Y2Tf/5BslXRblwekA=, CGO_ENABLED=0, GOARCH=arm64, GOOS=linux. Operator-reported build artifact size 11308831 bytes (~10.79 MiB), SHA256 6b656a3a8e1e8038dc9faca9bcd87e08de1e0b7c265aa207a3fd8acb507a5730. Assistant has not inspected binary bytes independently. No real authentication or session created; actual runtime exercised fake HTTP transport at example.invalid only, not a provider request. No proof of VPN scope or successful HV. Report Windows 5/5 separately from prior L01 76/76 V8 and Core 9/9 physical mock. No new upstream test execution.

## Physical gate
Transfer existing built file from %LOCALAPPDATA%\Merlin-WireGuard-Lab\gpa-build-01\offline-probe-01\gpa-offline-arm64 using operator's usual SFTP workflow to /opt/merlin-wireguard-lab/gpa-offline-arm64, do not overwrite an existing file. No new compile, packages, CI or other changes. Verify one SHA256 on router against reported hash before chmod or execution. Scope only this isolated executable with dummy inputs and injected transport; no actual Proton request, no credentials, no WGC/firewall/NVRAM changes. Command uses BusyBox sha256sum/chmod and shell, does not assume command -v. If missing, mismatch or nonzero exit, stop and report. Source is experiments/l01/gpa-offline-probe.go pinned at 689eda0dc52edd016cfe3a8f8c970f6a894f16513585154dd68b66942090d493. No OS sandbox claim. Prepared command, not executed here.

```sh
(
  p=/opt/merlin-wireguard-lab/gpa-offline-arm64
  expected=6b656a3a8e1e8038dc9faca9bcd87e08de1e0b7c265aa207a3fd8acb507a5730
  [ -f "$p" ] && [ ! -L "$p" ] || { echo 'STOP: binary missing or symlink'; exit 1; }
  actual=$(/bin/busybox sha256sum "$p") || exit 1
  [ "${actual%% *}" = "$expected" ] || { echo 'STOP: SHA256 mismatch'; exit 1; }
  echo 'SHA256: PASS'
  /bin/busybox chmod 700 "$p" || exit 1
  "$p"
  rc=$?
  printf 'gpa_probe_exit=%s\n' "$rc"
  echo '=== END ==='
  exit "$rc"
)
```

Next after physical output: audit legitimate independent interactive enrollment and VPN scope, distinguish complete auth from mere challenge recognition, and continue all five alternatives. L01 exclusive, L02–L06 suspended, no support prerequisite, no repeated denied login or bypass. Nexus/MWG6/AVP untouched.

## Physical result — 2026-12-03 BRT
Actual complete mounted terminal log (882 bytes) read directly. Operator corrected nested SFTP path to /opt/merlin-wireguard-lab/gpa-offline-arm64. SHA256 PASS, Runtime linux/arm64, all five fixture assertions PASS (no client created, typed API error, challenge status/code, challenge details, exactly one simulated request), GPA OFFLINE END, exit 0 and END. Physical linked GPA fixture accepted on ASUS; no rebuild or repeat required. This validates the pinned CGO0 executable on the actual router and dummy transport behavior, not real authorization, provider access, scope, catalog freshness, session refresh or proof of no OS-level network effects. No credentials or live requests in fixture source. Binary bytes not independently inspected by assistant. No raw terminal log published. No Actions or changes to original projects.
