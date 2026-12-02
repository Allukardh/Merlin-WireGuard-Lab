# L01.5.4f — wheel downloads PASS, pip installation FAIL (02/12/2026)

Actual complete operator attachment read via Python (4699 bytes). Resolver successfully selected and downloaded ten wheels from public PyPI, no source builds: aiohttp 3.14.5, python-gnupg 0.5.7, aiohappyeyeballs 2.7.1, aiosignal 1.4.0, attrs 26.1.0, frozenlist 1.8.0, multidict 7.2.1, propcache 0.5.4, yarl 1.25.1, idna 3.20. Five native wheels carry cp314-cp314 and manylinux2014_aarch64/manylinux_2_17_aarch64/manylinux_2_28_aarch64 tags. Main aiohttp wheel 1.9 MB, 76.0 kB/s, 23 seconds. No actual wheel import or ABI proof yet. During installation pip 26.2.1 raised ImportError: No module named 'pip._internal.operations.install.wheel', from _prevent_import_hook; pip_install_exit=2. Target directory created; contents not established. No package success marker, no subsequent import/list/size checks executed. No raw logs, prompts or identifiers committed.

Source review: upstream pip tag 26.2.1 https://github.com/pypa/pip/blob/26.2.1/src/pip/_internal/commands/install.py includes eager import of pip._internal.operations.install.wheel, records any ImportError in _MISSING_MODULES, and audit hook later raises a generic ImportError for that module. The wheel installer imports compileall and other stdlib/vendor modules https://github.com/pypa/pip/blob/26.2.1/src/pip/_internal/operations/install/wheel.py. Therefore traceback does not establish missing wheel.py; a missing transitive import is possible. Installed Entware source may differ from upstream. Do not disable audit hook, globally upgrade pip, reinstall Python or repeat all downloads before direct import reveals original error. No modifications to global pip, no need for compiler at this point.

## L01.5.4g — direct diagnostic
Read-only direct import, pip package file inventory and target inspection. No network, install, forced flags, deletion, or new authentication. If direct import fails, use traceback to identify exact missing module/package; if direct import succeeds, inspect whether pip's original eager import fails under install context before choosing scoped repair. No automatic retries. Subsequent wheel downloads can be retained in a dedicated local wheelhouse if needed to avoid repeated network work, after pip installer repair. Existing target must be inspected before reuse. 
```sh
(
  echo '=== PIP INSTALLER DIRECT IMPORT ==='
  /opt/bin/python3 -I -B -c 'import pip; print("pip:",pip.__version__); import pip._internal.operations.install.wheel; print("wheel installer: OK")'
  printf 'wheel_import_exit=%s\n' "$?"
  echo '=== PACKAGE OWNERSHIP ==='
  /opt/bin/opkg files python3-pip | /bin/busybox grep -E '/operations/install/(wheel|__init__)'
  echo '=== LAB TARGET ==='
  /bin/busybox ls -la /opt/merlin-wireguard-lab/python-deps
  echo '=== END ==='
)
```

76/76 previous synthetic tests, 11/11 previous physical runtime checks unchanged. New wheel acquisition verified separately, installation failed. Proton Core not installed, no account/VPN/original repo changes, no Actions. Operator's local JSON lab decision and Proton VPN Plus preserved.
