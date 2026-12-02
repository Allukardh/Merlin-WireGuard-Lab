# L01.3 — binary status wire format and official fixture cross-check (02/12/2026)

No account, router, CI or runtime product. Independent research while permitted acquisition gate remains unresolved. Pin [Proton binary status library c751e8cec075498096455a7e17e0802cdec1d6b4](https://github.com/ProtonVPN/proton-vpn-binary-status/tree/c751e8cec075498096455a7e17e0802cdec1d6b4), version 3.0.0 (2025-12-12 commit), Rust. No explicit LICENSE or license field observed in tree/Cargo.toml; no upstream code or fixtures vendored, no linking/distribution decision; obtain licensing clarification before reuse. Own small experimental decoder of factual format only.

## Wire format and meaning
- [parser](https://github.com/ProtonVPN/proton-vpn-binary-status/blob/c751e8cec075498096455a7e17e0802cdec1d6b4/src/status/parser.rs), [record](https://github.com/ProtonVPN/proton-vpn-binary-status/blob/c751e8cec075498096455a7e17e0802cdec1d6b4/src/status/server_status.rs): four bytes 01 00 00 00, then six bytes per record: uint8 flags, uint8 load 0..100, float32 little endian partial score 0..1. Header is binary format version 1, independent of HTTP API v2.
- [logical](https://github.com/ProtonVPN/proton-vpn-binary-status/blob/c751e8cec075498096455a7e17e0802cdec1d6b4/src/logical.rs), [compute_loads](https://github.com/ProtonVPN/proton-vpn-binary-status/blob/c751e8cec075498096455a7e17e0802cdec1d6b4/src/compute_loads.rs): map by StatusReference.Index into binary, then preserve logical identity, never assume equal array order or count. Official comparison helper filters logicals before computation ([v2](https://github.com/ProtonVPN/proton-vpn-binary-status/blob/c751e8cec075498096455a7e17e0802cdec1d6b4/src/test_utils/backend/v2.rs)); a filtered catalog can have fewer rows than status records. Correction to L01: official Linux checks output logical count, not binary record count. Wrong StatusID/revision/scope must not be paired; ID itself is not freshness or checksum, file has no embedded timestamp/ID. A repeated index is not necessarily a repeated logical identity; don't infer uniqueness contract.
- [score](https://github.com/ProtonVPN/proton-vpn-binary-status/blob/c751e8cec075498096455a7e17e0802cdec1d6b4/src/compute_score.rs): flags 1 enabled, 2 visible, 4 autoconnectable. Keep independent; disabled/hidden not eligible. Provider score is lower-is-better preference composed from partial score, geometric distance, country, cost, server penalty and optionally jitter, not measured RTT or actual service quality. Do not reproduce entire ranking or adopt provider score as Nexus metric. Unknown bits held conservatively in experiment.
- Official parser defaults to zero on invalid/out-of-range record; Lab instead distinguishes unknown from actual zero/offline; rejects malformed header/length, invalid index, nonfinite/out-of-range score/load. This is deliberate stricter research policy, not claim about upstream bug or behavior. Missing peer/identity/entitlement remain separate. No automated switch.

## Executed evidence
Official public fixtures retrieved via GitHub at exact ref, binary via base64; compare v2 decoded loads to v1 by fixture name (no stable IDs in these minimized fixtures; not production join). No assumption these are live or account-entitled. Official Rust test suite not run; upstream fixtures not committed. [Experiment](../experiments/l01/binary-status.mjs) tested same decode/summarize/tests function bodies in isolated V8, Node CLI wrapper not executed. Reproduce with locally retrieved pinned fixtures: node experiments/l01/binary-status.mjs v2.json STATUS_ID status.bin v1.json (STATUS_ID supplied from the binary's acquisition path, not blindly copied from another catalog). No network in script; comparison reports discrepancies instead of treating v1 and v2 status as guaranteed identical.

- {"dataset":"endpoints_variable","stats":{"bytes":1204,"records":200,"logicals":200,"unknown":0,"indexMismatch":198,"distinctIndices":200,"matched":200,"loadMismatch":0,"enabledMismatch":[{"name":"CH#18-TOR","v1":0,"v2":true}],"flags":{"3":5,"7":195}},"blobs":["fe1d4ee867e5ec1b998f100a4d4f7b7a1278e458","9ce4c95159c472b298a73a3aef6053cb7a51a16a","77c3e9a9fbd1470077426762ddb1afa0e802d13c"]}
- {"dataset":"endpoints_exact","stats":{"bytes":1204,"records":200,"logicals":200,"unknown":0,"indexMismatch":198,"distinctIndices":200,"matched":200,"loadMismatch":0,"enabledMismatch":[],"flags":{"0":1,"7":199}},"blobs":["ce934b2285a336fe012f2ad4e76310f43af14b0e","7b35ea168c770915f6805d93d3847af1a0132a82","79a009db78a842adf33b17f926dee664aaed9317"]}

Synthetic boundary tests 14/14:
- PASS shuffled and filtered catalog uses original reference
- PASS partial score is little-endian float32
- PASS flags preserved separately
- PASS wrong status ID rejected
- PASS short header and truncated record rejected
- PASS unknown binary version rejected
- PASS out-of-range index is unknown
- PASS missing index is unknown
- PASS invalid load never becomes zero
- PASS NaN rejected conservatively
- PASS score outside range unknown
- PASS unrecognized flags held unknown
- PASS duplicate fixture names rejected
- PASS shared index not mistaken for duplicate logical

The variable fixture has 200 logicals/200 binary records, 198 indices different from array position, all 200 loads agree with v1 and one enabled discrepancy (see exact output). Status values 3 and 7 are both enabled/visible, only 7 autoconnectable. Do not erase discrepancies or treat as current operational result. A 2381-record binary would occupy 14290 bytes before transport; conditional only, not actual current blob. No resource performance or score equivalence benchmark.

## Next gate
L01.3 offline binary contract and fixture validation completed. Remaining L01 dependency is legitimate independent live acquisition. Operator can ask Proton support for read-only catalog of own subscription, permitted auth method and frequency/limits, before any custom authenticated client; no credentials in chat/Git. Optionally use existing official dashboard snapshots or manually generated profiles as constrained fallback with explicit acceptance. No repeat earlier fixtures or physical tests; no B50. If clarification pending, offline L02 design comparison may be scoped as research only after recording L01 limitations, no provisioning/auth.
