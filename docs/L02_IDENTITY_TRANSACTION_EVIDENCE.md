# L02.2 — identity, provision and transactional evidence (03/12/2026 BRT)
State: source audit and synthetic review model, no provider/account/router execution. Base f231593a39dad53d5e081241c819765d64325fe77c392a70a6f1dd7470e95946. L02.1 19/19 retained; no rerun. L01 A–G retained; no login or refresh repeat.

## Pinned official source
ProtonMail/WebClients [abe6cf516fc9c0593a6bee47f8b5151044ec4574](https://github.com/ProtonMail/WebClients/tree/abe6cf516fc9c0593a6bee47f8b5151044ec4574/packages/vpn/src/components/WireGuardConfigurationSection) is the VPN UI move (old packages/components/containers/vpn path moved; parent eb9818dd5a7806219f881478030fa1823625226d). Opened api.ts, Certificate.ts, KeyPair.ts, feature.ts, features.ts, peer.ts, useCertificates.ts, curve.ts, getConfigTemplate.ts, tests, modal and selected creation/renewal/revocation lines of WireGuardConfigurationSection.tsx (75–132, 260–400, 481–516, 535–580 and relevant snippets). This is a source snapshot, not a supported independent API agreement.
- api.ts separates clientconfig, certificate list, creation and deletion. CertificateDTO has serial, fingerprint, public key, certificate, expiration, refresh, mode and feature map. List UI uses persistent mode, pagination and deduplication by fingerprint retaining latest expiry; do not confuse UI cache or absence in incomplete list with revocation.
- Web creation generates a new key pair, derives X25519 private key, then registers the public key in persistent mode with features. Source also has server key generation fallback; prefer local audited cryptography; no implementation yet, no unverified assumption that plain X25519 public key is the certificate key. Existing config private key not displayed again after generation; certificate listing cannot recover it.
- Feature selection is tier/client-config gated. Bouncing is populated from nonempty peer label; string "0" is meaningful; absent label is unknown, never numeric default. Peer name/IP/public key/platform included. NetShieldLevel, SplitTCP (Accelerator), RandomNAT (inverted Moderate NAT), SafeMode (inverted UI), PortForwarding gated. Certificate metadata must be read back, not infer provider acceptance from local comments. Existing renewal supplies same public key and existing features with Renew true; proves a source route for extension, not re-targeting or independent session authorization. Revocation UI targets serial first then fingerprint/key; no generic automatic deletion.
- Template uses common IPv4 address/DNS and conditional IPv6 address/DNS based on peer.ipv6; AllowedIPs contains both defaults even when peer.ipv6 absent. Optional IPv6 outer endpoint is distinct from inner IPv6 routing. Default config collision is plausible even for independent keys. Proton [multiple tunnels](https://protonvpn.com/support/wireguard-configurations) documents distinct IPv4 and DNS edits; no demonstrated safe IPv6 addressing or Merlin DNS isolation. [Port forwarding](https://protonvpn.com/support/port-forwarding-manual-setup) forbids concurrent Moderate NAT and NAT-PMP in a profile; P2P capability is necessary but live mapping separately verified. [Key rotation](https://protonvpn.com/support/wireguard-key-rotation) app logout revokes app keys; no equivalence to persistent manual certificate or account-session lifetime. [Moderate NAT](https://protonvpn.com/support/moderate-nat) confirms config selection.

## Arms and discriminators
A: manual downloaded distinct configuration, control; offline inventory/provenance/known expiry; no automatic switch claim.
B: persistent identity extension, same key and feature policy, compare before/after certificate metadata and subsequent connectivity only with separate scope. Retargeting is a distinct hypothesis: no reusing an active key, no silent modification of a working identity. Need evidence that provider admits changed Bouncing/peer/options and rollback is safe; do not mutate existing active identities.
C: legitimate new persistent identity under own L01 session; first check read-only list/clientconfig permission and pagination within separate operator-approved scope. Then design one disposable identity with durable locally held key and intent, exact expected features and candidate. No activation or revocation in same authorization by default. A complete list does not prove spare simultaneous capacity; MaxConnect11 is observed account metadata, not spare slots. No auto creation after timeout or cleanup of foreign records. No new enrollment or credential request for this offline round.
Readback: session scope, certificate mode/fingerprint/serial/expiry/refresh/features, local key possession, intended logical ID/peer key/entry IP/label, profile options, catalogue observation/revision and independently verified address/DNS context. Provider version/revision unavailable may use local exact snapshot ID plus explicit observation window, never claim remote atomicity. Avoid naming secrets in Git, preserve journal private.

## Transaction shape
Prepare baseline revision, guard/rollback, operation ID and protected local key before any provider effect. Serialize single writer, recheck catalogue/baseline/capacity/identity evidence immediately before effect. Auxiliary needs fresh positive spare capacity, nonoverlapping IPv4/IPv6 ranges and verified DNS isolation. Replacement does not assume extra slot but must separately confirm remaining occupancy and release/recovery; do not stop baseline in this phase. Mark sent durably before actual effect; timeout/ambiguous response -> read-only reconciliation by owned fingerprint and exact features, no auto retry/adoption/revocation. Distinguish exact one owned record, absent, multiple, unrelated, partial list, key missing or revision drift. Retain old identity for rollback; rollback success requires independent baseline restoration and effect readback. No activation authorized by a fixture status.

## New offline fixture
[transaction-evidence.mjs](../experiments/l02/transaction-evidence.mjs): 42/42 assertions executed on the exact function in V8 before publication; Node CLI wrapper not executed. Normalized integer interval inputs only (not IP parser, crypto, actual journal/fsync, route or API implementation); evidence freshness synthetic deadlines, no chosen production TTL, review-only output. Address family overlap, stale capacity, baseline/catalogue drift, exact label, key possession, DNS unknown, remaining replacement occupancy and ambiguous effect recovery. Prior L02.1 exact address equality/boolean evidence remains historical; new fixture is separate research progression, no production duplication. Results:
- PASS same ingress different label
- PASS string zero label accepted
- PASS numeric zero not normalized
- PASS unknown label
- PASS same ingress same label
- PASS same logical
- PASS baseline drift
- PASS catalogue drift
- PASS unknown revision
- PASS stale catalogue
- PASS future identity observation
- PASS unknown revocation
- PASS certificate expired
- PASS private key unavailable
- PASS active key
- PASS policy changed
- PASS unknown inventory
- PASS ipv4 overlap
- PASS ipv6 overlap
- PASS invalid interval
- PASS invalid family
- PASS ipv4 range overflow
- PASS unknown dns ownership
- PASS stale spare capacity
- PASS full capacity
- PASS replace remaining occupancy unknown
- PASS replace no assumed additional slot
- PASS replace conflicts with another tunnel
- PASS scope missing
- PASS unknown journal
- PASS pre-effect with absence
- PASS pre-effect unexpected match
- PASS sent exact owned readback
- PASS ambiguous absence no retry
- PASS ambiguous duplicates
- PASS foreign matching record
- PASS lost local key
- PASS incomplete list
- PASS post-effect drift
- PASS verified does not activate
- PASS rollback requires readback
- PASS rollback confirmed

Next L02.3 offline: audit official key conversion and source/licensing compatibility, design minimized read-only certificate/clientconfig contract with pagination termination/duplicate handling and sanitized output; build and test locally if available. Only then propose bounded operator approval for read-only provider inventory using existing session; no mutation, no repeat login/refresh, no L03 advancement.

## L02.3n follow-up
[Issuance prerequisites and exclusive reservation fixture](L02_ISSUANCE_PREREQUISITES.md). Local filesystem evidence, no live issuance or activation; registration and concurrent capacity remain distinct unknowns.
