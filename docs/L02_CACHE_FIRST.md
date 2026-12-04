# L02 — cache-first identity lifecycle
03/12/2026 BRT — operator explicitly requests reuse to avoid generating new configs every execution, unnecessary overhead and load on provider. Screenshot visually shows six persistent config entries, all displayed expiring Dec 1 2027. This is operator UI observation, not a complete remote inventory or proof of key possession/expiry policy; duplicate slot-like naming is not evidence of WGC assignment. No screenshot, names or private artifacts in Git.

## Separate inventory from usable cache
1. Catalogue/status: independent observation clocks, logical and peer identity, capability and loads. A changed load alone cannot cause certificate creation.
2. Remote persistent certificate inventory: reference to certificate/fingerprint, expiry, refresh, returned policy features; traversal non-atomic; absence/ambiguity not revocation proof.
3. Local protected identity store: owned key material and evidence matching remote identity; normalized peer+logical+label/profile/options/platform, config rendering and address/DNS adaptation separately verified. Never persist in Git. Imported manual .conf may have X25519 private material but not original Ed25519 seed; no assumption of renewal ability or known remote matching identity.

## Required behavior and proposed validation
- Compatible ready hit: reuse without remote mutation. Rendering a .conf from existing verified material is local only, not issuance. Repeated identical decisions and reboot must not create more identities.
- Validity/metadata unknown or stale: read-only reconciliation where authorized; do not manufacture a cache miss or replace baseline. If provider inaccessible/denies request, hold new mutations; respect documented limits and controls, no evasion.
- Expiring identity: renewal hypothesis only with exact supported scope, ownership and retained required key, verified result; no renew-on-every-run, threshold to be measured. No assuming same-key retargeting.
- True miss: demand-driven bounded legitimate provisioning only after eligibility, capacity and rollback checks, durable intent and separate approval in Lab. One in-flight mutation per identity; ambiguity blocks replay; readback before adoption. No eager generation across catalogue or speculative candidates.
- Active and rollback identities pinned, never automatically evicted or revoked. Candidate retention/garbage collection subject to ownership, policy and proven limits; unknown inventory never authorizes deletion.
- Measure cache hit/miss reasons, duplicate avoided, calls and latency per operation, bytes/CPU/RSS, time to verified config, certificate counts/limits, expiration and reconciliation behavior. Separate catalogue polling from identity inspection and issuance schedules. No production timing/TTL/cache quota chosen or proven.
- Next fixtures after read-only gate: repeat selection, profile/label drift, missing local key, stale/ambiguous remote inventory, reboot, concurrent same demand, ambiguous issuance, expiry, active rollback pin. L02.2 model reused, not new product controller.

No account call, cache implementation or physical test in this change. No provider support guarantee. Roles of WGCs remain revisable.
