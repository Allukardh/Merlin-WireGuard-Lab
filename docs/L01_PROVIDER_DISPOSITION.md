# L01 — provider support disposition and bounded L02 route (02/12/2026)

## Primary evidence supplied by operator
Operator supplied the response of Proton VPN support to the L01.4 inquiry (read-only programmatic catalog/status using own paid account). Transcription, not independently authenticated; no ticket ID or account data retained:

> The scenario unfortunately isn't supported. Connection to our servers is intended to be established by uploading a config file onto your router. Since it's not supported, I cannot provide any steps towards this. However, you should have no issue simply uploading a file to your router and connecting that way. The speeds should be satisfactory.
> If anything else is needed, though, let me know.

Source: operator's chat, support agent Stan, 02/12/2026. The response addresses support, not a protocol proof, explicit prohibition or authorization; no approved API/auth method/rate limit supplied. Statement about speeds is support expectation, not a measurement. No further requests to support needed for this decision.

## Disposition
L01 documentary and offline work complete with a material limitation: independent authenticated live acquisition NOT validated, NOT supported per answer. Do not attempt a custom authenticated client, scrape credentials, emulate a client to bypass access controls, or retry public access. Keep existing research and decoder as reference, not production dependency. No new tests in this checkpoint; 49/49 earlier synthetic assertions and 400 upstream fixture loads matched, 1 status discrepancy. No claim of real network validation.

Provisional research decision (assistant, not architecture acceptance): decouple discovery and selection from identity provisioning. Use known, manually prepared official configurations as bounded experimental basis; no promise of autonomous discovery of all new servers or live provider load. Evaluate local measured quality and explicitly verified profile/identity, maintain independent catalogue/status/measurement freshness. Historical provider load never used as current score. If operator later explicitly accepts a manual workflow, make it easy to add/remove/renew configurations through supported dashboard; no login credentials in router controller. No product decision, no changes to original projects. Actual account/provision/router actions still require separate explicit approval. Revisit programmatic acquisition only if official supported path or clear provider guidance becomes available.

## L02 control arms and minimal inventory
Reference snapshot (not live state):
- WGC2 BR134 Gaming and WGC4 BR43 Gaming Backup have same intended NetShield2, Moderate NAT on, NAT-PMP off, Accelerator on, IPv6 requested. Existing profiles are operational assets, not spare credentials for concurrent auxiliary testing.
- BR130 (WGC5 streaming, NetShield1, Moderate off) and BR138 (WGC1 P2P, NAT-PMP on) share ingress and peer key with BR134 historically but differ Label and policies; cannot borrow their configurations as equivalent gaming controls.
- First prepare offline identity/policy comparison and sanitization manifest. Check existing configurations locally without exposing PrivateKey, PresharedKey, full config or private device metadata; compare only booleans for key/endpoint/address equality, policy, known expiry, source, and logical/Label correspondence. If files not available do not request raw uploads; metadata only. No parser of secret configs needed in this checkpoint.
- A later minimal same-policy canary comparison can use three independent identities: BR134, BR130 (or BR138) and BR43, all identical gaming policy; the historical set provides same-ingress vs different-ingress comparisons. Existing BR134/BR43 may reduce new preparation only if safe use, no active-key reuse, verified availability, and explicit scope; do not touch WGC4, PS5/OLED, or generate anything now. At least one additional same-policy identity likely needed for the same-ingress test; exact number depends on concurrent use and local evidence. Baseline is separate from candidate, never reassign existing roles to make test convenient.
- B identity reuse: study label binding and protocol behavior offline, do not alter active identity. C dynamic provision held due support response, not declared technically impossible. No claim that changing endpoint alone selects another logical.
- L02 next offline work: audit official client identity/provisioning lifecycle, expiration, renewal, revocation, NAT options and peer association against pinned sources, produce minimal evidence manifest and test design. L03 Merlin ownership and L04 physical canary follow in dependency order; no physical work now.

## Scope and remaining unknowns
Without live catalogue there is no automatic detection of newly added servers/changed labels or provider load; local path quality measurements can still drive selection among verified prepared identities, subject to testing. No inference of absence/retirement from incomplete manual inventory. Provider session limits, renewal semantics, actual egress, auxiliary interface support, local/transport continuity remain open. Manual bank is a candidate control arm, not a production choice.

## Subsequent operator clarification
See [L01.5 autonomy route](L01_AUTONOMY_ROUTE.md): manual bank remains an experimental control and contingency only. Acquisition research reopened; the support response and its limitations remain unchanged.
