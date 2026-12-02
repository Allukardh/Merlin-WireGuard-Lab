# L01.4 — acquisition decision and bounded preparation of the next study (02/12/2026)

L01 offline evidence complete, live acquisition gate remains open. No product decision, no account authentication, no provisioning, no router, no Actions. Operator willing to use own credentials locally (prior decision); no implicit approval of a particular authentication implementation. Research below is conditional preparation, not acceptance/commencement of L02 physical or authenticated work.

## Legitimate path and exact operator gate
Official [WireGuard configuration](https://protonvpn.com/support/wireguard-configurations), [router support](https://protonvpn.com/support/installing-protonvpn-on-a-router), [live chat](https://protonvpn.com/support/live-chat-support), [features](https://protonvpn.com/features) consulted 02/12/2026. Manual third-party WireGuard configuration supported; publicly advertised 10 simultaneous devices for paid VPN (check actual subscription/session semantics), not a limit on saved certificates, nor a guarantee of auxiliary tunnel headroom. No documented supported personal third-party catalog API found in these sources. Ask Proton via live chat/contact; no request sent by assistant:
"Hi! I have a Proton VPN Unlimited subscription and use WireGuard on my own ASUS router (Asuswrt-Merlin). I'm developing a personal tool to select compatible VPN servers based on server load, availability, and measured connection quality. Is there an approved way to retrieve the server catalog and status programmatically using my own account, without automating the website or bypassing security controls? If so, which authentication method, endpoints or official client interfaces and refresh limits should I use? I would start with read-only requests; no certificate generation or connection changes."
Ask about permitted authenticated acquisition, token scope, refresh limits and official export alternatives. Do not include keys, passwords, account ID, actual IP, router logs or tokens. Preserve only sanitized answer. If refused/unavailable, do not evade: discuss manual snapshot fallback, offline advisory or official client interface. Operator response/explicit fallback acceptance is gate.

## Read-only acceptance test (not executed)
After legitimate route and scoped authorization: local operator uses approved auth, one catalogue request and one matching status request only if interface requires it (or official export), no login retries/loop, no certificate generation/revocation. Stop at denied access, rate limit, malformed/missing schema, mismatched status context, unexpected secret output; do not bypass. Report only UTC capture age, source/version, outcome/status code if observable, direct BR logical count, distinct ingresses, known/unknown statuses, features and labels, no raw response/header/cookie or credential. Compare to historical evidence without assuming counts unchanged or disappearance equals retirement. Refresh cadence based on provider guidance, not chosen here. L01 is live-supported only after evidence. A manual snapshot is explicitly restricted, not equivalent to automatic live acquisition.

## Conditional downstream work: avoid coupling catalog to certificate provisioning
Pinned official WebClients 62569d6c401c3e31de5a453e344c3b60647a9498, [generator](https://github.com/ProtonMail/WebClients/blob/62569d6c401c3e31de5a453e344c3b60647a9498/packages/vpn/src/components/WireGuardConfigurationSection/WireGuardConfigurationSection.tsx):
- lines 256–269, 369–379: dashboard ordinarily creates key pair and persistent certificate for new configuration, with fallback key retrieval. No actual key generated here.
- lines 431–449: peer selection includes name, IP, public key and Label; add(newPeer) called with selected metadata. Do not assume endpoint equality means identity equality.
- lines 545–559: extension calls queryCertificate with existing public key, features and Renew flag. Proves renewal path exists in UI, not that renewal changes Bouncing or preserves existing session, nor that changing features on same key is supported. No renewal or experimentation with existing certificate.
- [feature.ts](https://github.com/ProtonMail/WebClients/blob/62569d6c401c3e31de5a453e344c3b60647a9498/packages/vpn/src/components/WireGuardConfigurationSection/feature.ts#L75-L98): Moderate NAT transform inverts RandomNAT. Preserve exact intended options, not arbitrary boolean name mapping.

Compare options:
A pre-generated bank: use supported dashboard generation ahead of time, locally protected independent keys, expiration/revocation metadata and exact profile/peer association; no runtime API credential required to switch among prepared configurations in principle. Still needs catalog discovery if autonomous expansion desired; stale/removed candidates and replenishment, active session limits and local cutover all unproved.
B reuse existing identity and change peer: simplest local edit but Bouncing and policy may remain bound to key; not accepted without proof. Same key active simultaneously on two tunnels can create roaming/state conflicts; experiment holds reuse, no assumption of provider behavior.
C authorized on-demand provisioning: highest potential autonomy, also provider auth/control dependency, failure/revocation/latency risk; if approved, pre-provision before cutover, never on critical path. No API write authorized.
A is a useful control arm for later physical comparison regardless of C, not architecture selection. Preparing a key is not creating a tunnel; creating auxiliary tunnel is not switching route; switching route is not preserving session. Test separate identity, ingress, exit, policy, transport/session continuity.

## Conditional sizing experiment
[identity-bank-fixture](../experiments/l01/identity-bank-fixture.mjs), uses prior four BR direct logicals without alternative host announced. Historical flags are the only capability screen, not proof of compatibility, eligibility or current geography. Four distinct profile policies (Gaming and Gaming Backup same options in snapshot) yield upper working set of 15 combinations: {"P2P":3,"Gaming":4,"General":4,"Streaming":4}. Not a recommendation to issue 15 certificates, not actual inventory or proof of account allowance; concurrent use may require independent keys even for identical profile/logical; no inference of saved certificate cap from device cap. Minimal later canary set: same-policy gaming BR134 baseline, BR130 or BR138 same ingress/different label, BR43 different ingress; ensure independent candidate identity and no active-key reuse. Do not touch existing WGC4 or repurpose PS5; scoped test on laptop later. No action authorized.
11/11 V8 synthetic assertions executed, Node CLI not run. All identifiers fake except public logical names/flags from historical evidence. Metadata preflight only; cannot establish handshake, entitlement, egress, policy enforcement or actual certificate validity.
- PASS 15 hypothetical profile/logical combinations
- PASS P2P has three logical candidates but only one ingress
- PASS gaming has two candidate ingress groups
- PASS contradictory NAT policy not a candidate
- PASS ready metadata can pass synthetic preflight only
- PASS same ingress cannot substitute another logical or label
- PASS unknown or expired certificate not ready
- PASS unverified policy or peer not ready
- PASS revoked or unknown revocation not ready
- PASS active key cannot be borrowed for auxiliary session
- PASS same logical with different profile is not equivalent

## Next action
L01.4 external gate: obtain operator's support response or explicit constrained fallback. Offline preliminary identity study prepared, no L02 promotion. If support pending, operator may explicitly accept manual acquisition as controlled L02 experiment basis while leaving automated acquisition unverified; retain distinct gate. No further repeated catalog tests necessary absent new data. No physical, account, configuration, CI or original repo change.
