# L01.5.10 / L02.1 — official route boundary and transaction admission (02/12/2026 BRT)

L01 remains HELD on 422/9001, not abandoned. Rechecked public official sources on 02/12:
- https://proton.me/support/log-in-temporarily-blocked — network/device recent behavior can trigger additional verification, rate limits or temporary denial; specific cause here unknown; not evidence account blocked.
- https://proton.me/support/human-verification — signup verification mechanisms, not a headless login integration contract.
- https://protonvpn.com/support/linux-vpn-setup — Linux CLI requires NetworkManager/keyring and does not support headless systems.
- https://protonvpn.com/support/wireguard-configurations — official manual generation and multiple tunnel example using distinct IPv4 tunnel addresses and DNS; do not apply example to live Merlin blindly, IPv6 overlap, route/DNS isolation and firmware ownership remain to be verified.
- https://protonvpn.com/support/installing-protonvpn-on-a-router — router support uses configuration; switching requires updating configuration.
- https://protonvpn.com/support/wireguard-key-rotation — app logout/session revocation invalidates that app's stored peer keys; no proof manual downloaded identities share that lifetime. Do not log out existing clients or revoke keys to test this.
Prior provider response unsupported. No confirmed officially supported interactive-to-headless auth handoff; do not retry or bypass challenge. Focused support question remains: Is there a documented authentication flow for a user-operated headless client that can complete required human verification and maintain its own session, or is only manual WireGuard configuration supported? No message sent. Manual bank is experimental control, not final architecture.

## L02.1 transaction admission
Extend prior identity-bank model from candidate eligibility to contextual transaction preflight. Separate aux (requires known spare concurrent connection capacity and no exact tunnel address collision) vs replacement (no extra concurrent slot assumed, but no proof of actual release). Candidate identity must be distinct, verified, expiry known, not revoked, policy matched, not using active key; same ingress+label ambiguity held; same ingress different label may be eligible for review, not evidence of distinct egress. Baseline revision, operator approval, rollback and guard evidence required. No scoring, no actual configuration or provider calls. 19/19 assertions executed using V8 eval of the exact function body; Node wrapper not run. Prior 76/76 => 95/95 synthetic assertions across batteries, not physical evidence. Fixture deliberately narrow: trusted synthetic typed records, no actual parser, no CIDR overlap check, IPv6, DNS routing, real certificate inspection, stale capacity lease or atomic revalidation. Boolean inputs are assumptions in fixture, not observations. ELIGIBLE_FOR_PHYSICAL_REVIEW is not permission to execute. No physical actions or new packages. Next L02.2 offline: derive transaction plan and evidence schema for auxiliary vs replacement, including revision recheck before effect, recovery journal, uncertain provider capacity and overlapping IPv4/IPv6, then L03 source review. L01 provider clarification independent.

## Results
PASS distinct ingress candidate
PASS same ingress different label still candidate
PASS same ingress same label ambiguous
PASS no unnecessary same logical switch
PASS no operator approval
PASS baseline revision drift
PASS rollback not verified
PASS guard not verified
PASS unknown certificate expiry
PASS expired certificate
PASS unknown revocation
PASS unverified identity
PASS policy mismatch
PASS active key reuse rejected
PASS aux address conflict
PASS aux capacity unknown
PASS aux capacity exhausted
PASS replace does not claim extra concurrent slot
PASS unsupported mode

## Reativação da referência L02.1 — L01.5.42
L01 experimental encerrada conjuntamente; hold 422/9001 acima é histórico. L02 offline na próxima retomada, L02.2 conforme cursor. Fixture 19/19 intacta; entradas sintéticas não são fatos físicos. Reusar e revisar hipóteses à luz da sessão própria demonstrada; não concluir provisionamento aceito, chave reutilizável ou capacidade livre. Banco manual controle, papéis WGC revisáveis oportunamente. [Registro consolidado](L01_TRANSITION_RECORD.md). Nenhuma ação técnica L02 nesta atualização documental.
