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

## L02.3c — decision-only lifecycle fixture (offline)
Base f1ba625130a7e5962e20dc311f6606a859c3b1821159fa5491c2642b1774c94c. Operator confirms security proportionality, dynamic rotation and post-Lab architecture discussion. [Permanent agreement](WORKING_AGREEMENT.md), [post-Lab gate](POST_LAB_ARCHITECTURE.md). Simple private local files acceptable; no additional vault/encryption without demonstrated need; no secrets in Git/logs. Preserve previous L02.3b live inventory gate.
[cache-lifecycle.mjs](../experiments/l02/cache-lifecycle.mjs) 37/37 assertions executed on exact function in V8, no Node CLI wrapper execution. Tests normalized synthetic records only, not actual persistence/restart, concurrency locks, crypto, provider or router. JSON round-trip is restart model, in-flight flag is observation not atomic exclusion. "absent-confirmed" is hypothetical positive reconciliation, not absence from list. Reuse is a decision about material only, not tunnel activation or approval; existing active/rollback identity cannot be borrowed. No actual implementation or mutation, no TTL/threshold selected. Provider outage reuse requires previously fresh evidence; otherwise hold. No auto deletion. Active-slot no-op separate from borrowing active identity; not modeled here.
- PASS compatible cache hit
- PASS same demand repeated
- PASS restart reconstructed record
- PASS load change does not create
- PASS no actual demand
- PASS new logical not demand
- PASS missing truncated catalogue
- PASS stale catalogue
- PASS ineligible profile
- PASS unknown remote state
- PASS stale remote state
- PASS missing private key
- PASS foreign identity
- PASS unknown revocation
- PASS absent remote with local record
- PASS duplicate local matches
- PASS label changed
- PASS profile changed
- PASS peer changed
- PASS active identity not borrowed
- PASS rollback identity not borrowed
- PASS renewal not demonstrated
- PASS renewal not authorized
- PASS renewal scoped still candidate
- PASS missing record but remote exists
- PASS true miss review only
- PASS true miss unknown capacity
- PASS true miss approved scope candidate
- PASS provider denial no issuance
- PASS provider outage cache read only
- PASS parallel demand observes intent
- PASS ambiguous response no replay
- PASS active pin
- PASS rollback pin
- PASS catalogue disappearance no deletion
- PASS foreign record no deletion
- PASS ordinary retention only review

## L02.3j — positive match model
[Evidence and tests](L02_INVENTORY_ONLY.md). Public-key match is identity evidence only, not cache admission; no absent/ambiguous record authorizes deletion, no real possession or current feature permission established.

## L02 — pesquisa de capacidade e seleção regional (04/12/2026)
Operador relata uso habitual de cinco túneis ASUS e um cliente móvel independente, considera improvável superar esse padrão, confirma utilidade do túnel auxiliar e quer avaliar o relatório inicial de medições antes de restringir mais as regiões. Projeção conservadora 5+1+1=7 de 10, margem teórica de três, não ocupação observada, autorização para ativar, nem prova de capacidade instantânea. [Plano oficial](https://protonvpn.com/support/proton-vpn-plans) informa 10 dispositivos simultâneos. [Guia oficial](https://protonvpn.com/support/wireguard-configurations) descreve múltiplas configurações/túneis, não publica teto de certificados persistentes. [Relato Reddit, junho de 2024](https://www.reddit.com/r/ProtonVPN/comments/1dpjdkn/question_about_wireguard_configuration/) menciona 15–20 configurações preparadas; evidência anedótica histórica, não garantia de limite ilimitado. [Discussão Reddit, março de 2024](https://www.reddit.com/r/ProtonVPN/comments/1b6n8q9) relata demora na contabilização de sessões, sem tempo exato. [Discussão pública GitHub Gist](https://gist.github.com/fusetim/1a1ee1bdf821a45361f346e9c7f41e5a?permalink_comment_id=4404598), comentários de 30/06/2024 e 23/04/2025, relata dificuldades em geração em lote e rate limiting; não determina teto de registros, taxa permitida ou suporte atual. Nenhum código/contorno adotado. Limite de registros e liberação de sessões WireGuard permanecem desconhecidos; não testar saturação, presumir MaxConnect11 como limite, ou repetir requisição negada. 
Diretriz confirmada: preservar catálogo, pré-filtrar por elegibilidade e região, priorizar América do Sul e expandir às demais Américas conforme evidência; pré-medição de ingresso apenas indicador, validação fim a fim pelo túnel para decisão. Gerar somente por demanda quando reuso compatível não existir e demais gates autorizarem. Relatório por região/função com amostra, estabilidade, latência/jitter/perda/vazão pertinentes, custo e ressalvas, distinguir ausência de medição de baixo desempenho. Operador decide cortes iniciais; despriorização reversível e reavaliação limitada de novos/mudados candidatos; não revogar certificados ativos/rollback por corte regional. Não fixar orçamento, TTL, pesos, regiões excluídas ou tamanho de cache sem evidência/decisão. Pesquisa pública apenas, zero ASUS/conta/Actions; pausa L02.3r preservada.

## L02 — favoritos e medição antes da emissão (04/12/2026)
O operador deseja ver as primeiras medições antes de criar certificados para seleção; indica provável foco na América do Sul e cortes internos por desempenho, com favoritos e reavaliação. Relata experiência anterior Surfshark (PY/AR/BR ~39–51 ms, BO ~96 ms, EUA 150+ ms), explicitamente não transferível como evidência Proton. Não fixar ranking geográfico ou limiares a partir desse histórico. Separar quatro conjuntos: catálogo integral recebido da conta Plus (preservado); universo regional elegível (priorizar América do Sul, demais Américas reserva); favoritos preliminares por finalidade e qualidade das amostras; favoritos operacionalmente verificados pelo túnel. Cache de certificados não é sinônimo de favoritos: usar material existente compatível, emitir apenas por necessidade demonstrada para candidato pré-selecionado, quando legítima capacidade, elegibilidade e autorização estiverem comprovadas. Primeiras medições sem emissão são limitadas a sinais externos (ingresso, carga, disponibilidade observada, conforme escopo futuro); não garantem RTT de jogo, egress, jitter, perda ou vazão pelo túnel. Medições reais por túnel existente podem compor primeira referência. Se necessário certificado novo para validar um candidato, apresentar motivo e relatório antes de emitir, em gate separado. Estudar cobertura preliminar de todos os candidatos sul-americanos elegíveis em rodízio limitado, não promessa de medir todos via túnel nem carga irrestrita; não penalizar falta de amostra como baixa qualidade. Revisitar candidatos despriorizados de forma proporcional e novas entradas; manter fallback e diversidade, não revogar por corte regional. Pesos, frequência, tamanho dos favoritos, cortes iniciais, critérios de promoção/rebaixamento e expansão regional permanecem decisões futuras com dados reais. Sem implementação ou nova medição, sem Actions, pausa física inalterada.

## L02.3t — stored identity candidate
[Evidence](L02_CLIENTKEY_SHAPE.md): read-only stored public key reconciliation prepared, 89 named regression subcases passed; no actual stored identity match or cache admission yet.

## L02.3u — stored identity physical evidence
[Real result](L02_CLIENTKEY_SHAPE.md): unique positive fingerprint match for the disposable manually generated config without WGC activation; recorded features and PEM SPKI Ed25519 recognized. Stored identity matching is demonstrated, not full cache admission or operational reuse. No new selection certificates; measurement-first remains.

## L02.3w — external lifecycle audit
[Review](L02_ROUTER_PRECEDENT.md) confirms cache/pending-key precedent but name-only identity and renewal/restore durability limitations. Existing Lab identity/profile checks and conservative recovery retained. Proposed separate measurement-only L02 branch awaits joint decision, not phase advancement or provision approval.

## L02.4g — canonical identity hypothesis, operator-approved strategy revision
One canonical identity per WGC1–5, reuse existing principal certificates if validated, dynamic compatible peer selection. Autonomous issuance/renewal investigation frozen as contingency, not solved; previous requirement of immediate independent provisioning superseded by explicit operator decision. Preserve expiry awareness/manual renewal needs, no universal portability or feature equivalence assumption. No cache implementation or admission yet. [Control](L02_PORTABILITY_CONTROL.md) and [agreement](WORKING_AGREEMENT.md).

## L02.4h — physical batch positive, architecture proposal pending
[Evidence](L02_PORTABILITY_CONTROL.md): disposable identity operational at three peer/endpoint pairs and reversible, IPv4 only. Recommendation for discussion: fixed slot, versionable/replaceable credential and registered profile, independent configurable functional policy and dynamic compatible peer. Five normal identities, not immutable lifetime ceiling; preserve expiry/last known good; no automatic issue on retarget, no universal feature/identity guarantee. No role decision or implementation. Joint L02 viability/cleanup gate pending.

## L02.4i — canonical roles and mirrored native LAB
[Approved structural decision](L02_CANONICAL_SLOTS.md) supersedes preliminary five production identities and dynamic role proposal: four fixed production identities/policies, four independent LAB profile identities, one LAB active at a time. Dynamic compatible peer selection only; renewal/replacement exceptional. No automatic generation, cache admission, migration or product implementation. Measurement sharing conditional, LAB candidate does not certify production identity. Joint closure gate remains.
