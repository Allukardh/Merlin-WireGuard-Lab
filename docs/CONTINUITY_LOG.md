# Decisões causais — origem e pós-pausa (Nexus 10 → Lab)

Histórico, não cursor. Em 02/12/2026 operador criou Lab público SHA-256, pediu transferir estudo integral, todas as decisões após pausa Nexus, metodologia/dinâmica/ritmo e política integral mais recente. Não gastar Actions. Eventual privacidade do repo antes de lidar com credenciais será decisão do operador.

## Três momentos e motivos
1. RT-AC86U antigo ainda preservado; WireGuard via AMTM, Surfshark; descoberta do ambiente ASUS/Merlin.
2. RT-AX88U Pro ("U88 Pro") + Surfshark + AVP-auto vpn (hoje AVP-Legacy); oscilação/degradação real, script arcaico útil. AVP-vNext modernizou em Go; ambos legados para consulta eventual. Não chamar de tempo perdido: ideias reaproveitadas, soluções adequadas ao momento.
3. Proton recém-assinado, percepção técnica/profissional de maior estabilidade no cenário do operador, U88 Pro com horizonte longo. MWG6 resolve deficiência concreta IPv6 Merlin e Nexus absorveria isso. Operador conjectura que firmware talvez corrija IPv6 seletivo no futuro, mas não espera seletor adaptativo equivalente no curto prazo; hipótese, não previsão verificada. vNext/Nexus talvez anteciparam problema que mudou com serviço VPN. Não viés pelo investimento.

## Estudo original e reavaliação
Nexus congelado B49 851c824cc4fadc7d8a10b1b4a945016300416eb9, CI 46793595535 SUCCESS 12/12; main documental 02c005331ed586976f93985a2be953cebba6c158 inclui estudo isolado. B50 não iniciada. Sem autorização para alterar qualquer arquivo Nexus/MWG6. Estudo 01/12: Full flags incompatíveis (Moderate NAT/NAT-PMP), melhora relatada com perfis especializados, latência Genshin 188→167ms, capas PS5 quase WAN, Netflix rápida. Sem contraprova controlada NAT-PMP; não inferir causa única. PPPoE1492, WG1420 adotado; 1432 nominal chega fragmentado no retorno interno, não afirmar ponto remoto. Dois ingressos BR nacionais, três Smart Routing EUA, cinco lógicos/perfis não são cinco caminhos. Falha WAN6 distinta e causa não fechada. [Estudo original integral](../studies/2026-12-01-proton-wireguard/STUDY.md).
MWG6 ref 914ce3c29c62e351eacda3a60b43248bca438b9f, Go v0.2: WGC1–5 multi-MAC, Director/reservas, marks 0xf0000, prioridades12101–12105, A/B, hooks/cron, release/lock. Dois hosts WGC1 físicos; 449 HTTP em dois reboots com kill switch nativo, zero egress fora Proton observado, 41 DROP adicionais no teste down; não prova zero-gap/offload/DNS. Reconciliador verifica parte por substring, limpa slots desconectados, estado parcial exige diagnóstico; Nexus exatidão de ownership/journal/rollback superior simulada, não produção. Nexus B32-B scoped laptop forwarded IPv6 positivo HTTP200, 22 pacotes br0/wgc1, NAT66, negativo após retirada lookup 3 SYN LAN/0 WGC timeout, baseline restaurado; sem ppp0 capture/zero leak universal. Não repetir. Referências originais [Nexus handoff](https://github.com/Allukardh/Merlin-Nexus/blob/02c005331ed586976f93985a2be953cebba6c158/docs/CHAT_HANDOFF.md), [MWG6](https://github.com/Allukardh/Merlin-WireGuard-IPv6/tree/914ce3c29c62e351eacda3a60b43248bca438b9f).
Alternativas discutidas: Merlin só (insuficiente IPv6 no ambiente observado); MWG6 atual (limitado em recovery); novo MWG6 com engenharia Nexus ou Nexus reduzido; Nexus adaptativo original (premissa enfraquecida); preservar congelado. Inteligência operacional (reparar e verificar intenção) distinta de qualidade adaptativa. Reuso possível inventory, exact rules, firewall, transaction, boot, recovery, lifecycle, service measurements, cache; não transplantar indiscriminadamente. Nenhuma decisão de produto.

## Nova tese do operador, após análise
Em vez de mover dispositivo WGC1–5 baseado em score, manter os cinco slots como perfis fixos no VPN Director, e mudar servidor lógico remoto compatível por slot. Catálogo Proton permite escolher novos ingressos e compatibilidade antes de score; perfil, NAT/DNS/port forwarding, família, localização, serviço e diversidade são restrições. PS5 gaming e backup; streaming OLED; laptop/general/P2P conforme intenção real (não congelar IP/assignment do relato). Gaming Backup WGC4 e WGC2 devem ter ingressos distintos quando possível. P2P com IPv6/NAT-PMP tem só um ingresso nacional anunciado no snapshot; não forçar backup incompatível. Mesma chave pública/endpoint mas labels/Bouncing diferentes: simples IP swap não prova servidor lógico, provisionamento necessário a validar. Descoberta sem console Firefox possível via APIs de clientes e referências externas, não contrato público garantido. Banco pré-gerado, peer dinâmico com identidade válida, provisionamento integral via API são alternativas. Medição externa compartilhada por ingressos, interna por caminho lógico/família/serviço; túnel auxiliar isolado hipotético, limites de conexões/identidade a medir. Não assumir viabilidade, benefício, preservação sessão.
Operador enfatiza desconexão como primordial, encapsular preparação antes da troca (make-before-break) como Nexus original. Três continuidades distintas: política, túnel, sessão; IP/NAT muda, pode quebrar TCP/UDP/game mesmo sem gap local. Testar laptop isolado, mesmos perfis, BR#130→134, 134→138 mesmo ingresso, 134→43 diferente, retorno; restart nativo, live peer/syncconf, auxiliar, medir persistent TCP e UDP, v4/v6, handshake, egress, DNS, guardas e recuperação. Sem novas ações físicas aprovadas neste chat. 2FA e arquivo protegido aceitáveis ao operador; não elimina riscos de tokens/chaves. Sem credencial no repo. 
Se hipótese favorável, retomar repo Nexus original em decisão futura com nova seleção, preservar abstração independente provedor e requisitos gaming/streaming/P2P/general; se desfavorável, usar Nexus e MWG6 como base para novo MWG6. Resultados mistos podem permitir seleção consultiva/híbrida limitada. AVPs legados em qualquer caso. Não continuar arquitetura antiga automaticamente; decisão conjunta após experimentação.
## Separação
Lab temporário independente porque poderá exigir código; não quinto produto operacional. Estudo integral copiado, ferramentas experimentais próprias, sem ações no Nexus. Nenhum novo teste físico, provisionamento, conta ou alteração neste bootstrap. Política integral original preservada, ativa adaptada à ausência de Actions, escopo Lab, privacidade e SHA-256.

## L01 — primeira retomada independente (02/12/2026)
Protocolo de retomada funcionou a partir do prompt sem export, PREPARED 040cf15a3d0a696a60c3b487c232ee184f224edcc5a1f043d3d51a960512e16b. Fontes oficiais confirmam dois esquemas de catálogo/status, bits de features e Label enviado como Bouncing no certificado persistent. Não confundir identidade lógica, ingresso e egress nem flags de catálogo com política do perfil. 11 verificações offline positivas; fixture usa endereços/IDs sintéticos e não representa atualização do catálogo. Adiar integração e aquisição autenticada: acesso público completo não comprovado, termos limitam automação, nenhum login autorizado. Consultar [L01](L01_CATALOG_RESEARCH.md) para fontes, resultados e limites. Nenhum produto ou nova autorização física.

## L01.2 — aquisição e autenticação (02/12/2026)
Operador declara disposição de usar as próprias credenciais se necessário; não desistir por autenticação. Manter segredo local e nunca no chat/Git, autorização por etapa. Fonte Windows oficial confirma cache protobuf por usuário e inclui IP do dispositivo; não publicar raw. Cliente distingue validade de catálogo, status e contexto, e não renova status ao recalcular score. 13 testes offline do envelope de aquisição aprovados; sem aquisição ao vivo ou parser binário. Preferência de investigação: caminho autenticado legítimo e escopo mínimo, alternativa manual/cache; pedir orientação do Proton antes da automação, sem contornar acesso. [Evidência L01.2](L01_ACQUISITION.md). Sem Actions, sem Nexus/MWG6/AVP ou ASUS.

## L01.3 — formato binário e correção de associação (02/12/2026)
Biblioteca oficial pinada c751e8cec075498096455a7e17e0802cdec1d6b4; formato binário v1 dentro da API HTTP v2, 4+6N bytes, referência explícita Index, não ordem nem igualdade de contagem entre catálogo e blob; flags enabled/visible/autoconnect distintas. Dataset oficial variable confirma 198/200 fora da ordem, 200 cargas iguais, uma divergência de enabled. 14 testes offline adicionais aprovados; dados inválidos permanecem desconhecidos em vez de zero. Score Proton é preferência, não RTT; não portar sem licença/necessidade. [Evidência](L01_BINARY_STATUS.md). Aquisição legítima ao vivo ainda pendente, nenhuma credencial ou ação física, Actions zero.

## L01.4 — fronteira externa e preparação condicional de identidade (02/12/2026)
Consulta ao suporte pronta, ensaio mínimo read-only definido mas não executado. Documentação oficial suporta geração manual; não comprova API programática autorizada. Banco pré-gerado é braço de controle útil sem exigir API de provisionamento em runtime; identidade reutilizada e emissão dinâmica permanecem hipóteses. Gerador oficial cria chave/certificado, renovação reapresenta chave/features; não presumir alteração de Bouncing/sessão. 11 verificações sintéticas positivas: 15 combinações hipotéticas históricas de quatro políticas/servidores; não emitir ou supor limite. Próximo passo externo: resposta sanitizada do suporte ou aceite explícito de aquisição manual limitada. [Relatório](L01_GATE_AND_IDENTITY_PREP.md). Sem Actions, conta, ASUS, originais.

## L01 closure with limitation — provider answer (02/12/2026)
Operator supplied response from Proton support agent Stan: scenario unsupported; router config upload recommended; no guidance for requested programmatic access. Distinguish unsupported from impossible/prohibited. L01 offline findings retained; live acquisition not validated and custom authentication/provisioning held. Provisional bounded research path: official manually prepared profiles + independent measurement; L02.1 offline lifecycle/metadata manifest next. No explicit authorization for account/router work or architecture selection; do not borrow active identities. [Evidence and decision](L01_PROVIDER_DISPOSITION.md). No new tests, no Actions, no original changes.

## L01.5 — operator corrects strategic priority (02/12/2026)
Operator reaffirms autonomous Nexus and willingness to use own Proton account for discovery. Manual bank only control/fallback, not main destination. Reopen acquisition research without invalidating unsupported response or assuming arbitrary API permission. Terms rechecked, official CLI pinned; countries/cities list uses authenticated updated catalogue, servers command only dashboard link. Official client cache/lifecycle is next research route. No login, credentials, provisioning, physical changes or CI; 49/49 prior tests unchanged. [Decision](L01_AUTONOMY_ROUTE.md).

## L01.5.1 — cache and login effects (02/12/2026)
Pinned Linux core confirms JSON/binary cache split, explicit expirations, non-atomic separate files, combined v2 status. New official login fetches certificate, distinct from catalogue read; no login executed. Metadata-only aggregate 14/14 synthetic tests in V8, Node CLI untested. Existing signed-in cache preferable for first live evidence; if none, isolated fresh login needs explicit scope for certificate effect. [Evidence](L01_LINUX_CACHE.md). No original changes, no CI.

## L01.5.2 — native feasibility (02/12/2026)
Pinned official core Python/Rust packaging and facade dependencies reviewed; full desktop stack not suitable as default router controller. Narrow session reuse/standalone adapter hypotheses remain unverified; historical native inventory reviewed without router action. Lower-level source candidate 404/search rejected; no package install/build or new tests. Next existing official client cache metadata and independent offline L02.1. [Study](L01_NATIVE_FEASIBILITY.md). No Actions/original edits.

## L01.5.3 — operator confirms signed-in Proton app (02/12/2026)
Operator proposes local credential file; record protected local authentication/session/refresh hypothesis, not plaintext default or consent to disclose credentials. Windows storage path and protobuf runtime model verified at pinned source; first local metadata-only observation prepared, no cache contents read. [Evidence](L01_WINDOWS_CACHE.md). No new tests, account/router/original changes or CI.

## L01.5.3a — real Windows cache and account correction (02/12/2026)
Operator clarifies Proton VPN Plus, not Unlimited; local credentials file is optional minimal-dependency idea, not mandate. Metadata confirms one 1,564,859-byte catalogue, actual upload size matches. Python structural parse full file and nested messages, provisional declaration-order model maps 2823 logicals/149 countries, 12 direct BR/5 ingress, 10 BR Secure Core; direct names match historical. Installed version/tag contract and freshness remain unverified. No raw cache/user-linked filename/account fields committed. [Evidence](L01_WINDOWS_CACHE_OBSERVATION.md). No new synthetic tests, no Actions, no account/router/original changes.

## L01.5.3b — independent core and wire contract (02/12/2026)
Located official python-proton-core stable 9bd4662ddde2d439e4e8c900f0431e23958bd512 v0.7.4; narrow dependencies and auth/session lifecycle, JSON fallback not encrypted. Windows protobuf-net exact pin confirms sequential field registration; repeated structural parse of actual attachment matches prior aggregates after correcting scratch tag16 to tag17. Installed schema/runtime round-trip and native feasibility still open. [Evidence](L01_CORE_AUTH_AND_WIRE_SCHEMA.md). No new synthetic tests, no secrets, no auth/provision/router/original changes, no CI.

## L01.5.4 — JSON prototype decision and Entware preflight (02/12/2026)
Operator accepts local JSON without additional encryption at lab stage; keep minimal permissions/no secrets in Git/logs. Public Entware feed confirms most direct dependencies, aiohttp/python-gnupg names absent from index search. 13 pure mock lifecycle assertions passed V8; no real auth or code deployment. Targeted physical read-only preflight prepared. [Evidence](L01_ENTWARE_CORE.md). No Actions/original changes.

## L01.5.4a — physical preflight (02/12/2026)
Actual operator output confirms aarch64, 3.4G available, no /opt/bin/python3, eight candidate packages available and not-installed. aiohttp/gnupg exact package queries empty. No import or TLS probe executed. Prepared opkg --noaction dependency simulation, no index update/install. [Evidence](L01_ENTWARE_PREFLIGHT.md). No new tests/CI/original changes.

## L01.5.4b — failed dependency simulation (02/12/2026)
Operator reports delay; actual log confirms --noaction downloads, python3-light download wget8 and subsequent integrity mismatch, exit255. 36-package pre-run base only; not a complete closure. Narrow recovery index refresh + targeted simulation, no force or actual install. [Evidence](L01_ENTWARE_SIMULATION_FAILURE.md). No new tests/CI/original changes.

## L01.5.4c — targeted recovery PASS (02/12/2026)
Actual RDM output confirms index update and six-package python3-light --noaction simulation exit0. Operator suspects WAN congestion and asks continue without diagnosing. Cause unknown. Skip full simulation repetition; scoped actual eight-package install prepared with post-run inventory, remaining closure risk noted. [Evidence](L01_ENTWARE_RECOVERY.md). No new synthetic tests, Actions or original changes.

## L01.5.4d — partial dependency installation (02/12/2026)
Actual full operator output: exit255, libzstd wget8, post-run 79 packages (43 new, all 36 old names retained). Eight explicit requested candidates present, not runtime validated. Single-package recovery plus conditional offline smoke test prepared. [Evidence](L01_ENTWARE_PARTIAL_INSTALL.md). No Proton Core/auth/CI/original edits, no new synthetic tests.

## L01.5.4e — runtime infrastructure PASS (02/12/2026)
Actual complete log confirms libzstd install_exit0, 80 packages and all 11 local runtime exit checks zero; 76.6M storage used. Public PyPI wheel availability verified, isolated wheel-only install and import plan prepared for missing modules. [Evidence](L01_ENTWARE_RUNTIME_PASS.md). No Core/login/provision/CI/original changes, synthetic 76/76 unchanged.

## L01.5.4f — isolated wheel acquisition PASS, installation FAIL (02/12/2026)
Actual log confirms ten wheels resolved/downloaded, installation exit2 due to pip installer ImportError from audit hook. Upstream 26.2.1 source reveals eager-import failure can be masked. Prepared direct import/package ownership/target diagnostic with no network or mutations. [Evidence](L01_PIP_INSTALL_FAILURE.md). No new synthetic or successful import checks, no Core/auth/CI/original changes.

## L01.5.4g — root cause confirmed (02/12/2026)
Actual direct import identifies missing xmlrpc, wheel.pyc present, lab target empty. Entware python3-xml candidate confirmed in public feed, related OpenWrt package includes xmlrpc. Scoped repair gated on direct import, then persistent wheelhouse and offline install prepared. [Evidence](L01_PIP_XMLRPC_REPAIR.md). No new successful tests, auth/CI/original edits.

## L01.5.4h — XML installed; decimal dependency missing (02/12/2026)
Actual attachment confirms XML configured, direct import reaches xmlrpc/client.py and fails missing decimal; conditional stop prevents redundant wheel downloads. Entware decimal candidate verified, broader independent imports plus conditional retained wheelhouse prepared. [Evidence](L01_PIP_DECIMAL_REPAIR.md). No new passing import checks, no Core/auth/CI/original edits.

## L01.5.4i — decimal repair PASS; optional import probes separated (02/12/2026)
Actual log decimal configured, direct pip installer import PASS, 8/12 probes PASS, missing asyncio/multiprocessing/sqlite3/lzma; guard prevented downloads. All four in feed, only asyncio evidenced necessary now; targeted repair + retained offline wheel install prepared. [Evidence](L01_ASYNCIO_REPAIR.md). No new synthetic tests, Core/auth/CI/original edits.

## L01.5.4j — isolated wheel installation PASS (02/12/2026)
Actual RDM log: asyncio configured, ten wheels retained/installed offline, exit0 and aiohttp/gnupg imports exit0, target15.2M/wheelhouse3.0M. All five Core direct deps import evidence across rounds. Next pinned official Core wheel build and offline import-only gate; no auth or original changes. [Evidence and command](L01_CORE_WHEEL_GATE.md). No new synthetic tests, Actions zero.

## L01.5.5 — native official Core build/import PASS (02/12/2026)
Actual complete RDM log confirms setuptools backend, pinned official Core 0.7.4 wheel build and offline install, import exit0, seven plugin entry points. Operator asks root pip warning, explained isolated targets mitigate conflicts, warning suppression optional only. [Evidence](L01_CORE_NATIVE_PASS.md). No session/auth/catalogue/provisioning, original edits or Actions; prior synthetic 76/76 unchanged.

## L01.5.6 — offline functional gate prepared (02/12/2026)
Operator requests warnings remain visible. Reviewed pinned root environment paths, explicit JSON backend, loader, blank Session and SSO advisory locks. Prepared offline temporary dummy JSON, plugin import and lock tests; no SSO instance or real auth. [Evidence and command](L01_CORE_OFFLINE_GATE.md). No new test results, original changes or Actions.

## L01.5.6a — offline probe blocked by unittest (02/12/2026 BRT)
Actual log 3/7 entry points pass, four transport imports and Session construction fail missing unittest.mock; JSON loader passes but dummy persistence/locks not reached. Entware package python3-unittest verified, targeted repair and exact probe repeat. [Evidence](L01_CORE_UNITTEST_REPAIR.md). No CI or original changes, no auth, prior synthetic unchanged.

## L01.5.6b — unittest repair PASS (02/12/2026 BRT)
Actual full mounted log confirms python3-unittest 3.14.7-2 installed/configured, unittest.mock import PASS. Repeated installation command reports up to date and import PASS; full offline functional probe not executed. Repeat unchanged probe next. No new synthetic tests, no authentication, no original edits or Actions.

## L01.5.6c — offline Core gate PASS (02/12/2026 BRT)
Actual complete RDM log 20/20 checks, 7/7 entry points, blank Session, dummy JSON/0600/corruption and flock primitive PASS, exit0. Source review reveals potential unchanged-state SSO lock retention; prepared isolated bounded dummy observer probe. [Evidence and next command](L01_SSO_LOCK_GATE.md). No actual auth, no CI/original edits, prior 76/76 synthetic unchanged.

## L01.5.7a — SSO unchanged-state lock defect reproduced (02/12/2026 BRT)
Actual full mounted log 11/12 PASS, changed-state unlock PASS, unchanged-state unlock FAIL, exit1, temporary cleanup PASS. Prepared version-specific local subclass finally-closing per-account lock and clearing bookkeeping, regression probe 50 no-change cycles plus validation exception and recovery, no upstream installed changes. [Evidence and command](L01_SSO_LOCK_REPAIR.md). No new successful regression results, no auth/original edits/Actions.

## L01.5.7b — physical SSO adapter regression PASS (02/12/2026 BRT)
Actual complete log 18 PASS lines including 50/50 unchanged cycles, exception handling, recovery, fresh instance and cleanup, exit0. Serialized dummy proof only. Prepared offline GnuPG public-key/fingerprint and invalid-modulus rejection gate using pinned Core method. [Evidence and command](L01_CORE_CRYPTO_GATE.md). No real authentication, original edits or CI; synthetic 76/76 unchanged.

## L01.5.8a — crypto PASS (02/12/2026 BRT)
Actual full log 7/7 PASS, exit0; GnuPG bundled public key, fingerprint, invalid modulus rejected; no real login. Prepared operator-scoped direct official Core login with hidden local prompts, normal optional TOTP, new private JSON state only on complete auth, no denial workaround or VPN changes. [Evidence and command](L01_FIRST_AUTH_GATE.md). No new synthetic tests, no CI/original changes.

## L01.5.9a — input error / local guard
Operator reports first hidden input mistyped, second run STOP auth-lab already exists exit1. First result unavailable. Guarded archival command prepared only for known input error/interruption without local session artifact. [Recovery](L01_AUTH_INPUT_RECOVERY.md). No new tests, no verified auth, no original edits or Actions.

## L01.5.9b — guarded archival PASS
Actual complete 761-character attachment confirms Previous attempt preserved: PASS and Fresh auth-lab available: PASS. No session artifact found by guard, old directory preserved, no deletion. Corrected-input single attempt pending; first provider outcome unknown. No new login or synthetic tests, original edits or CI.

## L01.5.9c — provider human verification barrier (02/12/2026 BRT)
Actual complete log HTTP422/body9001, generic ProtonAPIError, exit1. Pinned source explicitly identifies human verification. No 2FA prompt or auth/save success, exact trigger unknown. Hold standalone login, no bypass or retry, preserve evidence. [Finding](L01_AUTH_HUMAN_VERIFICATION.md). No new tests, original edits or CI.

## L01.5.9d — local guards, no new provider experiment
Operator reports enabling 2FA shortly before first login and disabling before latest attempt. Full mounted log (4953 bytes) contains STOP auth-lab already exists (exit1), followed by STOP archive already exists. No new login/provider request, no evidence of 2FA-disabled outcome; no session artifact detected by archival guard at time of inspection. No reason to delete or rename directories to repeat held authentication. Keep provider hold, recommend re-enable 2FA, official verification/support. No new tests or original changes.

## L01.5.9e — directory evidence and operator-requested comparison
Complete listing both attempts contains five matching-size GnuPG files only, no session artifact. User reports 2FA setting changed before Lab vs earlier Windows official login; already disabled and requests single normal comparison. Guarded preservation of attempt-02, unchanged login once, stop any challenge/denial, no bypass. Causal attribution not established. [Evidence](L01_AUTH_COMPARISON.md). No new tests, original edits or CI.

## L01.5.9f — comparison concluded
Actual complete log 4235 decoded characters, operator reports 2FA off; same 422/9001 exit1. No auth/save PASS. Hold scripted login, recommend restoring 2FA. [Official continuation](L01_AUTH_COMPARISON_RESULT.md). No new tests or original edits.

## L01.5.10 / L02.1 — official auth boundary and transaction admission
Public official sources rechecked; no supported headless auth flow identified, challenge hold retained. Manual bank control only. New contextual preflight fixture executed 19/19 in V8, cumulative 95/95 synthetic; no actual effects. [Evidence](L02_TRANSACTION_ADMISSION.md). Next L02.2 offline transaction/recovery design. No original edits or CI.

## Correção de prioridade — gate L01 obrigatório
Operador determinou concluir L01 por completo antes de L02–L06: sem autonomia, o restante da arquitetura pode não existir. Corrigido cursor, plano, acordo permanente e bootstrap. L02.1 preservado como estudo suspenso; 95/95 histórico, 76/76 L01. Nenhum avanço técnico subsequente, nenhuma nova execução, nenhum efeito no roteador/conta, nenhum CI ou alteração nos projetos originais. Próxima investigação exclusiva L01.5.11. Não promover manual bank a arquitetura nem avançar unilateralmente se houver inviabilidade.

## L01.5.11 — public source and device authorization audit
Verified public rendered catalogue aggregate counts, official TV QR/code sign-in and official account QR sign-in, current roadmap, feedback thread with secondary support quote on public API removal. No independent supported auth interface identified. Focused technical support question drafted, not sent. [Audit](L01_PUBLIC_AUTHORIZATION_AUDIT.md). L01 exclusive gate retained; no new tests, actual login, router changes, other repo edits or CI.

## L01.5.12 — self-directed authentication investigation
Operator prefers no mandatory support inquiry. Current Python stable checked unchanged, Go official HV interface inspected, official Android TV device flow inspected, community approaches distinguished from verified contracts. Prepared offline installed-Core fixture diagnostic, no new tests claimed. [Audit](L01_CORE_AUTH_ALTERNATIVES.md). L01 only; no CI, router/account actions or original repo edits.

## L01.5.12a — partial fixture result and resilience directive
Actual full operator log: four PASS, typed HV exception raised but assertion failed; exit1. Source confirms assistant mock field error (Details.Methods required); corrected fixture pending physical rerun. Operator requires investigation of all five alternatives even after success, shared dependency analysis and documented disposition. [Evidence and repair](L01_CORE_HV_FIXTURE_REPAIR.md). No real authentication, new complete battery, original changes or CI.

## L01.5.12b–14 — corrected physical fixture PASS, public inventory and device authorization
Actual full 3148-byte log 9/9 PASS, exit0, offline mock only. Public Gluetun full pinned JSON read/parsed 2066 records, nine Brazil WG; timestamp Nov1 and absent load/label/status/ID/tier/IPv6, auxiliary only. Official QR/manual code alternative presentations; no independent enrollment proved. [Evidence](L01_HV_PASS_AND_PUBLIC_INVENTORY.md). Next L01.5.15 Go feasibility and independent authorization audit. No real auth or original project changes, no CI. All five lines retained.

## L01.5.15 — official Go/Bridge feasibility
Read pinned official Bridge HV source/tests and GTK login files. Bridge implements verification for Mail; independent VPN authorization/scope unproven. Actual container Go1.23.2, current upstream requires1.26.1; offline module lookup disabled. No build or new tests claimed. [Evidence](L01_GO_BRIDGE_FEASIBILITY.md). All acquisition lines retained; next L01.5.16. No original project changes, no CI.

## L01.5.16 — cache freshness distinction and actual Go toolchain blocker
Read pinned Windows updater/cache/file writer; local recompute can save without new API load observation, 304 separate clocks. Existing fixture already covers this. Actual Go1.23.2, named toolchain not on PATH, temporary isolated official Go download failed DNS; no build. Prepared optional read-only laptop observation, no new tests. [Evidence](L01_TOOLCHAIN_AND_CACHE_REFRESH.md). L01 only, all five routes retained, no original edits or CI.

## L01.5.17a — Windows observation and portable Go preparation
Actual mounted attachment read in full, go.exe not on PATH, storage true, one cache file, metadata table absent. Official Go1.26.11 AMD64 ZIP and SHA256 checked; prepared guarded user-local extraction/version check and corrected metadata display. [Evidence](L01_PORTABLE_GO_PREP.md). Await operator execution, no library build/new test claimed, no real auth/original edits/CI.

## L01.5.17b — portable Go PASS and package compile gate
Actual mounted 1404-byte output: SHA256 PASS, Go1.26.11 windows/amd64, cache same size changed mtime (not provider freshness). Prepared isolated pinned compile-only package experiment for Windows and Linux ARM64, no auth or executable deployment; await operator result. [Evidence](L01_GO_BUILD_GATE.md). No new synthetic tests, original changes or CI.

## L01.5.17c — dependency replacement repair
Actual full 6999-byte operator log: GPA and dependencies fetched, Windows compile failed missing Resty multipart symbols, ARM64/verify not reached. Full pinned go.mod confirms Proton fork replacement omitted by assistant. Prepared exact root-module replace with existing cache, compile-only rerun, no changes upstream. [Evidence](L01_GO_RESTY_REPAIR.md). No new test or auth, original changes or CI.

## L01.5.17c/18 — compile PASS, linked offline gate
Actual complete 2321-byte log shows official Resty fork, both package builds CGO0 PASS, module integrity twice. Prepared linked Go fixture with injected transport and no real requests, Windows execution then ARM64 build/hash only. [Evidence](L01_GPA_OFFLINE_PROBE.md). No new runtime test yet, no original edits/CI.

## L01.5.18/19 — Windows linked fixture PASS and ARM64 gate
Actual complete mounted 4641-byte log: Windows 5/5 offline mocked PASS, module verify, linked Linux ARM64 CGO0 artifact size 11308831 and SHA256 6b656a3a8e1e8038dc9faca9bcd87e08de1e0b7c265aa207a3fd8acb507a5730, build END. Prepared scoped transfer and hash check before router execution. [Evidence](L01_GPA_ARM64_GATE.md). No physical execution yet or real auth; no originals/CI.

## L01.5.19 — ASUS linked Go fixture PASS
Actual full 882-byte log, corrected SFTP location, SHA256 PASS, Linux ARM64, all five mocked assertions PASS, exit0. [Physical evidence](L01_GPA_ARM64_GATE.md). No new build, real login, CI or original project modifications. L01.5.20 next; all five alternatives retained.

## L01.5.20 — external authorization and CLI scope audit
New Vivaldi OAuth precedent qualified, CLI stable source and GPA session types/refresh inspected. No independent VPN grant proven; no new live auth/tests. [Evidence](L01_EXTERNAL_AUTHORIZATION_CONTRACT.md). Next L01.5.21 browser extension/guest-mode scope audit; L01 only, no originals/CI.

## L01.5.21 — browser catalogue and Go pre-auth boundary
Official extension pinned and cache/status matching audited; HTTPS proxy, not WG, guest limited to free. GPA HV helper inspected; initial AuthInfo challenge not handled by helper. Operator confirmed Go priority when legitimate complete workflow available, all five dispositions still required. [Evidence](L01_BROWSER_GUEST_GO_BOUNDARY.md). No new tests or account actions. Next L01.5.22 consolidate, no originals/CI.

## L01.5.22 — five-route disposition and joint gate
Official account-specific subset policy, public status API documentation and commercial integrations reviewed. Public JSON live retrieval unavailable; no full independent acquisition route established. Five routes assessed, correlated dependencies retained, Go preferred for legitimate live test when feasible. [Disposition](L01_FIVE_ROUTE_DISPOSITION.md). No new tests, no real login, no Actions/original modifications. L01 strategic decision pending; L02–L06 suspended.

## L01.5.22a — deliberação de abrangência confirmada
Operador confirmou catálogo da própria conta Plus e autonomia obrigatória; concordou com proposta de priorizar Go sob condição de fluxo legítimo. [Acordo](WORKING_AGREEMENT.md). Não é aceite de viabilidade nem permissão de login negado. L01.5.23 próximo, sem novas execuções, CI ou alterações nos originais.

## L01.5.23 — Go live admission protocol
Reconciled existing fixtures, official login/terms and new Bifrost documentation (no live test per its own disclosure). Prepared seven distinct evidence gates and sanitized output contract. Admission not met: no legitimate independent enrollment compatible with prior challenge established. L01.5.24 held; [protocol](L01_GO_LIVE_ADMISSION.md). No new tests, live requests, original modifications or CI.

## L01.5.24a — 2FA restored; GPA live preflight
Operator confirmed 2FA restored. Pinned library default retries and separate 401 refresh path identified; Drive SDK precedent product-specific and excludes auth. No legitimate independent VPN enrollment established, no live executable or request. [Admission addendum](L01_GO_LIVE_ADMISSION.md). Gate held, no tests, originals or Actions.

## L01.5.24b — operator authorizes one distinct Go attempt
Private browser success reported, no CAPTCHA; 2FA on. Prepared scoped first-login source, offline compile gate pending. No test or real request yet, no originals/CI. [Protocol](L01_GO_LIVE_ADMISSION.md).

## L01.5.24c — real Go authentication binary BUILD PASS
Complete 2175-byte actual log, module verify and pinned Linux ARM64 CGO0 build successful; hash/length and exact one-attempt physical gate in [admission protocol](L01_GO_LIVE_ADMISSION.md). No runtime/real login observed yet. No CI or originals.

## L01.5.24d — real Go first observation rejected
Actual full 951-byte mounted log, SHA256 PASS, Stage1 HTTP400/code5002, exit1, END. No SRP/2FA/local session save. [Evidence](L01_GO_LIVE_ADMISSION.md). App identity hypothesis unconfirmed; no retry or substitution. L01.5.25 held, no new tests, originals or CI.

## L01.5.25 — app identity diagnosis
Secondary 5002 InvalidApp classification, official Windows app-version format and official Drive product-specific rules examined; actual Lab source differs in separator. Exact reason/independent VPN grant not proved. [Evidence](L01_GPA_APP_IDENTITY.md). No retry, code changes or tests. L01.5.26 held on materially new legitimate identity evidence; no originals/CI.

## L01.5.26 — own app-version syntax corrected
Operator approved narrow correction; two source lines only (own truthful identifier normalized and fresh local directory), previous attempt preserved. [Evidence](L01_GPA_APP_IDENTITY.md). Offline build gate pending, no provider request, new tests, originals or CI.

## L01.5.26b — truthful identifier correction physical observation
Actual complete 1026-byte log: hash PASS, Stage1 HTTP400/code2064, exit1, END. Distinct rejection, no SRP/2FA/session. Community reports implicate product/identity validation, not authoritative. [Evidence](L01_GPA_APP_IDENTITY.md). No further auth retry; L01.5.27 held. No originals/CI.

## L01.5.27 — official GPA development identity audit
Default and examples verified in pinned official source; conditional upstream proxy tests do not prove independent VPN permission. [Evidence](L01_GPA_APP_IDENTITY.md). No new tests, provider requests, code, originals or CI. L01.5.28 held.

## L01.5.28 — genuine GPA development default V3 prepared
Operator explicitly requested documented development initialization experiment. Removed custom appversion override, isolated go-auth-03, two lines; no other application identity or verification changes. [Evidence](L01_GPA_APP_IDENTITY.md). Build and physical gate pending; no provider call, tests, originals or CI.

## L01.5.28b — actual GPA default V3 rejected
Mounted terminal log read; hash PASS, Stage1 HTTP400/code2064, exit1. Same code as V2. No SRP/2FA/session. [Evidence](L01_GPA_APP_IDENTITY.md). No further identity trials; L01.5.29 held. No originals/CI.

## L01.5.29 — external project survey
New internet and pinned source review of router/Go/TypeScript/browser implementations; author-reported live successes distinguished from accepted independent identity. [Evidence](L01_EXTERNAL_PROJECTS_20261203.md). No new live tests, installs, original changes or CI. L01.5.30 material authorization/interface evidence pending.

## L01.5.30 — official client cache and export boundary
Pinned Windows cache source confirms revision-gated publication and distinct freshness semantics; internal cache only, not documented export. CLI headless limitation retained; new third-party browser-dependent catalogue lead excluded. [Evidence](L01_OFFICIAL_CACHE_BOUNDARY.md). No tests, auth, originals or CI; L01.5.31 material dependency pending.

## L01.5.31 — recognized router integration precedents
Official Vilfo/InvizBox evidence and product-partner integration contact identified; no public independent WG catalogue grant proven. [Evidence](L01_ROUTER_PARTNER_PRECEDENTS.md). No external contact, live tests, originals or CI. L01.5.32 pending new legitimate integration evidence.

## L01.5.32 — official ProTUN and public Rust registry
New official core pinned and public package listing verified; transport, tunnel control and account authorization distinguished. [Evidence](L01_PROTUN_MUON_RESEARCH.md). No crate download/build, new tests, live auth, original modifications or CI. L01.5.33 offline availability/interface audit next.

## L01.5.32a — prior routes rechecked before Rust
New WebClients issue and community Go library documentation reviewed; no supported independent verification/authorization path established. [Evidence](L01_PROTUN_MUON_RESEARCH.md). No live test or code; L01.5.33 offline only, no originals/CI.

## L01.5.33 — Python Core active-candidate disposition
Operator requested exhausting first route and eliminating if no demonstrated solution. Current official Core, VPN layer, relevant GTK login components and independent reports checked. Verification completion remains unimplemented in Core; no legitimate end-to-end path established. Python route eliminated from active candidates, reopen on material new evidence only. [Evidence](L01_PYTHON_CORE_DISPOSITION.md). No live auth, code, originals, CI or new assertion count. L01.5.34 Go final disposition next; Rust audit parked.

## L01.5.34a — Go VPN-specific library reviewed
Official go-vpn-lib source tree and manifest identify tunnel/Local Agent tools, no account enrollment module. [Evidence](L01_GPA_APP_IDENTITY.md). No new live auth, build, tests, originals or CI. L01.5.34b focused Go authorization review remains.

## L01.5.34b — generic third-party identity V4
Official GPA issue tracker and actual external Go source provide new generic third-party category evidence, not a confirmed VPN grant. V4 isolated with same guards and truthful generic identity; [evidence](L01_GPA_APP_IDENTITY.md). Operator build/physical gate pending; no provider call or CI.

## L01.5.34c — V4 physical AuthInfo acceptance
Mounted terminal read: hash PASS, Stage1 HTTP200, Stage2 HTTP422/code9001, exit1; first confirmed AuthInfo acceptance, human challenge at SRP auth stage. No session or VPN scope. [Evidence](L01_GPA_APP_IDENTITY.md). L01.5.35 legitimate interactive completion audit next; no retries or CI.

## L01.5.35 — official manual HV V5 preparation
Bridge CLI and pinned GPA support actual user verification and explicit continuation. V5 prepared with bounded gate; [evidence](L01_GPA_APP_IDENTITY.md). No build, live test or CI; operator gate pending.

## L01.5.35a — V5 actual account authentication PASS
Operator terminal confirmed five requests, manual human verification, SRP and TOTP success, local JSON save, exit0. Private URL excluded from repository. [Evidence](L01_GPA_APP_IDENTITY.md). VPN scope and autonomy remain unproved; L01.5.36 next. No new live request, originals or CI.

## L01.5.36 — read-only VPN admission probe prepared
Source-supported account/catalogue reads with V5 session, exact original origin, fixed identity, no refresh or secrets. Two offline fixture cases prepared, not run. [Evidence](L01_GO_LIVE_ADMISSION.md). Operator build and physical test pending; no originals/CI.

## L01.5.36a — live VPN access/catalogue and session reuse PASS
Actual log confirms A/B/E, C acquisition (2823 logicals, 149 countries), v1 load validity; completeness/revision, refresh and recurrence still pending. [Evidence](L01_GO_LIVE_ADMISSION.md). Generic session UI screenshot consistent with V5. No manual digest typing in future routine tests. L01.5.37 next; no new provider call, originals or CI.

## L01.5.37 — catalogue and independent status audit prepared/built
Pinned official V1 endpoints, ID mapping and feature bits verified; new read-only stdlib probe. Local source blob exact match, amd64 offline 4/4, arm64 cross-build PASS, physical test pending. [Evidence](L01_GO_LIVE_ADMISSION.md). Companion digest manifest; no manual typing. No live access, refresh, originals or CI.

## L01.5.37a / L01.5.38 — live independent loads PASS and refresh probe prepared
Physical V1 inventory/status 2823 matched, explicit truncation, distinct peer/ingress counts and missing fields recorded. New bounded own-session refresh compiled ARM64, 4/4 offline fixture, one-shot marker and atomic persistence. [Evidence](L01_GO_LIVE_ADMISSION.md). Real refresh/recurrence pending; no provider action by assistant or CI.

## L01.5.38a — physical refresh PASS
Full log verified: live HTTP200/1000, both tokens changed, atomic session save/reload, post-refresh catalogue and independent loads PASS. [Evidence](L01_GO_LIVE_ADMISSION.md). F accepted, G delayed unattended read pending, catalogue truncation/role adequacy and remaining route dispositions retained. No repeat refresh, no originals or CI.

## L01.5.39a — recurrence diagnosis and regional scope
Operator reports terminal silent after estimated interval; requested second SSH read-only date/process check; no result yet, no repeat acquisition. Regional selection proposal recorded in agreement/plan: Americas, South America study priority, empirical performance by role, no automatic country bonus, full received inventory retained. No new physical evidence, code, original changes or CI.

## L01.5.39b — scheduled read failed at body, diagnostic prepared
Delayed execution and HTTP200 headers observed, body read/size failure ambiguous; G remains pending. Separate diagnostic binary compiled ARM64, native fixture 6/6, no cap/timeout change. [Evidence](L01_GO_LIVE_ADMISSION.md). No live call, refresh, originals or CI.

## L01.5.39c / L01.5.40 — diagnostic PASS and regional audit built
Actual later session read PASS, 2823 ID matches, 466 loads changed; prior failure not reproduced. New regional aggregate audit compiled and native offline 5/5, ARM64 pending. [Evidence](L01_GO_LIVE_ADMISSION.md). No new provider call, refresh, originals or CI.

## L01.5.40a / L01.5.41 — scheduled regional audit PASS and closure review
Actual seven experimental gates now observed PASS. Regional coverage and five-route dispositions consolidated in L01_CLOSURE_REVIEW.md, recommended Go primary. Production obligations and joint transition gate retained; no new account call, code, CI or original edits.

## L01.5.42 — decisão conjunta e handoff
Operador solicita iniciar L02 no próximo chat após 7/7. L01 experimental encerrada, Go candidato principal; revisão futura WGC registrada sem inventar ideia, baseline não vinculante. START_HERE e cursor reconciliados. [Registro consolidado](L01_TRANSITION_RECORD.md), [acordo](WORKING_AGREEMENT.md), [plano](RESEARCH_PLAN.md). Só documentação neste turno, L02.2 offline próxima, sem originais/Actions/conta/testes novos. Base cf7cf4fb77c937d2898149554ebe26073851bddb5a317b141cde4bb3db9da975.

## L02.4j — fechamento conjunto e novo chat
L02 experimental encerrada por decisão expressa após reconhecimento, portabilidade IPv4 em três pares e reversibilidade, aprovação dos quatro perfis permanentes e WGC5 LAB espelhado. Provisionamento/renovação independentes congelados como contingência. [Registro consolidado](L02_TRANSITION_RECORD.md), [estrutura](L02_CANONICAL_SLOTS.md), [controle físico](L02_PORTABILITY_CONTROL.md). Entradas permanentes reconciliadas; L03.1 offline próxima, L04–L06 gated. Nenhuma ação física/API/código/teste/CI neste turno. Base 22f3e3735da221fc0c0e6aecf39a76f37a4e6702c8040dd23628af3da9be6446.
