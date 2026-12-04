# Merlin-WireGuard-Lab

Laboratório independente para investigar provisionamento e substituição de servidores WireGuard no Asuswrt-Merlin, começando pelo Proton. **Não é produto, não é uma nova versão do Nexus e não é um segundo controlador.**

[Comece aqui](START_HERE.md) · [Acordo permanente](docs/WORKING_AGREEMENT.md) · [Protocolo de continuidade](docs/PROJECT_CONTINUITY_STANDARD.md) · [Cursor único](docs/CHAT_HANDOFF.md)

## Estado da pesquisa (03/12/2026)
L01 experimental encerrada por decisão conjunta: 7/7 gates observados no ASUS, catálogo recebido, status V1, renovação e aquisição agendada. Go candidato principal, não produto. [Revisão final](docs/L01_CLOSURE_REVIEW.md) · [Registro de transição](docs/L01_TRANSITION_RECORD.md). L02 offline na próxima retomada, L03–L06 conforme gates. Funções WGC históricas revisáveis; nenhum remapeamento autorizado.

## Por que existe
A migração Surfshark → Proton, perfis especializados e o estudo de 01/12/2026 mudaram a pergunta: manter a associação do dispositivo ao WGC e descobrir se o servidor remoto desse perfil pode ser selecionado dinamicamente, com configuração compatível, continuidade mensurável e recuperação segura. A necessidade concreta de IPv6 seletivo permanece. Nenhuma decisão de produto antes da evidência.

- [Estudo integral original](studies/2026-12-01-proton-wireguard/STUDY.md) e quatro documentos complementares, copiados sem alterações.
- [Decisões pós-pausa e contexto causal](docs/CONTINUITY_LOG.md).
- [Hipóteses, arquitetura experimental e critérios](docs/RESEARCH_PLAN.md).
- [Proveniência e verificação do catálogo](docs/SOURCE_EVIDENCE.md).
- [Política de privacidade](docs/SECURITY.md).

Nexus congelado na B49, MWG6 preservado, AVP Legacy/vNext referências legadas. Git SHA-256 neste Lab (64 caracteres; não confundir com hash de artefato). Repositório público; zero segredos e logs privados. **Sem workflows ou gasto de Actions até ordem expressa.** Validação offline local quando disponível, não inventar execução. Somente o Lab recebe experimentos; ação física separadamente delimitada. Nenhuma configuração ou credencial de conta é necessária para iniciar o primeiro estudo.
