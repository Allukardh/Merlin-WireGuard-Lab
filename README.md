# Merlin-WireGuard-Lab

Laboratório independente para investigar provisionamento e substituição de servidores WireGuard no Asuswrt-Merlin, começando pelo Proton. **Não é produto, não é uma nova versão do Nexus e não é um segundo controlador.**

[Comece aqui](START_HERE.md) · [Acordo permanente](docs/WORKING_AGREEMENT.md) · [Protocolo de continuidade](docs/PROJECT_CONTINUITY_STANDARD.md) · [Cursor único](docs/CHAT_HANDOFF.md)

## Estado da pesquisa (04/12/2026)
L01 experimental encerrada por decisão conjunta (7/7 gates): autenticação própria, catálogo/status, refresh e leitura agendada. [Revisão L01](docs/L01_CLOSURE_REVIEW.md). L02 encerrada por decisão conjunta: reconhecimento de identidades, portabilidade IPv4 em três pares de peer/endpoint e reversibilidade; provisionamento/renovação independentes congelados como contingência. [Transição L02](docs/L02_TRANSITION_RECORD.md) · [Perfis canônicos](docs/L02_CANONICAL_SLOTS.md). Próxima retomada L03.1 offline. Quatro perfis de produção + LAB nativo WGC5 com quatro identidades espelhadas aprovados como desenho, não implantação. L04–L06 seguem seus gates; IPv6, funcionalidades, isolamento e continuidade não homologados pela L02.

## Por que existe
A migração Surfshark → Proton, perfis especializados e o estudo de 01/12/2026 mudaram a pergunta: manter a associação do dispositivo ao WGC e descobrir se o servidor remoto desse perfil pode ser selecionado dinamicamente, com configuração compatível, continuidade mensurável e recuperação segura. A necessidade concreta de IPv6 seletivo permanece. Nenhuma decisão de produto antes da evidência.

- [Estudo integral original](studies/2026-12-01-proton-wireguard/STUDY.md) e quatro documentos complementares, copiados sem alterações.
- [Decisões pós-pausa e contexto causal](docs/CONTINUITY_LOG.md).
- [Hipóteses, arquitetura experimental e critérios](docs/RESEARCH_PLAN.md).
- [Proveniência e verificação do catálogo](docs/SOURCE_EVIDENCE.md).
- [Política de privacidade](docs/SECURITY.md).

Nexus congelado na B49, MWG6 preservado, AVP Legacy/vNext referências legadas. Git SHA-256 neste Lab (64 caracteres; não confundir com hash de artefato). Repositório público; zero segredos e logs privados. **Sem workflows ou gasto de Actions até ordem expressa.** Validação offline local quando disponível, não inventar execução. Somente o Lab recebe experimentos; ação física separadamente delimitada. Nenhuma configuração ou credencial de conta é necessária para iniciar o primeiro estudo.
