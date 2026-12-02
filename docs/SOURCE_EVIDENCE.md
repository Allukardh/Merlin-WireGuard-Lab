# Proveniência — estudo e export privado

Cópia byte-a-byte de conteúdo textual dos cinco documentos já sanitizados de Nexus main 02c005331ed586976f93985a2be953cebba6c158, pasta studies/2026-12-01-proton-wireguard/. São a base histórica integral, não instrução automática. Cópia não modifica Nexus. As políticas originais de continuidade são referências históricas; políticas ativas do Lab foram adaptadas. Links de referência externos ainda requerem validação atual.

Em 02/12/2026 foi aberto o ZIP privado 2026-12-01_diagnostico-da-vpn-proton.zip, SHA-256 56ded72592ad7a119fcf8aad3be003d2508c7e7a8b4ede8b737bd48dad16cb6b, 38 entradas, 8.323.273 bytes descompactados. Inspeção: listagem, JSON active chain 342 nodes (29 user, 180 assistant, 132 tool, 1 sem role), mensagens textuais do operador consultadas seletivamente, JSON original files/025-logicals.bin parseado integralmente (1.842.365 bytes). Não revisão integral de todos os payloads/HTML/anexos, nem nova captura física. ZIP contém cinco .conf privadas, logs de router, screenshots e metadata de conta; NÃO publicar export inteiro. Evidências numéricas e cronologia preservadas integralmente no estudo sanitizado. Arquivo bruto fica com operador fora de Git; não necessário para retomada ordinária. Não usar hash do ZIP como hash de binário.

## Conferência catálogo real (snapshot antigo, não estado atual)
2381 LogicalServers; 149 ExitCountry distintos. 15 registros ExitCountry=BR, dos quais 12 nomes BR# diretos e 3 Secure Core (IS-BR#1, SE-BR#1, CH-BR#2); não misturar os últimos no conjunto direto. Campos lógicos: Name, EntryCountry, ExitCountry, Domain, Tier, Features, Region, City, Score, HostCountry, OrganizationID, VPNGatewayID, ID, Location, Servers, Status, Load. Campos Servers: EntryIP, ExitIP, Domain, ID, Label, X25519PublicKey, Generation, Status, ServicesDown, ServicesDownReason. HostCountry ausente/nulo não é localização física comprovada; cruzar Smart Routing e evidência de latência. Feature bits 24/28/12, interpretação P2P/IPv6 conforme estudo e GUI; confirmar mapeamento código oficial. Status=1 no snapshot dos BR diretos, Tier2; cargas são instantâneas. Não publicar response metadata/identificadores de organização/conta; dados públicos mínimos abaixo.

|Logical|EntryIP|HostCountry|Label|Features|Load|
|---|---|---|---:|---:|---:|
|BR#43|149.102.251.97|null|9|24|24|
|BR#47|146.70.98.162|US|1|28|17|
|BR#12|188.241.177.226|US|3|28|25|
|BR#16|188.241.177.226|US|7|28|24|
|BR#130|95.177.96.177|null|0|28|58|
|BR#134|95.177.96.177|null|4|28|50|
|BR#138|95.177.96.177|null|8|28|49|
|BR#161|146.70.98.195|US|1|12|18|
|BR#165|146.70.98.195|US|5|12|25|
|BR#169|146.70.98.195|US|9|12|18|
|BR#182|146.70.98.195|US|22|12|19|
|BR#186|146.70.98.195|US|26|12|25|

Each direct row has one Server with EntryIP=ExitIP as reported, distinct logical IDs/Labels; equal endpoint groups also shared server public key within group. No conclusion that actual public egress is identical, no remote handshake. Five endpoints, two inferred national, three Smart Routing. Original screenshot and prior study counts match. Snapshot is enough to seed a minimized fixture; refresh from legitimate catalog source during L01 if available, not claim current.
