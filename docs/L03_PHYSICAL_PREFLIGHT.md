# L03.3 A1 — resultado físico e A2 dirigido
05/12/2026 BRT. Base documental 16001e20277f7fe43740b395a6b775f2aeb12efb8fc559c54b514677ad647aee; binário da L03.2c, fonte c7645cabef61a27a69aa0a6f602bc9f5ed2d1eb48041c0e9840c9c81310a2696. Saída RDM privada entregue pelo operador e lida integralmente; somente agregados neste registro, sem log bruto, hostname, nomes, IP, MAC, chave ou credencial. Nenhuma alteração remota pelo assistente.
## A1 executado
Manifesto sha256sum -c OK; selftest TCP4/TCP6 PASS; preflight completo END, architecture arm64 Go1.23.2, kernel 4.19.183, RT-AX88U_PRO 3006.102.9_0. Binário ARM64 efetivamente executado no alvo; não executar bind-check ainda. Ambos os defaults main únicos segundo parser. Cinco endpoints externos IPv4, relações unmarked/marked main-default-match em todos; não prova WAN física, mark não é exibido e off pode reaproveitar consulta. Não prova tráfego, conectividade ou IPv6 do túnel.
|Slot|enabled|enforce|nat|Director enabled|UP|MTU|v4/v6|public key read|DNS count|
|---|---:|---:|---:|---:|---|---:|---|---|---:|
|WGC1|1|0|1|0|true|1420|1/1|true|2|
|WGC2|1|0|1|1|true|1420|1/1|true|2|
|WGC3|1|0|1|0|true|1420|1/1|true|2|
|WGC4|1|0|1|0|true|1420|1/1|true|2|
|WGC5|1|0|1|1|true|1420|1/1|true|2|
Director read true; chaves/endereço/DNS 5/5 conhecidos; pares de slots com igualdade: chaves 0/10, endereços 10/10, DNS 10/10. Cada par compartilha >=1 valor não link-local de endereço e >=1 DNS; não inferir que ambos IPs ou ambos DNS coincidem. Chaves públicas distintas não comprovam identidade LAB, registro/certificado ou perfil de recursos. Enforce=0 em todos não prova ausência de outras proteções.
RPDB IPv4 6 linhas, main 9, cada tabela WGC 4 rotas/3 próprias, 0 menções em main; menções de regra WGC2 e WGC5 1 cada, demais 0. RPDB IPv6 2 linhas, main 28, cada tabela WGC 5 rotas/5 próprias, 1 menção em main por WGC; nenhuma menção de regra WGC por nome. Não afirmar conteúdo/ordem, regras numéricas não descartadas, nem fuga/falha do provedor. Firewall linhas totais e menções wgc5: IPv4 filter 173/8, nat 51/1, mangle 15/2; IPv6 filter 141/4, nat 10/1, mangle 15/2. Contagens não provam ownership/OUTPUT/eficácia.
## Resultado e HOLD
A1 compatibilidade física e observabilidade aprovadas. WGC5 ativo com regra habilitada Director; não livre comprovado; tipo/origem/destino e dispositivo não confirmados. WGC4 ativo, identidade LAB descartável/backup ainda não reconciliados. Sem tráfego externo/alteração de configuração/conta nesta etapa, preflight external_admission=HOLD. Não promover A/B, não importar, desassociar, desligar, reiniciar ou revogar por inferência. Não reabrir L01/L02. Coincidências reais exigem separar identidade, interface e endereço e verificar caminho, não presumir bind source suficiente.
## A2a — leitura dirigida proposta, sem alteração
Operador confirma qual dispositivo/regra está associado a WGC5 pela GUI, sem mudar. Ler campos WAN não secretos (candidatos de interface e protocolo; vazios não significam ausência), RPDB e main/WGC5 por família, chains OUTPUT filter/nat/mangle. RDM privado; IPs/regras podem aparecer, não publicar bruto. Não usar wg showconf/dump ou nvram show. OUTPUT direto não resolve chains chamadas; se necessário A2b delimitada, confirmação de identidade/guard e DNS, sem conexão. Não executar bind-check até escopo A e autorização. Comando único:
```sh
for k in wan0_primary wan0_proto wan0_ifname wan0_gw_ifname wan0_pppoe_ifname wan1_primary wan1_proto wan1_ifname wan1_gw_ifname wan1_pppoe_ifname ipv6_service ipv6_ifdev; do printf '%s=' "$k"; nvram get "$k"; done; for f in -4 -6; do echo "=== $f RPDB ==="; ip "$f" rule show; echo "=== $f MAIN ==="; ip "$f" route show table main; echo "=== $f WGC5 ==="; ip "$f" route show table wgc5; done; for fw in iptables ip6tables; do for t in filter nat mangle; do echo "=== $fw $t OUTPUT ==="; "$fw" -t "$t" -S OUTPUT; done; done
```
Não pressupor ppp0 nem equivalência default e WAN. A2a ainda não executada; nenhum novo build necessário para esta leitura. L04–L06 gated.
