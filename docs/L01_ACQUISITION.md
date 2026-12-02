# L01.2 — acquisition paths and freshness boundary (02/12/2026)

Operator decision: authentication is not a reason to abandon the thesis; willing to use his own Proton credentials if necessary. This is willingness for a scoped local flow, not permission to disclose credentials to chat/Git, create certificates, manipulate router or circumvent controls. Operator authenticates locally, no password, 2FA, cookie, refresh/access token or raw cache sent to assistant. Keep Lab public and secret-free; privacy change only by operator if needed.

## Provider support and source matrix
[UserVoice thread 18/04/2025](https://protonmail.uservoice.com/forums/932836-proton-vpn/suggestions/49774472-re-enable-access-to-api) quotes a purported Proton support reply saying legacy public logicals access was removed and was not officially supported. This is a user-posted reply, not direct current confirmation; comments through Oct 2026. [Terms updated 05/11/2026](https://proton.me/legal/terms), 2.6 and 2.10 plus following paragraph: credentials sharing restricted and automation subject to standard usage and security controls. Do not interpret this as public API authorization or emulate clients to bypass access controls. Ask support for allowed approach/limits for personal router automation, read-only listing first; no auth code or live provider request here.

| Source | Evidence/limitations | Decision |
|---|---|---|
| Public legacy API | reported discontinued; no direct HTTP proof | not assumed available |
| Official dashboard | prior historical JSON body confirmed, v1 and WithIpV6=1 source | baseline acquisition; partial, not permanent API contract |
| Official Linux cache | serverlist.json, status binary cache; source pinned in L01 | offline import possible, provenance and age required |
| Official Windows cache | per-user protobuf Servers.*.bin | optional independent corroboration if already installed; no dependency or install authorized |
| Own authenticated API | official and independent clients implement; no supported third-party contract established | preferred hypothesis if allowed, scoped read-only first; hold actual auth |
| Manual generated configurations | supported, exact provisioned peer/profile but not full live catalog | fallback for later experiments, not automatic discovery |

## Windows source pinned
Commit 52b9967ae9b196117adce7a52774dc148672b72c, 13/11/2026.
- [ServersFileReaderWriter](https://github.com/ProtonVPN/win-app/blob/52b9967ae9b196117adce7a52774dc148672b72c/src/Client/Logic/Servers/ProtonVPN.Client.Logic.Servers/Files/ServersFileReaderWriter.cs): protobuf, prefix Servers, extension bin; [UserFileReaderWriter](https://github.com/ProtonVPN/win-app/blob/52b9967ae9b196117adce7a52774dc148672b72c/src/Client/Files/ProtonVPN.Client.Files/UserFileReaderWriter.cs): user-scoped filename; [DefaultConfiguration](https://github.com/ProtonVPN/win-app/blob/52b9967ae9b196117adce7a52774dc148672b72c/src/Configurations/ProtonVPN.Configurations/Defaults/DefaultConfiguration.cs): local app data storage path (path seen in search result; not fetched at pin here).
- [ServersFile](https://github.com/ProtonVPN/win-app/blob/52b9967ae9b196117adce7a52774dc148672b72c/src/Client/Logic/Servers/ProtonVPN.Client.Logic.Servers.Contracts/Models/ServersFile.cs): includes DeviceIpAddress, DeviceCountryLocation, UserMaxTier and Servers. Never upload raw .bin or filename hash. Metadata-only existence check can omit all file names and paths.
- [ServersCache](https://github.com/ProtonVPN/win-app/blob/52b9967ae9b196117adce7a52774dc148672b72c/src/Client/Logic/Servers/ProtonVPN.Client.Logic.Servers/Cache/ServersCache.cs): stale when tier, country or IP changes; 304 preserves cached list but does not refresh loads; a failed binary status load discards new list; recomputation from old binary status does not refresh age; disk load has no retained status blob. Cache file modification time alone is not provider status freshness.
- [ServerLoadsCalculator](https://github.com/ProtonVPN/win-app/blob/52b9967ae9b196117adce7a52774dc148672b72c/src/Client/Logic/Servers/ProtonVPN.Client.Logic.Servers/Loads/ServerLoadsCalculator.cs): StatusReference index, penalty, cost and entry/exit locations matter; checks matching counts; applies logical enabled/visible/autoconnect separately; physical statuses no longer gate availability in this Windows v2 path. Do not generalize legacy peer Status semantics to v2. No binary decoder implemented.

## Independent offline evidence experiment
[acquisition-fixture](../experiments/l01/acquisition-fixture.mjs). Synthetic envelope after decoding, not actual Proton API wire format. Version/revision/statusRef/scope/observedAt are Lab abstractions; no claim v1 provides all fields; if unknown, keep unknown. Only attach decoded records with verified mapping; real binary status uses StatusReference, not a JSON list keyed by ID. Coverage: 13 assertions executed in V8 isolate, no network, Node not executed; reproduce with node experiments/l01/acquisition-fixture.mjs. TTL values are illustrative test inputs, not provider polling policy.
- PASS status joins by exact logical ID, not position
- PASS zero load is valid; hidden is not eligible
- PASS different catalog revision rejected
- PASS different status reference rejected
- PASS different tier or filter rejected
- PASS missing or duplicate status rejected
- PASS same count but different logical rejected
- PASS invalid or absent load/status rejected
- PASS status can expire while inventory remains fresh
- PASS cached score recalculation does not refresh status time
- PASS future or unknown timestamp does not count as fresh
- PASS partial, empty, old or wrong-scope list cannot replace cache
- PASS explicit complete same-scope snapshot may replace inventory

## Gate
L01.2 offline acquisition and freshness analysis completed. Live independent read-only acquisition remains unverified. Next atomic action: operator obtains written support guidance on permitted read-only personal automation (or explicitly chooses manual-only fallback); optional Windows cache existence metadata check if already installed. In parallel on future continuation, inspect official binary status library and schema with pinned public fixtures only if useful; no auth until allowed path defined, no provision, router, new certificate or production. If support unavailable, continue research using dashboard snapshots/manual configs rather than risk paid account. No need to repeat yesterday's export solely because chat changed. No Actions.
