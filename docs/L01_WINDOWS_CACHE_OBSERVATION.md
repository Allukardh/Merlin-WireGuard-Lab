# L01.5.3a — real Windows cache observation (02/12/2026)

Operator correction: subscription is Proton VPN Plus, NOT Unlimited. Previous inquiry/drafts mentioning Unlimited were mistaken assumptions; do not propagate them. Account use remains acceptable if necessary. Local credential file suggestion is a way to reduce client dependencies, not a mandated design; preserve autonomy and freedom of technical choice. Prefer minimal authenticated adapter if supported and safe, with protected local session lifecycle. No credentials solicited, no login, no provider request, no provisioning.

## Operator evidence and privacy
PowerShell result: StorageExists true, CatalogFiles 1, file size 1,564,859 bytes, ModifiedUTC 2026-12-02T20:30:38.0129909Z. Operator additionally supplied binary; exact size matched. Raw cache and user-linked filename NOT committed or repeated; contains account-context fields (including device IP), not an appropriate shared fixture. Analysis limited to server catalogue structural data; no credential or token extraction. Do not request raw cache again; use aggregate-only local reader after verification. File mtime is not provider load observation time. Installed application version not yet confirmed. No account-specific metadata values published.

## Structural inspection executed in Python
Entire 1,564,859 byte file parsed as protobuf wire messages (varint, length-delimited, fixed32/fixed64), with bounds checks. Root tags/wire types: (1,2) x1, (2,0) x1, (3,2) x2823, (4,2) x1. All 2823 nested candidate logical messages and 3358 nested peer occurrences parsed. Interpretation is **provisional**: observed tags and types agree strongly with declaration-order properties of pinned Windows model 52b9967ae9b196117adce7a52774dc148672b72c and independent historical catalogue, not verified exact installed serializer schema. [Server model](https://github.com/ProtonVPN/win-app/blob/52b9967ae9b196117adce7a52774dc148672b72c/src/Client/Logic/Servers/ProtonVPN.Client.Logic.Servers.Contracts/Models/Server.cs); [runtime serializer](https://github.com/ProtonVPN/win-app/blob/52b9967ae9b196117adce7a52774dc148672b72c/src/Serialization/ProtonVPN.Serialization.Protobuf/ProtobufSerializer.cs). No generic production decoder, no raw data retained in repo. No new synthetic tests.

| Aggregate (provisional interpretation) | Historical 01/12 snapshot | Windows cache 02/12 |
| --- | ---: | ---: |
| Logical records | 2381 | 2823 |
| Exit countries | 149 | 149 |
| BR exit including Secure Core | 15 | 22 |
| BR direct | 12 | 12 |
| BR Secure Core (feature bit 1) | 3 | 10 |
| BR direct IPv6 feature | 7 | 7 |
| BR direct P2P feature | 11 | 11 |
| BR direct streaming feature | 12 | 12 |
| BR direct distinct EntryIP | 5 | 5 |
| BR direct without HostCountry field | 4 | 4 |
| BR direct ingress groups without HostCountry field | 2 | 2 |

All 2823 interpreted logical IDs unique; 3358 peer occurrences / 2919 distinct interpreted peer IDs. Direct BR name set exactly equals prior historical set, all 12 peer labels present, feature masks distribution 28 x6, 12 x5, 24 x1. BR direct reported status, visible and autoconnectable each true for 12; cached load range 21–60, not current measured state. No claim of reachability or suitability. Windows versus dashboard populations may differ due to filtering, scope, version, plan, or real catalogue changes; +442 records not evidence of newly added servers. HostCountry absence not geographic proof. Unknown peer relay/protocol semantics preserved; no live acquisition or actual refresh verified.

## Next action
L01.5.3b: confirm installed Windows client version via local app About (or metadata-only command if needed); verify exact protobuf-net tag assignment/runtime model, build sanitized local aggregate reader and compare actual snapshot with independently observed GUI if useful. Do not treat raw bin as export interface, do not extract auth session. Further source search for minimal authentication component and standalone legitimate adapter remains priority, not mandatory Linux client dependency. Advance L02 offline separately; no need to repeat operator's willingness or request raw credentials. No router/account actions, no CI, original projects untouched. Prior synthetic 63/63 unchanged; actual parsing is separate evidence, not synthetic PASS count.
