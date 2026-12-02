// Research-only aggregate of an existing official client cache. No network, no auth, no raw output.
function summarize(raw,now){
 if(!raw||typeof raw!=="object"||!Array.isArray(raw.LogicalServers)||!raw.LogicalServers.length||!Number.isFinite(now))throw Error("invalid catalogue");
 const expiry=x=>Number.isFinite(x)&&x>0?(x>now?"not-expired-by-client-clock":"expired"):"unknown";
 const inventory=expiry(raw.ExpirationTime),loads=expiry(raw.LoadsExpirationTime);
 const version=typeof raw.StatusID==="string"&&raw.StatusID.length>0?"v2-indicated":"unknown-or-v1";
 const out={schema:"lab-cache-summary-v1",version,inventory,loads,total:raw.LogicalServers.length,directBR:0,distinctIPv4Ingress:0,unknownPeer:0,features:{ipv6:0,p2p:0,streaming:0,unknown:0},status:{reportedEnabledVisible:0,reportedDisabledOrHidden:0,unknown:0},load:{known:0,unknown:0},label:{present:0,unknown:0}};
 const ips=new Set(),ids=new Set();
 for(const r of raw.LogicalServers){
  if(!r||typeof r!=="object")throw Error("invalid logical");
  if(r.ExitCountry!=="BR"||typeof r.Name!=="string"||!/^BR#[0-9]+$/.test(r.Name))continue;
  if(typeof r.ID!=="string"||!r.ID||ids.has(r.ID))throw Error("invalid/duplicate direct BR identity");
  ids.add(r.ID);out.directBR++;
  if(Number.isSafeInteger(r.Features)&&r.Features>=0){if(r.Features&16)out.features.ipv6++;if(r.Features&4)out.features.p2p++;if(r.Features&8)out.features.streaming++;}else out.features.unknown++;
  if(inventory==="not-expired-by-client-clock"&&loads==="not-expired-by-client-clock"&&(r.Status===1||r.Status===0||typeof r.Status==="boolean")){if(r.Status===1||r.Status===true)out.status.reportedEnabledVisible++;else out.status.reportedDisabledOrHidden++;}else out.status.unknown++;
  if(inventory==="not-expired-by-client-clock"&&loads==="not-expired-by-client-clock"&&Number.isInteger(r.Load)&&r.Load>=0&&r.Load<=100)out.load.known++;else out.load.unknown++;
  const peers=Array.isArray(r.Servers)?r.Servers:[];
  if(!peers.length)out.unknownPeer++;
  for(const p of peers){
   if(typeof p?.EntryIP==="string"&&/^\d{1,3}(\.\d{1,3}){3}$/.test(p.EntryIP)&&p.EntryIP.split(".").every(x=>Number(x)<=255))ips.add(p.EntryIP);else out.unknownPeer++;
   if((typeof p?.Label==="string"&&p.Label.length>0)||(Number.isSafeInteger(p?.Label)&&p.Label>=0))out.label.present++;else out.label.unknown++;
  }
 }
 out.distinctIPv4Ingress=ips.size;return out;
}
function tests(){
 const a={Name:"BR#134",ID:"fake-A",ExitCountry:"BR",Features:28,Status:true,Load:0,Servers:[{EntryIP:"192.0.2.1",Label:"0",PrivateKey:"NEVER_OUTPUT"}],OrganizationID:"NEVER_OUTPUT"};
 const b={...a,Name:"BR#130",ID:"fake-B",Status:0,Load:100,Servers:[{EntryIP:"192.0.2.1",Label:0}]};
 const raw={LogicalServers:[a,b,{...a,Name:"CH-BR#1",ID:"fake-C"}],ExpirationTime:200,LoadsExpirationTime:120,StatusID:"NEVER_OUTPUT",AccessToken:"NEVER_OUTPUT"};
 const now=100,r=summarize(raw,now),out=[];function ck(n,v){if(!v)throw Error(n);out.push("PASS "+n)};function bad(x){try{summarize(x,now);return false}catch{return true}}
 ck("direct BR excludes secure core names",r.total===3&&r.directBR===2);
 ck("shared ingress deduped only for aggregate",r.distinctIPv4Ingress===1&&r.directBR===2);
 ck("string and numeric zero labels retained in aggregate",r.label.present===2);
 ck("zero and 100 valid loads",r.load.known===2);
 ck("enabled and disabled states distinct",r.status.reportedEnabledVisible===1&&r.status.reportedDisabledOrHidden===1);
 ck("allowlist output omits all raw values",!JSON.stringify(r).includes("NEVER_OUTPUT")&&!JSON.stringify(r).includes("fake-A")&&!JSON.stringify(r).includes("192.0.2.1"));
 ck("expired load does not imply offline",summarize(raw,130).status.unknown===2&&summarize(raw,130).inventory==="not-expired-by-client-clock");
 ck("missing expirations remain unknown",summarize({...raw,LoadsExpirationTime:undefined},now).load.unknown===2);
 ck("stale inventory suppresses load and status",summarize({...raw,ExpirationTime:90},now).status.unknown===2);
 ck("unknown schema never assumed v2",summarize({...raw,StatusID:null},now).version==="unknown-or-v1");
 ck("duplicate direct identity rejects input",bad({...raw,LogicalServers:[a,a]}));
 ck("empty or invalid input rejects",bad({LogicalServers:[]})&&bad(null));
 ck("invalid status and load stay unknown",summarize({...raw,LogicalServers:[{...a,Status:9,Load:-1}]},now).load.unknown===1);
 ck("invalid ingress not counted",summarize({...raw,LogicalServers:[{...a,Servers:[{EntryIP:"999.0.0.1"}]}]},now).distinctIPv4Ingress===0);
 return out;
}
import {readFileSync,statSync} from 'node:fs';
const args=process.argv.slice(2);
if(args.length===0){for(const t of tests()) console.log(t);}else{try{if(args.length!==1)throw Error();const p=args[0],a=statSync(p);if(!a.isFile()||a.size>32*1024*1024)throw Error();const raw=readFileSync(p,'utf8'),b=statSync(p);if(a.size!==b.size||a.mtimeMs!==b.mtimeMs||a.ino!==b.ino)throw Error();console.log(JSON.stringify(summarize(JSON.parse(raw),Date.now()/1000),null,2));}catch{console.error('Cache unavailable, changed during read, or invalid; no raw data emitted.');process.exitCode=1;}}
