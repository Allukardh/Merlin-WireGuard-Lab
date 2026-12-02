// L01.4 offline conditional sizing and preflight model only; not a certificate store or switcher.
function experiment(){
 // Historical topology, synthetic credential handles; no actual keys, account, provisioning or network.
 const profiles=[{id:"P2P",netshield:2,moderate:false,natpmp:true},{id:"Gaming",netshield:2,moderate:true,natpmp:false},{id:"General",netshield:2,moderate:false,natpmp:false},{id:"Streaming",netshield:1,moderate:false,natpmp:false}];
 const servers=[{name:"BR#43",ingress:"A",label:"9",features:24},{name:"BR#130",ingress:"B",label:"0",features:28},{name:"BR#134",ingress:"B",label:"4",features:28},{name:"BR#138",ingress:"B",label:"8",features:28}];
 const possible=(p,s)=>!(p.moderate&&p.natpmp)&&!!(s.features&16)&&(!p.natpmp||!!(s.features&4))&&(p.id!=="Streaming"||!!(s.features&8));
 const bank=profiles.flatMap(p=>servers.filter(s=>possible(p,s)).map(s=>({profile:p.id,logical:s.name,ingress:s.ingress,label:s.label})));
 function ready(c,p,s,active,now){
   return c?.profile===p.id&&c.logical===s.name&&c.label===s.label&&c.ingress===s.ingress&&c.policyVerified===true&&c.peerVerified===true&&c.revoked===false&&Number.isFinite(c.expiresAt)&&c.expiresAt>now&&typeof c.handle==="string"&&c.handle.length>0&&!active.has(c.handle);
 }
 const p=profiles[1],s=servers[1],record={profile:p.id,logical:s.name,ingress:s.ingress,label:s.label,policyVerified:true,peerVerified:true,revoked:false,expiresAt:200,handle:"synthetic-key-1"},active=new Set(),now=100;
 const out=[];const check=(n,v)=>{if(!v)throw Error(n);out.push("PASS "+n)};
 check("15 hypothetical profile/logical combinations",bank.length===15);
 check("P2P has three logical candidates but only one ingress",bank.filter(x=>x.profile==="P2P").length===3&&new Set(bank.filter(x=>x.profile==="P2P").map(x=>x.ingress)).size===1);
 check("gaming has two candidate ingress groups",new Set(bank.filter(x=>x.profile==="Gaming").map(x=>x.ingress)).size===2);
 check("contradictory NAT policy not a candidate",!possible({...p,natpmp:true},servers[1]));
 check("ready metadata can pass synthetic preflight only",ready(record,p,s,active,now));
 check("same ingress cannot substitute another logical or label",!ready(record,p,servers[2],active,now)&&!ready({...record,label:"4"},p,s,active,now));
 check("unknown or expired certificate not ready",!ready({...record,expiresAt:null},p,s,active,now)&&!ready({...record,expiresAt:100},p,s,active,now));
 check("unverified policy or peer not ready",!ready({...record,policyVerified:false},p,s,active,now)&&!ready({...record,peerVerified:false},p,s,active,now));
 check("revoked or unknown revocation not ready",!ready({...record,revoked:true},p,s,active,now)&&!ready({...record,revoked:undefined},p,s,active,now));
 check("active key cannot be borrowed for auxiliary session",!ready(record,p,s,new Set([record.handle]),now));
 check("same logical with different profile is not equivalent",!ready(record,profiles[2],s,active,now));
 return {checks:out,counts:Object.fromEntries(profiles.map(p=>[p.id,bank.filter(x=>x.profile===p.id).length]))};
}
console.log(JSON.stringify(experiment(),null,2));
