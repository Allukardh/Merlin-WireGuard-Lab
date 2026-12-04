// Offline feature/readback fixture. No credentials, network, key material or mutation.
// Input is a synthetic normalized DTO, not a real provider parser.
function experiment(){
 const fields=["NetShieldLevel","SplitTCP","PortForwarding","RandomNAT","SafeMode","Bouncing","peerName","peerIp","peerPublicKey","platform"];
 const bools=new Set(["SplitTCP","PortForwarding","RandomNAT","SafeMode"]);
 const valid=(key,v)=>bools.has(key)?typeof v==="boolean":key==="NetShieldLevel"?Number.isInteger(v)&&v>=0&&v<=2:key==="platform"?v==="Router":typeof v==="string"&&v.length>0&&v.trim()===v;
 const scalar=v=>v===null||typeof v==="boolean"||typeof v==="string"||typeof v==="number"&&Number.isFinite(v);
 const obj=v=>v!==null&&typeof v==="object"&&!Array.isArray(v);
 const own=(o,k)=>Object.hasOwn(o,k);
 const desired={NetShieldLevel:2,SplitTCP:true,PortForwarding:true,RandomNAT:true,SafeMode:false,Bouncing:"0",peerName:"fixture-peer",peerIp:"fixture-address",peerPublicKey:"fixture-server-key",platform:"Router"};
 const record={Mode:"persistent",SerialNumber:"fixture-old",ClientKey:"fixture-client-key",ClientKeyFingerprint:"fixture-fingerprint",ExpirationTime:500,RefreshTime:300,Features:{...desired}};
 function profile(want,seen){
  if(!obj(want)||!fields.every(k=>own(want,k)&&valid(k,want[k])))return "INVALID_DESIRED";
  if(want.PortForwarding===true&&want.RandomNAT===false)return "INVALID_NAT_COMBINATION";
  if(!obj(seen))return "UNKNOWN_METADATA";
  for(const k of fields)if(own(seen,k)&&seen[k]!==null&&!valid(k,seen[k]))return "UNKNOWN_METADATA";
  for(const k of fields)if(own(seen,k)&&seen[k]!==null&&seen[k]!==want[k])return "PROFILE_DIFFERS";
  if(!fields.every(k=>own(seen,k)&&seen[k]!==null))return "UNKNOWN_METADATA";
  if(Object.keys(seen).some(k=>!fields.includes(k))||Object.keys(want).some(k=>!fields.includes(k)))return "UNKNOWN_EXTENSION";
  return "RECORDED_PROFILE_MATCH"; // not current eligibility, connectivity, or permission
 }
 function renewalReadback(before,after,now){
  if(!obj(before)||!obj(after)||!Number.isSafeInteger(now)||now<=0)return "HOLD_INVALID_EVIDENCE";
  if(before.Mode!=="persistent"||after.Mode!=="persistent"||!["ClientKey","ClientKeyFingerprint","SerialNumber"].every(k=>typeof before[k]==="string"&&before[k].length>0&&typeof after[k]==="string"&&after[k].length>0))return "HOLD_IDENTITY";
  if(before.ClientKey!==after.ClientKey||before.ClientKeyFingerprint!==after.ClientKeyFingerprint)return "HOLD_IDENTITY";
  if(!obj(before.Features)||!obj(after.Features)||!fields.every(k=>own(before.Features,k)&&valid(k,before.Features[k])))return "HOLD_FEATURES";
  if(Object.keys(before.Features).some(k=>!scalar(before.Features[k])||!own(after.Features,k)||after.Features[k]!==before.Features[k])||Object.keys(after.Features).some(k=>!own(before.Features,k)))return "HOLD_FEATURES";
  if(profile(before.Features,after.Features)!=="RECORDED_PROFILE_MATCH")return "HOLD_FEATURES";
  if(!Number.isSafeInteger(before.ExpirationTime)||before.ExpirationTime<=0||!Number.isSafeInteger(after.ExpirationTime)||after.ExpirationTime<=before.ExpirationTime||after.ExpirationTime<=now||!Number.isSafeInteger(after.RefreshTime)||after.RefreshTime<=0||after.RefreshTime>after.ExpirationTime)return "HOLD_DATES";
  return "POSITIVE_EXTENSION_EVIDENCE_ONLY";
 }
 const out=[];const check=(name,got,want)=>{if(got!==want)throw Error(name+": "+got+" != "+want);out.push("PASS "+name)};
 const omit=(o,k)=>Object.fromEntries(Object.entries(o).filter(([x])=>x!==k));
 check("matching explicit metadata",profile(desired,desired),"RECORDED_PROFILE_MATCH");
 check("missing false is unknown",profile(desired,omit(desired,"SafeMode")),"UNKNOWN_METADATA");
 check("missing numeric zero is unknown",profile({...desired,NetShieldLevel:0},omit(desired,"NetShieldLevel")),"UNKNOWN_METADATA");
 check("explicit zero matches",profile({...desired,NetShieldLevel:0},{...desired,NetShieldLevel:0}),"RECORDED_PROFILE_MATCH");
 check("numeric label invalid",profile(desired,{...desired,Bouncing:0}),"UNKNOWN_METADATA");
 check("string zero label matches",profile(desired,{...desired,Bouncing:"0"}),"RECORDED_PROFILE_MATCH");
 check("null not false",profile(desired,{...desired,SafeMode:null}),"UNKNOWN_METADATA");
 check("string boolean not boolean",profile(desired,{...desired,SplitTCP:"true"}),"UNKNOWN_METADATA");
 check("netshield changes",profile(desired,{...desired,NetShieldLevel:1}),"PROFILE_DIFFERS");
 check("moderate NAT inversion",profile({...desired,PortForwarding:false,RandomNAT:false},{...desired,PortForwarding:false,RandomNAT:false}),"RECORDED_PROFILE_MATCH");
 check("NAT conflict",profile({...desired,RandomNAT:false},desired),"INVALID_NAT_COMBINATION");
 check("nonstandard ports differs",profile(desired,{...desired,SafeMode:true}),"PROFILE_DIFFERS");
 check("peer key differs",profile(desired,{...desired,peerPublicKey:"fixture-other-key"}),"PROFILE_DIFFERS");
 check("same ingress different label",profile(desired,{...desired,Bouncing:"4"}),"PROFILE_DIFFERS");
 check("missing peer metadata",profile(desired,omit(desired,"peerIp")),"UNKNOWN_METADATA");
 check("unknown extension",profile(desired,{...desired,FutureFeature:true}),"UNKNOWN_EXTENSION");
 check("missing desired field",profile(omit(desired,"RandomNAT"),desired),"INVALID_DESIRED");
 check("empty metadata",profile(desired,{}),"UNKNOWN_METADATA");
 check("no metadata",profile(desired,null),"UNKNOWN_METADATA");
 const extended={...record,SerialNumber:"fixture-new",ExpirationTime:900,RefreshTime:700};
 check("extension new serial",renewalReadback(record,extended,100),"POSITIVE_EXTENSION_EVIDENCE_ONLY");
 check("extension same serial",renewalReadback(record,{...extended,SerialNumber:record.SerialNumber},100),"POSITIVE_EXTENSION_EVIDENCE_ONLY");
 check("wrong mode",renewalReadback(record,{...extended,Mode:"session"},100),"HOLD_IDENTITY");
 check("fingerprint changed",renewalReadback(record,{...extended,ClientKeyFingerprint:"fixture-other"},100),"HOLD_IDENTITY");
 check("client public key changed",renewalReadback(record,{...extended,ClientKey:"fixture-other"},100),"HOLD_IDENTITY");
 check("peer public key not client public key",renewalReadback(record,{...extended,ClientKey:desired.peerPublicKey},100),"HOLD_IDENTITY");
 check("feature changed",renewalReadback(record,{...extended,Features:{...desired,SplitTCP:false}},100),"HOLD_FEATURES");
 check("feature missing",renewalReadback(record,{...extended,Features:omit(desired,"SafeMode")},100),"HOLD_FEATURES");
 check("feature added",renewalReadback(record,{...extended,Features:{...desired,FutureFeature:true}},100),"HOLD_FEATURES");
 check("unknown previous extension held",renewalReadback({...record,Features:{...desired,FutureFeature:true}},{...extended,Features:{...desired,FutureFeature:true}},100),"HOLD_FEATURES");
 check("no expiration extension",renewalReadback(record,{...extended,ExpirationTime:500,RefreshTime:300},100),"HOLD_DATES");
 check("refresh beyond expiration",renewalReadback(record,{...extended,RefreshTime:901},100),"HOLD_DATES");
 check("missing refresh",renewalReadback(record,omit(extended,"RefreshTime"),100),"HOLD_DATES");
 check("already expired extension",renewalReadback(record,extended,901),"HOLD_DATES");
 check("invalid clock",renewalReadback(record,extended,0),"HOLD_INVALID_EVIDENCE");
 return out;
}
console.log(JSON.stringify(experiment(),null,2));
