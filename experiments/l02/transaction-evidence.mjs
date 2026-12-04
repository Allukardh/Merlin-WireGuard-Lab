// L02.2 offline evidence/recovery fixture; no network, secrets or effects.
function experiment(){
  // Synthetic normalized intervals, not a parser, provider client or router controller.
  const addr=(family,lo,hi=lo)=>({family,lo:BigInt(lo),hi:BigInt(hi)});
  const bounds={4:2n**32n,6:2n**128n};
  const valid=a=>a&&Object.hasOwn(bounds,a.family)&&typeof a.lo==="bigint"&&typeof a.hi==="bigint"&&a.lo>=0n&&a.lo<=a.hi&&a.hi<bounds[a.family];
  const overlap=(a,b)=>a.family===b.family&&a.lo<=b.hi&&b.lo<=a.hi;
  const same=(a,b)=>a!==null&&a!==undefined&&b!==null&&b!==undefined&&a===b;
  const fresh=(e,t)=>e&&Number.isFinite(e.observed)&&Number.isFinite(e.until)&&e.observed<=t&&t<e.until;
  const label=v=>typeof v==="string"&&v.length>0;
  const base={revision:"baseline-7",logical:"logical-A",ingress:"ingress-A",label:"0",handle:"old",policy:"profile-1"};
  const cand={logical:"logical-B",ingress:"ingress-A",label:"4",handle:"new",policy:"profile-1",expiry:500,revoked:false,identityVerified:true,profileVerified:true,keyPossessed:true,addresses:[addr(4,20),addr(6,200)]};
  const ctx={now:100,revision:"baseline-7",catalogue:"cat-2",plannedCatalogue:"cat-2",catalogueEvidence:{observed:90,until:120},identityEvidence:{observed:90,until:120},baselineRecoverable:true,guardVerified:true,approval:true,activeKeys:["old"],occupied:[addr(4,10),addr(6,100)],inventoryComplete:true,capacity:{observed:90,until:120,free:1},dnsIsolated:true};
  function review(b,c,x,mode){
    if(!["aux","replace"].includes(mode))return "MODE_UNKNOWN";
    if(!x.approval||!x.baselineRecoverable||!x.guardVerified)return "HOLD_SCOPE_RECOVERY";
    if(!same(x.revision,b.revision)||!same(x.catalogue,x.plannedCatalogue))return "HOLD_DRIFT";
    if(!fresh(x.catalogueEvidence,x.now)||!fresh(x.identityEvidence,x.now))return "HOLD_STALE";
    if(!c.identityVerified||!c.profileVerified||!c.keyPossessed||c.revoked!==false||!Number.isFinite(c.expiry)||c.expiry<=x.now||typeof c.handle!=="string"||!c.handle)return "HOLD_IDENTITY";
    if(!same(b.policy,c.policy)||!label(c.label)||!label(b.label)||!c.ingress||!c.logical)return "HOLD_PROFILE";
    if(c.logical===b.logical)return "NO_CHANGE";
    if(c.ingress===b.ingress&&c.label===b.label)return "HOLD_AMBIGUOUS";
    if(!Array.isArray(x.activeKeys)||!x.inventoryComplete)return "HOLD_INVENTORY";
    if(x.activeKeys.includes(c.handle))return "HOLD_ACTIVE_KEY";
    if(!Array.isArray(c.addresses)||!c.addresses.length||!c.addresses.every(valid)||!Array.isArray(x.occupied)||!x.occupied.every(valid))return "HOLD_ADDRESS_UNKNOWN";
    if(!x.dnsIsolated)return "HOLD_DNS";
    if(mode==="aux"){
      if(!fresh(x.capacity,x.now)||!Number.isInteger(x.capacity.free)||x.capacity.free<1)return "HOLD_CAPACITY";
      if(c.addresses.some(a=>x.occupied.some(b=>overlap(a,b))))return "HOLD_ADDRESS_CONFLICT";
    }else{
      // Replacement caller must provide independently verified post-removal occupancy.
      if(!Array.isArray(x.remaining)||!x.remaining.every(valid))return "HOLD_REMAINING_UNKNOWN";
      if(c.addresses.some(a=>x.remaining.some(b=>overlap(a,b))))return "HOLD_ADDRESS_CONFLICT";
    }
    return "REVIEW_ONLY";
  }
  function recovery(j,o){
    if(!j||!j.intentDurable)return "HOLD_NO_DURABLE_INTENT";
    if(!o||!o.inventoryComplete||!o.revisionMatches)return "HOLD_RECONCILE";
    if(j.stage==="prepared"&&o.effect==="absent")return "REVIEW_BEFORE_EFFECT";
    if(j.stage==="prepared")return "HOLD_RECONCILE";
    if(j.stage==="sent"||j.stage==="ambiguous"){
      if(o.effect==="exact-one"&&o.owned===true&&o.privateKeyAvailable===true)return "REVIEW_READBACK";
      return "HOLD_RECONCILE"; // even absence is not evidence to automatically retry
    }
    if(j.stage==="verified"&&o.effect==="exact-one"&&o.owned===true&&o.privateKeyAvailable===true)return "REVIEW_NEXT_GATE";
    if(j.stage==="rollback-requested"&&o.baselineRestored===true&&o.effect==="absent")return "REVIEW_ROLLBACK_COMPLETE";
    return "HOLD_RECONCILE";
  }
  const out=[];const check=(name,got,want)=>{if(got!==want)throw Error(name+": "+got+" != "+want);out.push("PASS "+name)};
  const run=(c=cand,x=ctx,m="aux")=>review(base,c,x,m);
  check("same ingress different label",run(),"REVIEW_ONLY");
  check("string zero label accepted",run({...cand,ingress:"ingress-B",label:"0"}),"REVIEW_ONLY");
  check("numeric zero not normalized",run({...cand,label:0}),"HOLD_PROFILE");
  check("unknown label",run({...cand,label:""}),"HOLD_PROFILE");
  check("same ingress same label",run({...cand,label:"0"}),"HOLD_AMBIGUOUS");
  check("same logical",run({...cand,logical:base.logical}),"NO_CHANGE");
  check("baseline drift",run(cand,{...ctx,revision:"baseline-8"}),"HOLD_DRIFT");
  check("catalogue drift",run(cand,{...ctx,catalogue:"cat-3"}),"HOLD_DRIFT");
  check("unknown revision",run(cand,{...ctx,catalogue:null,plannedCatalogue:null}),"HOLD_DRIFT");
  check("stale catalogue",run(cand,{...ctx,catalogueEvidence:{observed:80,until:100}}),"HOLD_STALE");
  check("future identity observation",run(cand,{...ctx,identityEvidence:{observed:101,until:120}}),"HOLD_STALE");
  check("unknown revocation",run({...cand,revoked:null}),"HOLD_IDENTITY");
  check("certificate expired",run({...cand,expiry:100}),"HOLD_IDENTITY");
  check("private key unavailable",run({...cand,keyPossessed:false}),"HOLD_IDENTITY");
  check("active key",run({...cand,handle:"old"}),"HOLD_ACTIVE_KEY");
  check("policy changed",run({...cand,policy:"other"}),"HOLD_PROFILE");
  check("unknown inventory",run(cand,{...ctx,inventoryComplete:false}),"HOLD_INVENTORY");
  check("ipv4 overlap",run({...cand,addresses:[addr(4,8,15)]}),"HOLD_ADDRESS_CONFLICT");
  check("ipv6 overlap",run({...cand,addresses:[addr(6,99,110)]}),"HOLD_ADDRESS_CONFLICT");
  check("invalid interval",run({...cand,addresses:[addr(6,200,100)]}),"HOLD_ADDRESS_UNKNOWN");
  check("invalid family",run({...cand,addresses:[addr(5,20)]}),"HOLD_ADDRESS_UNKNOWN");
  check("ipv4 range overflow",run({...cand,addresses:[addr(4,2n**32n)]}),"HOLD_ADDRESS_UNKNOWN");
  check("unknown dns ownership",run(cand,{...ctx,dnsIsolated:false}),"HOLD_DNS");
  check("stale spare capacity",run(cand,{...ctx,capacity:{observed:80,until:100,free:5}}),"HOLD_CAPACITY");
  check("full capacity",run(cand,{...ctx,capacity:{...ctx.capacity,free:0}}),"HOLD_CAPACITY");
  check("replace remaining occupancy unknown",run(cand,ctx,"replace"),"HOLD_REMAINING_UNKNOWN");
  check("replace no assumed additional slot",run(cand,{...ctx,capacity:null,remaining:[]},"replace"),"REVIEW_ONLY");
  check("replace conflicts with another tunnel",run(cand,{...ctx,remaining:[addr(6,200)]},"replace"),"HOLD_ADDRESS_CONFLICT");
  check("scope missing",run(cand,{...ctx,approval:false}),"HOLD_SCOPE_RECOVERY");
  const journal={intentDurable:true,stage:"sent"},obs={inventoryComplete:true,revisionMatches:true,effect:"exact-one",owned:true,privateKeyAvailable:true};
  check("unknown journal",recovery(null,obs),"HOLD_NO_DURABLE_INTENT");
  check("pre-effect with absence",recovery({...journal,stage:"prepared"},{...obs,effect:"absent"}),"REVIEW_BEFORE_EFFECT");
  check("pre-effect unexpected match",recovery({...journal,stage:"prepared"},obs),"HOLD_RECONCILE");
  check("sent exact owned readback",recovery(journal,obs),"REVIEW_READBACK");
  check("ambiguous absence no retry",recovery({...journal,stage:"ambiguous"},{...obs,effect:"absent"}),"HOLD_RECONCILE");
  check("ambiguous duplicates",recovery(journal,{...obs,effect:"multiple"}),"HOLD_RECONCILE");
  check("foreign matching record",recovery(journal,{...obs,owned:false}),"HOLD_RECONCILE");
  check("lost local key",recovery(journal,{...obs,privateKeyAvailable:false}),"HOLD_RECONCILE");
  check("incomplete list",recovery(journal,{...obs,inventoryComplete:false}),"HOLD_RECONCILE");
  check("post-effect drift",recovery(journal,{...obs,revisionMatches:false}),"HOLD_RECONCILE");
  check("verified does not activate",recovery({...journal,stage:"verified"},obs),"REVIEW_NEXT_GATE");
  check("rollback requires readback",recovery({...journal,stage:"rollback-requested"},{...obs,effect:"absent",baselineRestored:false}),"HOLD_RECONCILE");
  check("rollback confirmed",recovery({...journal,stage:"rollback-requested"},{...obs,effect:"absent",baselineRestored:true}),"REVIEW_ROLLBACK_COMPLETE");
  return out;
}
console.log(JSON.stringify(experiment(),null,2));
