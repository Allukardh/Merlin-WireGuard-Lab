// Offline cache lifecycle decision fixture. No network, credentials or effects.
function experiment(){
 const desired={logical:"L1",peer:"P1",label:"0",policy:"profile-v1",platform:"router"};
 const id={...desired,handle:"fixture-a",keyPresent:true,owned:true,verified:true,expiry:500,revoked:false,active:false,rollback:false};
 const ctx={now:100,catalogue:"present",catalogueFresh:true,eligible:true,demand:true,remote:"exact",remoteFresh:true,provider:"available",intent:"none",capacity:"verified",renewalNeeded:false,renewalSupported:false,mutationScope:false};
 const matches=(a,b)=>["logical","peer","label","policy","platform"].every(k=>typeof a[k]==="string"&&a[k]!==""&&a[k]===b[k]);
 function decide(wanted,records,x){
  if(!x.demand)return "NO_DEMAND";
  if(!x.catalogueFresh||x.catalogue!=="present")return "HOLD_CATALOGUE";
  if(!x.eligible)return "NOT_ELIGIBLE";
  if(x.intent!=="none")return "HOLD_INFLIGHT_OR_AMBIGUOUS";
  const exact=records.filter(r=>matches(r,wanted));
  if(exact.length>1)return "HOLD_DUPLICATE";
  if(!x.remoteFresh||!["exact","absent-confirmed"].includes(x.remote))return "HOLD_RECONCILE";
  if(exact.length===1){
   const r=exact[0];
   if(!r.owned||!r.verified||!r.keyPresent||r.revoked!==false||!Number.isFinite(r.expiry)||x.remote!=="exact")return "HOLD_IDENTITY";
   if(r.active||r.rollback)return "HOLD_PINNED";
   if(r.expiry>x.now&&!x.renewalNeeded)return "REUSE_LOCAL";
   if(!x.renewalSupported)return "HOLD_RENEWAL_UNKNOWN";
   if(x.provider!=="available"||!x.mutationScope)return "RENEWAL_REVIEW_ONLY";
   return "RENEWAL_CANDIDATE_ONLY";
  }
  if(x.remote!=="absent-confirmed")return "HOLD_UNLINKED_REMOTE";
  if(x.capacity!=="verified")return "HOLD_CAPACITY";
  if(x.provider!=="available"||!x.mutationScope)return "PROVISION_REVIEW_ONLY";
  return "PROVISION_CANDIDATE_ONLY";
 }
 function retain(r,x){if(r.active||r.rollback)return "PIN";if(!r.owned||!x.remoteFresh||x.catalogue!=="present")return "HOLD";return "RETENTION_REVIEW_ONLY"}
 const out=[];const check=(n,g,w)=>{if(g!==w)throw Error(n+": "+g+" != "+w);out.push("PASS "+n)};
 const run=(rs=[id],x=ctx,w=desired)=>decide(w,rs,x);
 check("compatible cache hit",run(),"REUSE_LOCAL");
 check("same demand repeated",run(),"REUSE_LOCAL");
 check("restart reconstructed record",run(JSON.parse(JSON.stringify([id]))),"REUSE_LOCAL");
 check("load change does not create",run([id],{...ctx,load:95}),"REUSE_LOCAL");
 check("no actual demand",run([],{...ctx,demand:false}),"NO_DEMAND");
 check("new logical not demand",run([],{...ctx,demand:false},{...desired,logical:"L2"}),"NO_DEMAND");
 check("missing truncated catalogue",run([id],{...ctx,catalogue:"absent-unknown"}),"HOLD_CATALOGUE");
 check("stale catalogue",run([id],{...ctx,catalogueFresh:false}),"HOLD_CATALOGUE");
 check("ineligible profile",run([id],{...ctx,eligible:false}),"NOT_ELIGIBLE");
 check("unknown remote state",run([id],{...ctx,remote:"unknown"}),"HOLD_RECONCILE");
 check("stale remote state",run([id],{...ctx,remoteFresh:false}),"HOLD_RECONCILE");
 check("missing private key",run([{...id,keyPresent:false}]),"HOLD_IDENTITY");
 check("foreign identity",run([{...id,owned:false}]),"HOLD_IDENTITY");
 check("unknown revocation",run([{...id,revoked:null}]),"HOLD_IDENTITY");
 check("absent remote with local record",run([id],{...ctx,remote:"absent-confirmed"}),"HOLD_IDENTITY");
 check("duplicate local matches",run([id,{...id,handle:"fixture-b"}]),"HOLD_DUPLICATE");
 check("label changed",run([id],ctx,{...desired,label:"4"}),"HOLD_UNLINKED_REMOTE");
 check("profile changed",run([id],ctx,{...desired,policy:"profile-v2"}),"HOLD_UNLINKED_REMOTE");
 check("peer changed",run([id],ctx,{...desired,peer:"P2"}),"HOLD_UNLINKED_REMOTE");
 check("active identity not borrowed",run([{...id,active:true}]),"HOLD_PINNED");
 check("rollback identity not borrowed",run([{...id,rollback:true}]),"HOLD_PINNED");
 check("renewal not demonstrated",run([{...id,expiry:99}]),"HOLD_RENEWAL_UNKNOWN");
 check("renewal not authorized",run([id],{...ctx,renewalNeeded:true,renewalSupported:true}),"RENEWAL_REVIEW_ONLY");
 check("renewal scoped still candidate",run([id],{...ctx,renewalNeeded:true,renewalSupported:true,mutationScope:true}),"RENEWAL_CANDIDATE_ONLY");
 check("missing record but remote exists",run([]),"HOLD_UNLINKED_REMOTE");
 check("true miss review only",run([],{...ctx,remote:"absent-confirmed"}),"PROVISION_REVIEW_ONLY");
 check("true miss unknown capacity",run([],{...ctx,remote:"absent-confirmed",capacity:"unknown"}),"HOLD_CAPACITY");
 check("true miss approved scope candidate",run([],{...ctx,remote:"absent-confirmed",mutationScope:true}),"PROVISION_CANDIDATE_ONLY");
 check("provider denial no issuance",run([],{...ctx,remote:"absent-confirmed",mutationScope:true,provider:"denied"}),"PROVISION_REVIEW_ONLY");
 check("provider outage cache read only",run([id],{...ctx,provider:"unavailable"}),"REUSE_LOCAL");
 check("parallel demand observes intent",run([],{...ctx,remote:"absent-confirmed",intent:"inflight"}),"HOLD_INFLIGHT_OR_AMBIGUOUS");
 check("ambiguous response no replay",run([],{...ctx,remote:"absent-confirmed",intent:"ambiguous"}),"HOLD_INFLIGHT_OR_AMBIGUOUS");
 check("active pin",retain({...id,active:true},ctx),"PIN");
 check("rollback pin",retain({...id,rollback:true},ctx),"PIN");
 check("catalogue disappearance no deletion",retain(id,{...ctx,catalogue:"absent-unknown"}),"HOLD");
 check("foreign record no deletion",retain({...id,owned:false},ctx),"HOLD");
 check("ordinary retention only review",retain(id,ctx),"RETENTION_REVIEW_ONLY");
 return out;
}
console.log(JSON.stringify(experiment(),null,2));
