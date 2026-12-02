// Pure offline state model, no auth, credential storage, network, or real retry policy.
function transition(state,event){
 const s={...state,requests:state.requests||0};const keep=(phase,reason)=>({...s,phase,reason});
 if(event==="catalog-ok"&&s.phase==="ready")return {...s,inventory:"usable",requests:s.requests+1,reason:"refresh-success"};
 if(event==="catalog-network-error"&&s.phase==="ready")return {...s,inventory:s.inventory==="usable"?"stale":s.inventory,requests:s.requests+1,phase:"degraded",reason:"network-failure"};
 if(event==="session-expired"&&s.phase==="ready")return keep("refresh-required","session-expiry");
 if(event==="refresh-ok"&&s.phase==="refresh-required")return keep("ready","session-restored");
 if(event==="refresh-denied"&&s.phase==="refresh-required")return keep("operator-required","reauthentication");
 if(event==="mfa-required")return keep("operator-required","mfa");
 if(event==="access-denied"||event==="rate-limited")return keep("held",event);
 if(event==="storage-unavailable")return keep("held",event);
 if(event==="storage-corrupt")return keep("operator-required",event);
 if(event==="catalog-invalid"&&s.phase==="ready")return {...s,inventory:s.inventory==="usable"?"stale":s.inventory,requests:s.requests+1,phase:"degraded",reason:"invalid-catalog"};
 return s;
}
function tests(){
 const ready={phase:"ready",inventory:"usable",requests:0},out=[];function ck(n,v){if(!v)throw Error(n);out.push("PASS "+n)};
 ck("normal catalog update",transition(ready,"catalog-ok").requests===1);
 const e=transition(ready,"session-expired");ck("expiry does not trigger catalogue request",e.phase==="refresh-required"&&e.requests===0);
 ck("successful refresh resumes normal operation",transition(e,"refresh-ok").phase==="ready");
 ck("refresh denied requires operator",transition(e,"refresh-denied").phase==="operator-required");
 ck("MFA requires interaction",transition(ready,"mfa-required").phase==="operator-required");
 ck("access denial stops automatic queries",transition(transition(ready,"access-denied"),"catalog-ok").requests===0);
 ck("rate limit holds automatic queries",transition(transition(ready,"rate-limited"),"catalog-ok").phase==="held");
 ck("storage loss does not initiate authentication",transition(ready,"storage-unavailable").phase==="held");
 ck("corrupt storage requires explicit intervention",transition(ready,"storage-corrupt").phase==="operator-required");
 ck("network failure preserves last catalogue as stale",transition(ready,"catalog-network-error").inventory==="stale");
 ck("invalid response cannot replace usable catalogue",transition(ready,"catalog-invalid").inventory==="stale");
 ck("no catalogue does not become usable after failure",transition({...ready,inventory:"none"},"catalog-network-error").inventory==="none");
 ck("refresh success cannot unlock denied state",transition(transition(ready,"access-denied"),"refresh-ok").phase==="held");
 return out;
}
console.log(tests().join('\n'));
