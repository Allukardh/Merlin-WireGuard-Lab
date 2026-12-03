// Offline L02 transaction admission fixture. No credentials or actual operations.
function experiment() {
  const baseline={slot:"WGC2",logical:"BR#134",ingress:"B",label:"4",key:"key-a",address:"10.2.0.2/32",dns:"10.2.0.1",policy:"gaming-v1",revision:7};
  const candidate={logical:"BR#43",ingress:"A",label:"9",key:"key-b",address:"10.3.0.2/32",dns:"10.3.0.1",policy:"gaming-v1",verified:true,expiry:300,revoked:false};
  const ctx={now:100,revision:7,activeKeys:["key-a"],activeAddresses:["10.2.0.2/32"],capacityKnown:true,freeSlots:1,canaryApproved:true,rollbackVerified:true,guardVerified:true};
  function admit(base,c,x,mode) {
    if(!["aux","replace"].includes(mode))return "UNKNOWN_MODE";
    if(!x.canaryApproved)return "NO_APPROVAL";
    if(x.revision!==base.revision)return "DRIFT";
    if(!x.rollbackVerified||!x.guardVerified)return "NO_RECOVERY";
    if(!c.verified||c.revoked!==false||!Number.isFinite(c.expiry)||c.expiry<=x.now)return "IDENTITY_UNVERIFIED";
    if(c.policy!==base.policy)return "POLICY_MISMATCH";
    if(c.logical===base.logical)return "SAME_LOGICAL";
    if(c.ingress===base.ingress&&c.label===base.label)return "AMBIGUOUS_PEER";
    if(x.activeKeys.includes(c.key))return "ACTIVE_KEY";
    if(mode==="aux"){
      if(!x.capacityKnown||!Number.isInteger(x.freeSlots)||x.freeSlots<1)return "CAPACITY_UNKNOWN_OR_FULL";
      if(x.activeAddresses.includes(c.address))return "ADDRESS_COLLISION";
    }
    return "ELIGIBLE_FOR_PHYSICAL_REVIEW";
  }
  const out=[]; function check(name,got,want){if(got!==want)throw Error(name+": "+got);out.push("PASS "+name)}
  const run=(c=candidate,x=ctx,m="aux")=>admit(baseline,c,x,m);
  check("distinct ingress candidate",run(),"ELIGIBLE_FOR_PHYSICAL_REVIEW");
  check("same ingress different label still candidate",run({...candidate,logical:"BR#130",ingress:"B",label:"0"}),"ELIGIBLE_FOR_PHYSICAL_REVIEW");
  check("same ingress same label ambiguous",run({...candidate,ingress:"B",label:"4"}),"AMBIGUOUS_PEER");
  check("no unnecessary same logical switch",run({...candidate,logical:baseline.logical}),"SAME_LOGICAL");
  check("no operator approval",run(candidate,{...ctx,canaryApproved:false}),"NO_APPROVAL");
  check("baseline revision drift",run(candidate,{...ctx,revision:8}),"DRIFT");
  check("rollback not verified",run(candidate,{...ctx,rollbackVerified:false}),"NO_RECOVERY");
  check("guard not verified",run(candidate,{...ctx,guardVerified:false}),"NO_RECOVERY");
  check("unknown certificate expiry",run({...candidate,expiry:null}),"IDENTITY_UNVERIFIED");
  check("expired certificate",run({...candidate,expiry:100}),"IDENTITY_UNVERIFIED");
  check("unknown revocation",run({...candidate,revoked:null}),"IDENTITY_UNVERIFIED");
  check("unverified identity",run({...candidate,verified:false}),"IDENTITY_UNVERIFIED");
  check("policy mismatch",run({...candidate,policy:"p2p-v1"}),"POLICY_MISMATCH");
  check("active key reuse rejected",run({...candidate,key:"key-a"}),"ACTIVE_KEY");
  check("aux address conflict",run({...candidate,address:baseline.address}),"ADDRESS_COLLISION");
  check("aux capacity unknown",run(candidate,{...ctx,capacityKnown:false}),"CAPACITY_UNKNOWN_OR_FULL");
  check("aux capacity exhausted",run(candidate,{...ctx,freeSlots:0}),"CAPACITY_UNKNOWN_OR_FULL");
  check("replace does not claim extra concurrent slot",run(candidate,{...ctx,capacityKnown:false},"replace"),"ELIGIBLE_FOR_PHYSICAL_REVIEW");
  check("unsupported mode",run(candidate,ctx,"invented"),"UNKNOWN_MODE");
  return out;
}
console.log(JSON.stringify(experiment(),null,2));
