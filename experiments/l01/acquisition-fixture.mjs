// Synthetic L01.2 research contract; no network, secrets or runtime integration.
function experiment() {
  // Synthetic timestamps (seconds), IDs and payloads. Not production TTL or API schema.
  const scope={source:"official-client",tier:2,location:"test-zone",filter:"direct-BR"};
  const baseline={scope,version:2,revision:"catalog-A",statusRef:"status-A",inventoryAt:1000,rows:[{id:"A"},{id:"B"}]};
  const sameScope=(a,b)=>["source","tier","location","filter"].every(k=>a?.[k]!==undefined&&a[k]===b?.[k]);
  function attach(c,s) {
    if (!sameScope(c.scope,s.scope)||s.version!==c.version||s.revision!==c.revision||s.statusRef!==c.statusRef) throw Error("wrong scope/revision");
    if (!Number.isFinite(s.observedAt)||s.observedAt<c.inventoryAt) throw Error("invalid status time");
    const m=new Map(s.rows.map(r=>[r.id,r]));
    if(m.size!==s.rows.length||m.size!==c.rows.length||c.rows.some(r=>!m.has(r.id))) throw Error("incomplete or duplicate status");
    if(s.rows.some(r=>typeof r.enabled!=="boolean"||typeof r.visible!=="boolean"||!Number.isFinite(r.load)||r.load<0||r.load>100))throw Error("invalid status");
    return {...c,statusAt:s.observedAt,rows:c.rows.map(r=>({...r,online:m.get(r.id).enabled&&m.get(r.id).visible,load:m.get(r.id).load}))};
  }
  function state(c,now,limits) {
    const fresh=t=>Number.isFinite(t)&&now>=t;
    return {inventory:fresh(c.inventoryAt)&&now-c.inventoryAt<=limits.inventory,status:fresh(c.statusAt)&&now-c.statusAt<=limits.status};
  }
  function replace(old,next) {
    if(!sameScope(old.scope,next.scope)||next.complete!==true||!next.rows.length||next.inventoryAt<old.inventoryAt)return old;
    return next;
  }
  const s={scope,version:2,revision:"catalog-A",statusRef:"status-A",observedAt:1100,rows:[{id:"B",enabled:true,visible:false,load:20},{id:"A",enabled:true,visible:true,load:0}]};
  const joined=attach(baseline,s),limits={inventory:1000,status:100};
  const result=[];
  function check(name,p){if(!p)throw Error(name);result.push("PASS "+name)}
  function rejects(x){try{attach(baseline,x);return false}catch{return true}}
  check("status joins by exact logical ID, not position",joined.rows[0].online&&joined.rows[0].load===0&&!joined.rows[1].online);
  check("zero load is valid; hidden is not eligible",joined.rows[0].load===0&&!joined.rows[1].online);
  check("different catalog revision rejected",rejects({...s,revision:"catalog-B"}));
  check("different status reference rejected",rejects({...s,statusRef:"status-B"}));
  check("different tier or filter rejected",rejects({...s,scope:{...scope,tier:0}})&&rejects({...s,scope:{...scope,filter:"all"}}));
  check("missing or duplicate status rejected",rejects({...s,rows:[s.rows[0]]})&&rejects({...s,rows:[s.rows[0],s.rows[0]]}));
  check("same count but different logical rejected",rejects({...s,rows:[s.rows[0],{...s.rows[1],id:"C"}]}));
  check("invalid or absent load/status rejected",rejects({...s,rows:[s.rows[0],{...s.rows[1],load:null}]}));
  check("status can expire while inventory remains fresh",state(joined,1201,limits).inventory&&!state(joined,1201,limits).status);
  check("cached score recalculation does not refresh status time",!state({...joined,recomputedAt:1201},1201,limits).status);
  check("future or unknown timestamp does not count as fresh",!state({...joined,statusAt:1300},1201,limits).status&&!state(baseline,1100,limits).status);
  check("partial, empty, old or wrong-scope list cannot replace cache",replace(baseline,{...baseline,complete:false,rows:[{id:"A"}]})===baseline&&replace(baseline,{...baseline,complete:true,rows:[]})===baseline&&replace(baseline,{...baseline,complete:true,inventoryAt:999})===baseline&&replace(baseline,{...baseline,complete:true,scope:{...scope,location:"different"}})===baseline);
  check("explicit complete same-scope snapshot may replace inventory",replace(baseline,{...baseline,complete:true,inventoryAt:1200,rows:[{id:"A"}]}).rows.length===1);
  return result;
}
for(const result of experiment()) console.log(result);
