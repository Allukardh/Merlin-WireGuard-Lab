// L01 standalone offline experiment. No network, secrets, runtime integration or dependencies.
function experiment() {
  const rows = [
    ["BR#43","192.0.2.1",null,"9",24,24],
    ["BR#47","192.0.2.2","US","1",28,17],
    ["BR#12","192.0.2.3","US","3",28,25],
    ["BR#16","192.0.2.3","US","7",28,24],
    ["BR#130","192.0.2.4",null,"0",28,58],
    ["BR#134","192.0.2.4",null,"4",28,50],
    ["BR#138","192.0.2.4",null,"8",28,49],
    ["BR#161","192.0.2.5","US","1",12,18],
    ["BR#165","192.0.2.5","US","5",12,25],
    ["BR#169","192.0.2.5","US","9",12,18],
    ["BR#182","192.0.2.5","US","22",12,19],
    ["BR#186","192.0.2.5","US","26",12,25]
  ];
  // Names, flags and loads from SOURCE_EVIDENCE; addresses and IDs synthetic.
  const fixture = {LogicalServers:rows.map(([Name,EntryIP,HostCountry,Label,Features,Load],i)=>({
    ID:`logical-${i}`,Name,EntryCountry:"BR",ExitCountry:"BR",HostCountry,Tier:2,Features,Load,Status:1,
    Servers:[{ID:`peer-${i}`,EntryIP,Label,Status:1}]
  }))};
  const copy = x => JSON.parse(JSON.stringify(x));
  function normalize(doc) {
    if (!Array.isArray(doc?.LogicalServers)) throw Error("invalid catalog");
    const ids = new Set();
    const status = v => v === 1 || v === true ? "online" : v === 0 || v === false ? "offline" : "unknown";
    return doc.LogicalServers.map(l=>{
      if (typeof l.ID !== "string" || !l.ID || ids.has(l.ID)) throw Error("missing or duplicate logical ID");
      ids.add(l.ID);
      if (!Array.isArray(l.Servers)) throw Error("invalid peer list");
      const flags = Number.isSafeInteger(l.Features) && l.Features >= 0 ? BigInt(l.Features) : null;
      const capability = n => flags === null ? null : (flags & BigInt(n)) !== 0n;
      return {id:l.ID,name:l.Name,entry:l.EntryCountry,exit:l.ExitCountry,host:l.HostCountry ?? null,
        status:status(l.Status),load:Number.isFinite(l.Load)&&l.Load>=0&&l.Load<=100?l.Load:null,
        p2p:capability(4),streaming:capability(8),ipv6:capability(16),secureCore:capability(1),
        unknownBits:flags===null?null:String(flags & ~31n),
        peers:l.Servers.map(s=>({id:s.ID ?? null,ingress:s.EntryIP ?? null,
          label:s.Label===undefined||s.Label===null||s.Label===""?null:String(s.Label),status:status(s.Status)}))};
    });
  }
  const logicals=normalize(fixture);
  const direct=logicals.filter(x=>x.entry==="BR"&&x.exit==="BR"&&x.secureCore===false);
  const groups=xs=>new Set(xs.flatMap(x=>x.peers.map(p=>p.ingress).filter(Boolean)));
  const national=direct.filter(x=>x.host===null); // No alternate host announced, NOT proof of geography.
  const eligible=xs=>xs.filter(x=>x.p2p===true&&x.ipv6===true&&x.status==="online");
  const checks=[];
  function check(name,predicate){if(!predicate)throw Error(name);checks.push(`PASS ${name}`)}
  check("12 logicals / 5 ingress addresses",direct.length===12&&groups(direct).size===5);
  check("4 logicals / 2 ingress addresses without alternate host",national.length===4&&groups(national).size===2);
  check("national P2P+IPv6: 3 logicals / 1 ingress",eligible(national).length===3&&groups(eligible(national)).size===1);
  check("24=streaming+IPv6, not P2P",direct[0].streaming&&direct[0].ipv6&&!direct[0].p2p);
  check("12=P2P+streaming, not IPv6",direct[7].p2p&&direct[7].streaming&&!direct[7].ipv6);
  check("same ingress preserves three logical IDs and labels",new Set(direct.slice(4,7).map(x=>x.id)).size===3&&new Set(direct.slice(4,7).map(x=>x.peers[0].label)).size===3);
  const noStatus=copy(fixture); delete noStatus.LogicalServers[0].Status; delete noStatus.LogicalServers[0].Load; delete noStatus.LogicalServers[0].Servers[0].Status;
  const u=normalize(noStatus)[0];
  check("absent v2-like status/load not online or zero",u.status==="unknown"&&u.load===null&&u.peers[0].status==="unknown");
  const altered=copy(fixture); altered.LogicalServers[0].Servers[0].Label=0; delete altered.LogicalServers[1].Servers[0].Label; altered.LogicalServers[0].Features=56; delete altered.LogicalServers[1].Features;
  const a=normalize(altered);
  check("numeric zero label not missing",a[0].peers[0].label==="0"&&a[1].peers[0].label===null);
  check("unknown feature bits retained; missing features unknown",a[0].unknownBits==="32"&&a[1].p2p===null);
  const multi=copy(fixture); multi.LogicalServers[0].Servers.push({ID:"second-peer",EntryIP:"192.0.2.6",Label:"0",Status:0});
  check("multiple peers retained",normalize(multi)[0].peers.length===2&&normalize(multi)[0].peers[1].status==="offline");
  const dup=copy(fixture);dup.LogicalServers[1].ID=dup.LogicalServers[0].ID;
  let rejected=false;try{normalize(dup)}catch{rejected=true}
  check("duplicate logical ID rejected",rejected);
  return checks;
}
for (const result of experiment()) console.log(result);
