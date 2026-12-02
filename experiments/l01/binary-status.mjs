// Standalone L01.3 research decoder; inputs are local public upstream test fixtures, no network.
function decode(catalog, statusID, bytes) {
  if(typeof catalog.StatusID!=="string"||!catalog.StatusID||catalog.StatusID!==statusID)throw Error("status reference mismatch");
  if(!(bytes instanceof Uint8Array)||bytes.length<4||bytes[0]!==1||bytes[1]!==0||bytes[2]!==0||bytes[3]!==0||(bytes.length-4)%6!==0)throw Error("invalid version/length");
  if(!Array.isArray(catalog.LogicalServers))throw Error("invalid catalog");
  const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),count=(bytes.length-4)/6;
  const names=new Set();
  return catalog.LogicalServers.map(s=>{
    if(typeof s.Name!=="string"||!s.Name||names.has(s.Name))throw Error("missing/duplicate fixture name");
    names.add(s.Name);
    const index=s.StatusReference?.Index;
    if(!Number.isInteger(index)||index<0||index>=count)return {name:s.Name,index:index??null,state:"unknown",reason:"invalid index"};
    const off=4+6*index,flags=view.getUint8(off),load=view.getUint8(off+1),partial=view.getFloat32(off+2,true);
    if(load>100||!Number.isFinite(partial)||partial<0||partial>1)return {name:s.Name,index,state:"unknown",reason:"invalid record"};
    if(flags&248)return {name:s.Name,index,state:"unknown",reason:"unrecognized flags",flags};
    return {name:s.Name,index,state:"decoded",flags,enabled:!!(flags&1),visible:!!(flags&2),autoconnectable:!!(flags&4),load,partial};
  });
}
function summarize(catalog,v1,rows,bytes){
  const m=new Map(v1.LogicalServers.map(x=>[x.Name,x]));
  const matched=rows.filter(r=>r.state==="decoded"&&m.has(r.name));
  return {bytes:bytes.length,records:(bytes.length-4)/6,logicals:rows.length,unknown:rows.filter(r=>r.state!=="decoded").length,indexMismatch:rows.filter((r,i)=>r.index!==i).length,distinctIndices:new Set(rows.map(r=>r.index)).size,matched:matched.length,loadMismatch:matched.filter(r=>r.load!==m.get(r.name).Load).length,enabledMismatch:matched.filter(r=>Number(r.enabled)!==m.get(r.name).Status).map(r=>({name:r.name,v1:m.get(r.name).Status,v2:r.enabled})),flags:rows.reduce((a,r)=>(a[r.flags]=(a[r.flags]||0)+1,a),{})};
}
function tests(){
 const cat={StatusID:"test",LogicalServers:[{Name:"A",StatusReference:{Index:2}},{Name:"B",StatusReference:{Index:0}}]};
 const data=new Uint8Array(22);data.set([1,0,0,0]);const dv=new DataView(data.buffer);
 for(const [i,flags,load,score] of [[0,3,0,0.25],[1,1,50,0.5],[2,7,99,0.75]]){const off=4+6*i;dv.setUint8(off,flags);dv.setUint8(off+1,load);dv.setFloat32(off+2,score,true)}
 const result=[];function check(n,p){if(!p)throw Error(n);result.push("PASS "+n)};function rejects(c,id,b){try{decode(c,id,b);return false}catch{return true}}
 const r=decode(cat,"test",data);check("shuffled and filtered catalog uses original reference",r[0].load===99&&r[1].load===0&&r.length===2);
 check("partial score is little-endian float32",r[0].partial===.75&&r[1].partial===.25);
 check("flags preserved separately",r[0].enabled&&r[0].visible&&r[0].autoconnectable&&r[1].enabled&&r[1].visible&&!r[1].autoconnectable);
 check("wrong status ID rejected",rejects(cat,"other",data));
 check("short header and truncated record rejected",rejects(cat,"test",data.slice(0,3))&&rejects(cat,"test",data.slice(0,-1)));
 const bad=data.slice();bad[0]=2;check("unknown binary version rejected",rejects(cat,"test",bad));
 check("out-of-range index is unknown",decode({...cat,LogicalServers:[{Name:"C",StatusReference:{Index:9}}]},"test",data)[0].state==="unknown");
 check("missing index is unknown",decode({...cat,LogicalServers:[{Name:"C"}]},"test",data)[0].state==="unknown");
 const badload=data.slice();badload[17]=101;check("invalid load never becomes zero",decode(cat,"test",badload)[0].state==="unknown");
 const nan=data.slice();new DataView(nan.buffer).setFloat32(18,NaN,true);check("NaN rejected conservatively",decode(cat,"test",nan)[0].state==="unknown");
 const badscore=data.slice();new DataView(badscore.buffer).setFloat32(18,1.25,true);check("score outside range unknown",decode(cat,"test",badscore)[0].state==="unknown");
 const badflag=data.slice();badflag[16]=135;check("unrecognized flags held unknown",decode(cat,"test",badflag)[0].state==="unknown");
 check("duplicate fixture names rejected",rejects({...cat,LogicalServers:[cat.LogicalServers[0],cat.LogicalServers[0]]},"test",data));
 check("shared index not mistaken for duplicate logical",decode({...cat,LogicalServers:[cat.LogicalServers[0],{Name:"C",StatusReference:{Index:2}}]},"test",data).every(x=>x.load===99));
 return result;
}
import {readFileSync} from 'node:fs';
for(const x of tests()) console.log(x);
const args=process.argv.slice(2);
if(args.length){if(args.length!==4)throw Error('usage: node binary-status.mjs v2.json status-id status.bin v1.json');const [a,id,b,c]=args;const catalog=JSON.parse(readFileSync(a,'utf8')),v1=JSON.parse(readFileSync(c,'utf8')),bytes=readFileSync(b);console.log(JSON.stringify(summarize(catalog,v1,decode(catalog,id,bytes),bytes),null,2));}
