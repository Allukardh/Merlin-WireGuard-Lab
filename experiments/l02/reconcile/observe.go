package reconcile

import "errors"

// These ports are intentionally injected; the offline experiment never opens
// a network connection or executes wg. A failed slot read is unknown, not absent.
type ReadPublicKey func(slot string)(string,error)
type ReadInventory func()(Page,error)
type Page struct { HTTP, API int; Total *int; Records []Record }
type Observation struct { Rows int; ReportedTotal *int; Matches []Match; Completeness string }

func snapshot(read ReadPublicKey)([]Slot,int){
 slots:=make([]Slot,5);known:=0
 for i:=range slots{
  name:="wgc"+string(rune('1'+i));slots[i].Name=name
  key,e:=read(name);if e!=nil{continue};if _,e=PublicFingerprint(key);e!=nil{continue}
  slots[i].PublicKey=key;known++
 }
 return slots,known
}
// Observe accepts at most one inventory call. The caller must separately
// establish permission and supply a bounded, read-only implementation.
// Even unchanged before/after public keys do not establish atomicity.
func Observe(read ReadPublicKey, inventory ReadInventory, now int64)(Observation,error){
 var out Observation
 if read==nil||inventory==nil||now<=0{return out,errors.New("invalid observation ports or clock")}
 before,n:=snapshot(read);if n==0{return out,errors.New("no observable local public keys")}
 page,e:=inventory();if e!=nil||page.HTTP!=200||page.API!=1000{return out,errors.New("inventory not accepted; no retry")}
 if page.Records==nil||len(page.Records)>51||(page.Total!=nil&&(*page.Total<0||*page.Total<len(page.Records))){return out,errors.New("invalid inventory page")}
 matches,e:=Reconcile(before,page.Records,now);if e!=nil{return out,errors.New("invalid inventory evidence")}
 after,_:=snapshot(read);for i:=range before{if before[i]!=after[i]{return out,errors.New("local observation changed; discard matches")}}
 out.Rows=len(page.Records);if page.Total!=nil{v:=*page.Total;out.ReportedTotal=&v};out.Matches=matches;out.Completeness="unproven"
 return out,nil
}
