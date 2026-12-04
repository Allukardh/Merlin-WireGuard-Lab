package reconcile

import (
 "errors"
 "io"
 "strings"
)

// ReadStoredPublic accepts one canonical public key, optionally followed by LF.
// The operator must supply derived public material, never a .conf/private key.
func ReadStoredPublic(r io.Reader)(string,error){
 if r==nil{return "",errors.New("public input missing")}
 b,e:=io.ReadAll(io.LimitReader(r,129));if e!=nil||len(b)>128{return "",errors.New("public input invalid")}
 s:=strings.TrimSuffix(string(b),"\n");if _,e:=PublicFingerprint(s);e!=nil{return "",errors.New("public input invalid")};return s,nil
}

// ObserveStored compares a supplied public identity with one observed page.
// No slot read or activation. The internal single-slot alias only reuses the
// existing validated reconciliation logic; it is never returned as a WGC.
func ObserveStored(key string, inventory ReadInventory, now int64)(Observation,error){
 var out Observation
 if _,e:=PublicFingerprint(key);e!=nil||inventory==nil||now<=0{return out,errors.New("invalid observation input")}
 p,e:=inventory();if e!=nil||p.HTTP!=200||p.API!=1000{return out,errors.New("inventory not accepted; no retry")}
 if p.Records==nil||len(p.Records)>51||(p.Total!=nil&&(*p.Total<0||*p.Total<len(p.Records))){return out,errors.New("invalid inventory page")}
 m,e:=Reconcile([]Slot{{"wgc1",key}},p.Records,now);if e!=nil{return out,errors.New("invalid inventory evidence")};m[0].Slot="stored"
 out=Observation{Rows:len(p.Records),Matches:m,Completeness:"unproven"};if p.Total!=nil{v:=*p.Total;out.ReportedTotal=&v};return out,nil
}
