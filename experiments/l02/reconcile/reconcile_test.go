package reconcile

import (
 "encoding/base64"
 "testing"
)

const pk="AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
const pk2="AgIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
const expected="d3iPGgzqABomMdrl0F29BiAI1bMPULnim+sqeCIokARXPfybb/6xx4ahY0nnD5g2h2p0PDHAp6KnByeoUu7Dcg=="
func TestPublicFingerprint(t *testing.T){
 got,e:=PublicFingerprint(pk);if e!=nil||got!=expected{t.Fatal("reference mismatch")}
 for _,v:=range []string{"","x",pk+"\n",pk[:43],base64.StdEncoding.EncodeToString(make([]byte,32)),base64.StdEncoding.EncodeToString(make([]byte,31))}{if _,e:=PublicFingerprint(v);e==nil{t.Fatal("invalid accepted")}}
}
func TestReconcile(t *testing.T){
 a:=Slot{"wgc1",pk};b:=Slot{"wgc2",pk2};bad:=Slot{"wgc3",""};fp,_:=PublicFingerprint(pk);fp2,_:=PublicFingerprint(pk2)
 r:=Record{fp,"s1","persistent",200,150,true,Metadata{}};r2:=Record{fp2,"s2","persistent",100,90,false,Metadata{}};dup:=r;dup.Serial="s3";zero:=r;zero.Expiry=0;zero.Refresh=0
 cases:=[]struct{name string;slots []Slot;records []Record;states []string;fail bool}{
  {"positive",[]Slot{a},[]Record{r},[]string{"positive-match"},false},
  {"missing remote",[]Slot{a},nil,[]string{"not-observed"},false},
  {"missing local",[]Slot{bad},[]Record{r},[]string{"local-key-unknown"},false},
  {"duplicate remote",[]Slot{a},[]Record{r,dup},[]string{"remote-ambiguous"},false},
  {"shared local",[]Slot{a,{"wgc2",pk}},[]Record{r},[]string{"local-key-shared","local-key-shared"},false},
  {"two matches",[]Slot{a,b},[]Record{r,r2},[]string{"positive-match","positive-match"},false},
  {"repeat serial",[]Slot{a},[]Record{r,r},nil,true},
  {"wrong mode",[]Slot{a},[]Record{{fp,"s1","session",200,150,true,Metadata{}}},nil,true},
  {"bad fingerprint",[]Slot{a},[]Record{{"x","s1","persistent",200,150,true,Metadata{}}},nil,true},
  {"invalid slot",[]Slot{{"wgc6",pk}},[]Record{r},nil,true},
  {"duplicate slot",[]Slot{a,a},[]Record{r},nil,true},
  {"empty",nil,nil,nil,false},
  {"unknown dates",[]Slot{a},[]Record{zero},[]string{"positive-match"},false},
  {"over budget",[]Slot{a},make([]Record,52),nil,true},
 }
 for _,c:=range cases{t.Run(c.name,func(t *testing.T){got,e:=Reconcile(c.slots,c.records,100);if(e!=nil)!=c.fail{t.Fatal("error disposition")};if c.fail{return};if len(got)!=len(c.states){t.Fatal("length")};for i,s:=range c.states{if got[i].State!=s||got[i].Slot!=c.slots[i].Name{t.Fatal("state")}}})}
 m,e:=Reconcile([]Slot{a,b},[]Record{r,r2},100);if e!=nil||m[0].Expiry!="not-expired"||m[0].Refresh!="future"||!m[0].FeaturesPresent||m[1].Expiry!="expired"||m[1].Refresh!="due"||m[1].FeaturesPresent{t.Fatal("date or features classification")}
 m,e=Reconcile([]Slot{a},[]Record{zero},100);if e!=nil||m[0].Expiry!="unknown"||m[0].Refresh!="unknown"{t.Fatal("unknown dates")}
 if _,e:=Reconcile(nil,nil,0);e==nil{t.Fatal("invalid clock accepted")}
}
