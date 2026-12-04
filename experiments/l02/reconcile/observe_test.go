package reconcile

import (
 "errors"
 "testing"
)

func TestObserve(t *testing.T){
 fp,_:=PublicFingerprint(pk);r:=Record{fp,"s1","persistent",200,150,true,Metadata{}};total:=24;low:=0
 cases:=[]struct{name string;page Page;first,second string;readErr,inventoryErr bool;wantCalls,wantReads int;fail bool}{
  {"accepted partial",Page{200,1000,&total,[]Record{r}},pk,pk,false,false,1,10,false},
  {"denied",Page{422,5003,nil,nil},pk,pk,false,false,1,5,true},
  {"transport error",Page{},pk,pk,false,true,1,5,true},
  {"no keys",Page{},"","",true,false,0,5,true},
  {"key changed",Page{200,1000,&total,[]Record{r}},pk,pk2,false,false,1,10,true},
  {"key disappeared",Page{200,1000,&total,[]Record{r}},pk,"",false,false,1,10,true},
  {"missing records",Page{200,1000,nil,nil},pk,pk,false,false,1,5,true},
  {"total too small",Page{200,1000,&low,[]Record{r}},pk,pk,false,false,1,5,true},
  {"empty observed",Page{200,1000,nil,[]Record{}},pk,pk,false,false,1,10,false},
  {"invalid record",Page{200,1000,nil,[]Record{{"bad","s1","persistent",200,150,true,Metadata{}}}},pk,pk,false,false,1,5,true},
  {"oversized page",Page{200,1000,nil,make([]Record,52)},pk,pk,false,false,1,5,true},
 }
 for _,c:=range cases{t.Run(c.name,func(t *testing.T){
  reads,calls:=0,0
  out,e:=Observe(func(slot string)(string,error){reads++;if slot!="wgc1"||c.readErr{return "",errors.New("synthetic unavailable")};if reads<=5{return c.first,nil};return c.second,nil},func()(Page,error){calls++;if c.inventoryErr{return Page{},errors.New("synthetic transport failure")};return c.page,nil},100)
  if (e!=nil)!=c.fail||reads!=c.wantReads||calls!=c.wantCalls{t.Fatalf("unexpected disposition: reads=%d calls=%d err=%v",reads,calls,e)}
  if c.fail{if len(out.Matches)!=0{t.Fatal("failed observation emitted matches")};return}
  if len(out.Matches)!=5||out.Completeness!="unproven"||out.Rows!=len(c.page.Records){t.Fatal("incorrect evidence summary")}
  expectedState:="positive-match";if out.Rows==0{expectedState="not-observed"};if out.Matches[0].State!=expectedState||out.Matches[1].State!="local-key-unknown"{t.Fatal("incorrect state")}
  if c.page.Total!=nil&&(out.ReportedTotal==nil||*out.ReportedTotal!=*c.page.Total||out.ReportedTotal==c.page.Total){t.Fatal("total not independently retained")}
 })}
 if _,e:=Observe(nil,nil,100);e==nil{t.Fatal("invalid ports accepted")}
}
