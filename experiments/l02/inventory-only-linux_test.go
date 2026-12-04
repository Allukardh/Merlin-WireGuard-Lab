package main

import (
 "fmt"
 "io"
 "net/http"
 "strings"
 "testing"
)

type scopedTransport struct { t *testing.T; calls int; status int; body string }
func(f *scopedTransport)RoundTrip(r *http.Request)(*http.Response,error){
 f.calls++
 if f.calls!=1 || r.Method!="GET" || r.URL.Scheme!="https" || r.URL.Host!="mail.proton.me" || r.URL.Path!="/api/vpn/v1/certificate/all" || r.URL.Query().Get("Mode")!="persistent" || r.URL.Query().Get("Limit")!="51" || r.Header.Get("x-pm-appversion")!="Other_0.1.0" || r.Header.Get("x-pm-uid")!="fixture" || r.Header.Get("Authorization")!="Bearer synthetic" {f.t.Error("outside one-read scope");return nil,fmt.Errorf("scope")}
 return &http.Response{StatusCode:f.status,Body:io.NopCloser(strings.NewReader(f.body)),Header:make(http.Header)},nil
}
func TestInventoryOnly(t *testing.T){
 six:=6; more:=52
 cases:=[]struct{name string;status int;body string;fail bool}{
  {"six synthetic records",200,page(6,0,&six),false},
  {"provider rejects version",422,`{"Code":5003}`,true},
  {"expired session",401,`{"Code":401}`,true},
  {"explicit denial",403,`{"Code":2011}`,true},
  {"limit one page",200,page(51,0,&more),true},
  {"missing list",200,`{"Code":1000}`,true},
 }
 for _,x:=range cases{t.Run(x.name,func(t *testing.T){f:=&scopedTransport{t:t,status:x.status,body:x.body};c:=&http.Client{Transport:f};err:=run(c,session{UID:"fixture",AccessToken:"synthetic"},100);if (err!=nil)!=x.fail || f.calls!=1{t.Fatalf("result=%v requests=%d",err,f.calls)}})}
}
func TestClientConfigNotAllowed(t *testing.T){
 f:=&scopedTransport{t:t};c:=&http.Client{Transport:f};if _,e:=get(c,session{},"/vpn/v2/clientconfig",nil);e==nil || f.calls!=0{t.Fatal("out-of-scope request")}
}

func TestObservedPage(t *testing.T){
 six:=6; more:=52; low:=5
 cases:=[]struct{name string;body string;rows int;total *int;end string;fail bool}{
  {"short mismatch",page(6,0,&more),6,&more,"short-page-total-disagrees",true},
  {"empty mismatch",page(0,0,&six),0,&six,"short-page-total-disagrees",true},
  {"full page budget",page(51,0,&more),51,&more,"page-budget",true},
  {"matching total",page(6,0,&six),6,&six,"reported-total",false},
  {"no total",page(6,0,nil),6,nil,"short-page",false},
  {"total below rows",page(6,0,&low),0,&low,"",true},
 }
 for _,x:=range cases{t.Run(x.name,func(t *testing.T){f:=&scopedTransport{t:t,status:200,body:x.body};a,e:=inventoryBounded(&http.Client{Transport:f},session{UID:"fixture",AccessToken:"synthetic"},100,1);if (e!=nil)!=x.fail||f.calls!=1||a.Rows!=x.rows||a.Distinct!=x.rows||a.End!=x.end||(a.ReportedTotal==nil)!=(x.total==nil)||(x.total!=nil&&*a.ReportedTotal!=*x.total){t.Fatalf("unexpected aggregate %+v error=%v",a,e)}})}
}
