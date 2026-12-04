package main

import (
 "bytes"
 "errors"
 "strings"
 "testing"
 "merlin-wireguard-lab/reconcile"
)

func TestDiagnosticOutput(t *testing.T){
 for _,mode:=range []string{"usage","accepted","denied"}{t.Run(mode,func(t *testing.T){
  var b bytes.Buffer;calls:=0;args:=[]string{"--reconcile-once","/usr/sbin/wg"};want:=0
  if mode=="usage"{args=[]string{"--other"};want=2};if mode=="denied"{want=1}
  code:=run(args,&b,func(path string)(reconcile.Observation,reconcile.PageStatus,error){calls++;if path!="/usr/sbin/wg"{t.Fatal("path")};if mode=="denied"{return reconcile.Observation{},reconcile.PageStatus{HTTP:422,API:5003},errors.New("synthetic-private-error")};total:=24;return reconcile.Observation{Rows:6,ReportedTotal:&total,Completeness:"unproven",Matches:[]reconcile.Match{{Slot:"wgc1",State:"positive-match",Expiry:"not-expired",Refresh:"future",FeaturesPresent:true,Metadata:reconcile.Metadata{NetShield:"2",Accelerator:"on",ClientKeyShape:"base64-32"}}}},reconcile.PageStatus{HTTP:200,API:1000},nil})
  wantCalls:=1;if mode=="usage"{wantCalls=0};if code!=want||calls!=wantCalls{t.Fatal("exit or call count")}
  s:=b.String();if strings.Contains(s,"synthetic-private-error"){t.Fatal("raw error emitted")}
  switch mode{case "usage":if !strings.Contains(s,"Usage:"){t.Fatal("usage")};case "denied":if !strings.Contains(s,"HTTP=422 API=5003")||!strings.Contains(s,"STOP:")||strings.Contains(s,"Rows="){t.Fatal("denial output")};case "accepted":for _,v:=range []string{"HTTP=200 API=1000","Rows=6 ReportedTotal=24 Completeness=unproven","wgc1 State=positive-match","eligibility unproven","Recorded NetShield=2 Accelerator=on","ClientKeyShape=base64-32"}{if !strings.Contains(s,v){t.Fatal("missing status")}}}
 })}
}
