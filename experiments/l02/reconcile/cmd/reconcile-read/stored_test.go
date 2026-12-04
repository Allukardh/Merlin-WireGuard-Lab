package main

import (
 "bytes"
 "errors"
 "strings"
 "testing"
 "merlin-wireguard-lab/reconcile"
)

func TestStoredCLI(t *testing.T){
 const key="AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
 for _,c:=range []struct{name,input string;args []string;want,calls int}{
  {"usage",key,[]string{"--stored-once","extra"},2,0},{"bad key","invalid",[]string{"--stored-once"},2,0},{"positive",key+"\n",[]string{"--stored-once"},0,1},{"denied",key,[]string{"--stored-once"},1,1},
 }{t.Run(c.name,func(t *testing.T){var b bytes.Buffer;calls:=0;code:=runStored(c.args,strings.NewReader(c.input),&b,func(v string)(reconcile.Observation,reconcile.PageStatus,error){calls++;if v!=key{t.Fatal("key mismatch")};if c.name=="denied"{return reconcile.Observation{},reconcile.PageStatus{HTTP:422,API:5003},errors.New("hidden-error")};return reconcile.Observation{Rows:1,Completeness:"unproven",Matches:[]reconcile.Match{{Slot:"stored",State:"positive-match"}}},reconcile.PageStatus{HTTP:200,API:1000},nil});s:=b.String();if code!=c.want||calls!=c.calls||strings.Contains(s,key)||strings.Contains(s,"hidden-error"){t.Fatal("CLI disposition")};if c.name=="positive"&&!strings.Contains(s,`"Slot":"stored"`){t.Fatal("missing report")};if c.name=="denied"&&(!strings.Contains(s,"HTTP=422 API=5003")||!strings.Contains(s,"STOP:")){t.Fatal("missing stop")}})}
}
