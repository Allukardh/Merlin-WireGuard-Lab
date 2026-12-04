package reconcile

import (
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "strings"
 "testing"
 "time"
)

// Real local subprocesses only; no wg, no shell in the production reader.
func TestBoundedSubprocess(t *testing.T){
 cases:=[]struct{name,script,want string;fail bool}{
  {"stdout only","printf fixture; printf hidden >&2","fixture",false},
  {"output overflow","printf '%0130d' 0","",true},
  {"nonzero exit","printf hidden; exit 7","",true},
  {"deadline","exec /bin/sleep 10","",true},
 }
 for _,x:=range cases{t.Run(x.name,func(t *testing.T){start:=time.Now();got,e:=boundedCommand("/bin/sh","-c",x.script);elapsed:=time.Since(start);if (e!=nil)!=x.fail||got!=x.want{t.Fatal("subprocess disposition")};if x.name=="deadline"&&(elapsed<time.Second||elapsed>5*time.Second){t.Fatalf("deadline duration %s",elapsed)}})}
}
func TestRedirectPolicy(t *testing.T){
 calls:=0
 c:=inventoryClient(fixtureTransport(func(r *http.Request)(*http.Response,error){calls++;if calls!=1||r.URL.String()!=inventoryURL{t.Fatal("redirect followed")};return &http.Response{StatusCode:302,Header:http.Header{"Location":[]string{"https://example.invalid/forbidden"}},Body:io.NopCloser(strings.NewReader(`{"Code":1000}`))},nil}))
 p,e:=fetchPage(c,session{"fixture","synthetic"});if e==nil||calls!=1||p.HTTP!=302||c.Timeout!=45*time.Second{t.Fatal("redirect policy failed")}
}
func TestComposedObservation(t *testing.T){
 fp,_:=PublicFingerprint(pk);body,_:=json.Marshal(map[string]any{"Code":1000,"Total":24,"Certificates":[]any{map[string]any{"ClientKeyFingerprint":fp,"SerialNumber":"synthetic-serial","Mode":"persistent","ExpirationTime":200,"RefreshTime":150,"ClientKey":pk,"Features":map[string]any{"SplitTCP":true,"NetShieldLevel":2,"Bouncing":"0","peerName":"synthetic-hidden-name"},"Certificate":"synthetic-certificate"}}})
 for _,mode:=range []string{"stable","changed","denied","unavailable"}{t.Run(mode,func(t *testing.T){
  reads,calls:=0,0
  read,e:=publicReader("/usr/sbin/wg",func(path string,args ...string)(string,error){reads++;if args[1]!="wgc1"||mode=="unavailable"{return "",errors.New("synthetic unavailable")};if mode=="changed"&&reads>5{return pk2+"\n",nil};return pk+"\n",nil});if e!=nil{t.Fatal(e)}
  c:=inventoryClient(fixtureTransport(func(r *http.Request)(*http.Response,error){calls++;if r.Method!="GET"||r.URL.String()!=inventoryURL||r.Header.Get("x-pm-appversion")!="Other_0.1.0"{t.Fatal("scope mismatch")};status,data:=200,string(body);if mode=="denied"{status,data=422,`{"Code":5003}`};return &http.Response{StatusCode:status,Header:make(http.Header),Body:io.NopCloser(strings.NewReader(data))},nil}))
  out,e:=Observe(read,func()(Page,error){return fetchPage(c,session{"fixture","synthetic"})},100)
  wantCalls:=1;if mode=="unavailable"{wantCalls=0};if calls!=wantCalls||(e!=nil)!=(mode!="stable"){t.Fatal("composed disposition")}
  wantReads:=5;if mode=="stable"||mode=="changed"{wantReads=10};if reads!=wantReads{t.Fatal("read count")}
  if mode!="stable"{if len(out.Matches)!=0{t.Fatal("failed observation emitted matches")};return}
  if out.Matches[0].Metadata.NetShield!="2"||out.Matches[0].Metadata.Accelerator!="on"||out.Matches[0].Metadata.ClientKeyShape!="base64-32"||out.Matches[0].Metadata.Bouncing!="present"{t.Fatal("metadata not carried")};if out.Rows!=1||out.ReportedTotal==nil||*out.ReportedTotal!=24||out.Completeness!="unproven"||len(out.Matches)!=5||out.Matches[0].State!="positive-match"{t.Fatal("observation mismatch")}
  encoded,_:=json.Marshal(out);for _,secret:=range []string{pk,fp,"synthetic-serial","synthetic-certificate","synthetic-hidden-name"}{if strings.Contains(string(encoded),secret){t.Fatal("raw identity in result")}}
 })}
}
