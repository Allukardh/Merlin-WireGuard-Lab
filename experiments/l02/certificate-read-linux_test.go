package main

import (
 "fmt"
 "io"
 "net/http"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

type scripted struct { t *testing.T; replies []string; calls int }
func (f *scripted) RoundTrip(r *http.Request)(*http.Response,error){
 i:=f.calls;f.calls++
 if i>=len(f.replies)||r.Method!="GET"||r.URL.Host!="mail.proton.me"||r.Header.Get("Authorization")!="Bearer synthetic"||r.Header.Get("x-pm-uid")!="fixture"{f.t.Error("unexpected request");return nil,fmt.Errorf("scope")}
 want:="/api/vpn/v1/certificate/all";if i==0{want="/api/vpn/v2/clientconfig"}
 if r.URL.Path!=want{f.t.Error("unexpected path");return nil,fmt.Errorf("scope")}
 if i>0&&(r.URL.Query().Get("Mode")!="persistent"||r.URL.Query().Get("Limit")!="51"){f.t.Error("unexpected query");return nil,fmt.Errorf("scope")}
 if i==2&&r.URL.Query().Get("BeginID")!="s50"&&r.URL.Query().Get("Offset")!="51"{f.t.Error("unexpected pagination");return nil,fmt.Errorf("scope")}
 return &http.Response{StatusCode:200,Body:io.NopCloser(strings.NewReader(f.replies[i])),Header:make(http.Header)},nil
}
func TestFullPath(t *testing.T){
 total:=52;changed:=53;low:=50;zero:=0;flags:=`{"Code":1000,"FeatureFlags":{"NetShield":true,"ModerateNAT":false,"PortForwarding":null}}`
 cases:=[]struct{name string;replies []string;fail bool}{
 {"empty",[]string{flags,page(0,0,&zero)},false},
 {"unknown flags",[]string{`{"Code":1000,"FeatureFlags":{}}`,page(0,0,nil)},false},
 {"null flag map",[]string{`{"Code":1000,"FeatureFlags":null}`},true},
 {"denied config",[]string{`{"Code":9001}`},true},
 {"cursor",[]string{flags,page(51,0,&total),page(1,51,&total)},false},
 {"total drift",[]string{flags,page(51,0,&total),page(1,51,&changed)},true},
 {"total below page",[]string{flags,page(51,0,&low)},true},
 {"over total",[]string{flags,page(51,0,&total),page(2,51,&total)},true},
 {"exact total",[]string{flags,page(51,0,&total),page(1,51,&total)},false},
 {"null list",[]string{flags,`{"Code":1000,"Certificates":null}`},true},
 }
 capReplies:=[]string{flags};for i:=0;i<maxPages;i++{capReplies=append(capReplies,page(pageSize,i*pageSize,nil))};cases=append(cases,struct{name string;replies []string;fail bool}{"page budget",capReplies,true})
 for _,x:=range cases{t.Run(x.name,func(t *testing.T){f:=&scripted{t:t,replies:x.replies};e:=run(&http.Client{Transport:f},session{UID:"fixture",AccessToken:"synthetic"},100);if (e!=nil)!=x.fail||f.calls!=len(x.replies){t.Fatalf("result=%v calls=%d",e,f.calls)}})}
}
func TestAmbiguousFingerprint(t *testing.T){
 f:=&fake{bodies:[]string{`{"Code":1000,"Certificates":[{"Mode":"persistent","SerialNumber":"s1","ClientKeyFingerprint":"f1","ExpirationTime":90},{"Mode":"persistent","SerialNumber":"s2","ClientKeyFingerprint":"f1","ExpirationTime":200}]}`}}
 a,e:=inventory(&http.Client{Transport:f},session{UID:"fixture",AccessToken:"synthetic"},100);if e!=nil||a.Rows!=2||a.Distinct!=1||a.AmbiguousFingerprints!=1||a.Expired!=0{t.Fatalf("unexpected aggregate: %+v %v",a,e)}
}
func TestSession(t *testing.T){
 d:=t.TempDir();p:=filepath.Join(d,"session.json");data:=[]byte(`{"UID":"fixture","AccessToken":"synthetic","RefreshToken":"unused"}`)
 if e:=os.WriteFile(p,data,0600);e!=nil{t.Fatal(e)};if _,e:=readSessionAt(p);e!=nil{t.Fatal(e)}
 if e:=os.Chmod(p,0644);e!=nil{t.Fatal(e)};if _,e:=readSessionAt(p);e==nil{t.Fatal("unsafe mode accepted")};if e:=os.Chmod(p,0600);e!=nil{t.Fatal(e)}
 link:=filepath.Join(d,"link");if e:=os.Symlink(p,link);e!=nil{t.Fatal(e)};if _,e:=readSessionAt(link);e==nil{t.Fatal("symlink accepted")}
 if e:=os.WriteFile(p,append(data,[]byte(` {}`)...),0600);e!=nil{t.Fatal(e)};if _,e:=readSessionAt(p);e==nil{t.Fatal("tail accepted")}
 if e:=os.WriteFile(p,[]byte(`{"UID":"fixture","AccessToken":"bad\nvalue"}`),0600);e!=nil{t.Fatal(e)};if _,e:=readSessionAt(p);e==nil{t.Fatal("header injection accepted")}
}
