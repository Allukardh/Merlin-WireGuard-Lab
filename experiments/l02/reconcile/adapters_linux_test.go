package reconcile

import (
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestNativeReader(t *testing.T){
 calls:=0
 read,e:=publicReader("/usr/sbin/wg",func(path string,args ...string)(string,error){calls++;if path!="/usr/sbin/wg"||strings.Join(args," ")!="show wgc1 public-key"{t.Fatal("wrong command")};return pk+"\n",nil});if e!=nil{t.Fatal(e)}
 if got,e:=read("wgc1");e!=nil||got!=pk{t.Fatal("valid key rejected")}
 for _,slot:=range []string{"wgc0","wgc6","wgc1;id","wgc",""}{if _,e:=read(slot);e==nil{t.Fatal("invalid slot accepted")}};if calls!=1{t.Fatal("invalid slot executed")}
 for _,p:=range []string{"wg","/opt/bin/wg","/tmp/wg"}{if _,e:=publicReader(p,nil);e==nil{t.Fatal("bad path accepted")}}
 for _,v:=range []string{"(none)\n",pk+"\n\n",strings.Repeat("x",129),""}{read,_:=publicReader("/bin/wg",func(string,...string)(string,error){return v,nil});if _,e:=read("wgc1");e==nil{t.Fatal("bad output accepted")}}
 read,_=publicReader("/bin/wg",func(string,...string)(string,error){return pk,errors.New("synthetic")});if _,e:=read("wgc1");e==nil{t.Fatal("command error ignored")}
}
func TestOutputBound(t *testing.T){var b boundedOutput;if n,e:=b.Write(make([]byte,128));n!=128||e!=nil{t.Fatal("limit")};if _,e:=b.Write([]byte{1});e==nil||!b.overflow{t.Fatal("overflow accepted")}}
func TestSessionFile(t *testing.T){
 p:=filepath.Join(t.TempDir(),"session");if e:=os.WriteFile(p,[]byte(`{"UID":"fixture","AccessToken":"synthetic"}`),0600);e!=nil{t.Fatal(e)};if s,e:=readSessionAt(p);e!=nil||s.UID!="fixture"{t.Fatal("valid session")};if e:=os.Chmod(p,0644);e!=nil{t.Fatal(e)};if _,e:=readSessionAt(p);e==nil{t.Fatal("permissions")};if e:=os.Chmod(p,0600);e!=nil{t.Fatal(e)};if e:=os.Symlink(p,p+"-link");e!=nil{t.Fatal(e)};if _,e:=readSessionAt(p+"-link");e==nil{t.Fatal("symlink")};for _,v:=range []string{`{"UID":"x","AccessToken":"a\nb"}`,`{"UID":"x","AccessToken":"a"} {}`,`{}`}{if e:=os.WriteFile(p,[]byte(v),0600);e!=nil{t.Fatal(e)};if _,e:=readSessionAt(p);e==nil{t.Fatal("invalid session")}}
}
type fixtureTransport func(*http.Request)(*http.Response,error)
func(f fixtureTransport)RoundTrip(r *http.Request)(*http.Response,error){return f(r)}
func TestFetchPage(t *testing.T){
 fp,_:=PublicFingerprint(pk);good,_:=json.Marshal(map[string]any{"Code":1000,"Total":24,"Certificates":[]any{map[string]any{"ClientKeyFingerprint":fp,"SerialNumber":"synthetic","Mode":"persistent","ExpirationTime":200,"RefreshTime":150,"Features":map[string]any{"SplitTCP":true}}}})
 cases:=[]struct{name string;http int;body string;fail bool;rows int}{
 {"accepted",200,string(good),false,1},{"empty",200,`{"Code":1000,"Certificates":[]}`,false,0},{"missing",200,`{"Code":1000}`,true,0},{"null",200,`{"Code":1000,"Certificates":null}`,true,0},{"denial",422,`{"Code":5003}`,true,0},{"unauthorized",401,`{"Code":401}`,true,0},{"redirect",302,`{"Code":1000}`,true,0},{"malformed",200,"{",true,0},{"oversized",200,strings.Repeat(" ",maxBody+1),true,0},
 }
 for _,x:=range cases{t.Run(x.name,func(t *testing.T){calls:=0;c:=&http.Client{Transport:fixtureTransport(func(r *http.Request)(*http.Response,error){calls++;if r.Method!="GET"||r.URL.String()!=inventoryURL||r.Header.Get("x-pm-appversion")!="Other_0.1.0"||r.Header.Get("x-pm-uid")!="fixture"||r.Header.Get("Authorization")!="Bearer synthetic"{t.Fatal("scope mismatch")};return &http.Response{StatusCode:x.http,Body:io.NopCloser(strings.NewReader(x.body)),Header:make(http.Header)},nil})};p,e:=fetchPage(c,session{"fixture","synthetic"});if (e!=nil)!=x.fail||calls!=1||p.HTTP!=x.http{t.Fatal("disposition")};if !x.fail&&len(p.Records)!=x.rows{t.Fatal("rows")};if x.name=="accepted"&&(p.Total==nil||*p.Total!=24||!p.Records[0].FeaturesPresent||p.Records[0].Fingerprint!=fp){t.Fatal("metadata")}})}
}
