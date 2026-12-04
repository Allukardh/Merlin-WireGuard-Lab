package reconcile

import (
 "crypto/ed25519"
 "crypto/x509"
 "encoding/json"
 "encoding/pem"
 "errors"
 "io"
 "net/http"
 "strings"
 "testing"
)

func TestStoredPublicInput(t *testing.T){
 for _,c:=range []struct{name,input string;ok bool}{
  {"canonical",pk,true},{"LF",pk+"\n",true},{"empty","",false},{"two lines",pk+"\n"+pk,false},{"config","[Interface]\nPrivateKey = fixture",false},{"too long",strings.Repeat("x",129),false},{"space",pk+" ",false},
 }{t.Run(c.name,func(t *testing.T){s,e:=ReadStoredPublic(strings.NewReader(c.input));if (e==nil)!=c.ok||(c.ok&&s!=pk){t.Fatal("input disposition")}})}
}
func TestStoredObservation(t *testing.T){
 fp,_:=PublicFingerprint(pk);r:=Record{fp,"s1","persistent",200,150,true,Metadata{ClientKeyShape:"pem-spki-ed25519"}};dup:=r;dup.Serial="s2";total:=25;low:=0
 for _,c:=range []struct{name,key string;page Page;err error;calls int;state string}{
  {"positive",pk,Page{200,1000,&total,[]Record{r}},nil,1,"positive-match"},
  {"missing",pk2,Page{200,1000,&total,[]Record{r}},nil,1,"not-observed"},
  {"ambiguous",pk,Page{200,1000,&total,[]Record{r,dup}},nil,1,"remote-ambiguous"},
  {"duplicate serial",pk,Page{200,1000,&total,[]Record{r,r}},nil,1,""},
  {"denied",pk,Page{422,5003,nil,nil},nil,1,""},
  {"transport",pk,Page{},errors.New("fixture"),1,""},
  {"bad key","bad",Page{},nil,0,""},
  {"missing rows",pk,Page{200,1000,nil,nil},nil,1,""},
  {"bad total",pk,Page{200,1000,&low,[]Record{r}},nil,1,""},
  {"empty",pk,Page{200,1000,nil,[]Record{}},nil,1,"not-observed"},
 }{t.Run(c.name,func(t *testing.T){calls:=0;o,e:=ObserveStored(c.key,func()(Page,error){calls++;return c.page,c.err},100);if calls!=c.calls||(e!=nil)!=(c.state==""){t.Fatal("observation disposition")};if e!=nil{if len(o.Matches)!=0{t.Fatal("failed result")};return};if len(o.Matches)!=1||o.Matches[0].Slot!="stored"||o.Matches[0].State!=c.state||o.Completeness!="unproven"{t.Fatal("observation state")};b,_:=json.Marshal(o);for _,secret:=range []string{pk,pk2,fp,"wgc1"}{if strings.Contains(string(b),secret){t.Fatal("raw identity or slot alias")}}})}
}
func TestStoredComposed(t *testing.T){
 fp,_:=PublicFingerprint(pk);ed:=ed25519.NewKeyFromSeed(make([]byte,32)).Public().(ed25519.PublicKey);der,e:=x509.MarshalPKIXPublicKey(ed);if e!=nil{t.Fatal(e)};armor:=string(pem.EncodeToMemory(&pem.Block{Type:"PUBLIC KEY",Bytes:der}))
 body,_:=json.Marshal(map[string]any{"Code":1000,"Total":25,"Certificates":[]any{map[string]any{"ClientKeyFingerprint":fp,"SerialNumber":"synthetic-serial","Mode":"persistent","ExpirationTime":200,"RefreshTime":150,"ClientKey":armor,"Features":map[string]any{"NetShieldLevel":1,"SplitTCP":true}}}})
 calls:=0;c:=inventoryClient(fixtureTransport(func(r *http.Request)(*http.Response,error){calls++;if r.Method!="GET"||r.URL.String()!=inventoryURL||r.Body!=nil{t.Fatal("unexpected request")};for _,v:=range r.Header{if strings.Contains(strings.Join(v," "),pk){t.Fatal("key transmitted")}};return &http.Response{StatusCode:200,Header:make(http.Header),Body:io.NopCloser(strings.NewReader(string(body)))},nil}))
 o,e:=ObserveStored(pk,func()(Page,error){return fetchPage(c,session{"fixture","synthetic"})},100);if e!=nil||calls!=1||o.Matches[0].Metadata.ClientKeyShape!="pem-spki-ed25519"||o.Matches[0].Metadata.NetShield!="1"{t.Fatal("composed metadata")};b,_:=json.Marshal(o);if strings.Contains(string(b),"BEGIN PUBLIC KEY")||strings.Contains(string(b),"synthetic-serial"){t.Fatal("raw output")}
}
