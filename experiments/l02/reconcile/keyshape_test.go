package reconcile

import (
 "crypto/ecdh"
 "crypto/ed25519"
 "crypto/x509"
 "encoding/base64"
 "encoding/pem"
 "strings"
 "testing"
)

func TestClientKeyShape(t *testing.T){
 seed:=make([]byte,32);for i:=range seed{seed[i]=byte(i+1)}
 ed:=ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
 x,e:=ecdh.X25519().NewPrivateKey(seed);if e!=nil{t.Fatal(e)}
 edDER,e:=x509.MarshalPKIXPublicKey(ed);if e!=nil{t.Fatal(e)}
 xDER,e:=x509.MarshalPKIXPublicKey(x.PublicKey());if e!=nil{t.Fatal(e)}
 armor:=func(kind string,b []byte)string{return string(pem.EncodeToMemory(&pem.Block{Type:kind,Bytes:b}))}
 b64:=base64.StdEncoding.EncodeToString
 cases:=[]struct{name,input,want string}{
 {"missing","","unknown"},{"raw",b64(ed),"base64-32"},
 {"ed PEM",armor("PUBLIC KEY",edDER),"pem-spki-ed25519"},{"x PEM",armor("PUBLIC KEY",xDER),"pem-spki-x25519"},
 {"ed DER",b64(edDER),"base64-spki-ed25519"},{"x DER",b64(xDER),"base64-spki-x25519"},
 {"CRLF",strings.ReplaceAll(armor("PUBLIC KEY",edDER),"\n","\r\n"),"pem-spki-ed25519"},
 {"two blocks",armor("PUBLIC KEY",edDER)+armor("PUBLIC KEY",xDER),"other-present"},
 {"malformed first block","-----BEGIN PUBLIC KEY-----\nmalformed\n"+armor("PUBLIC KEY",edDER),"other-present"},
 {"wrong label",armor("PRIVATE KEY",edDER),"other-present"},
 {"malformed DER",b64(append(append([]byte{},edDER...),0)),"other-present"},
 {"leading text","ignored\n"+armor("PUBLIC KEY",edDER),"other-present"},
 {"oversized",strings.Repeat("x",8193),"other-present"},
 {"opaque","unrecognized", "other-present"},
 }
 for _,c:=range cases{t.Run(c.name,func(t *testing.T){if got:=clientKeyShape(c.input);got!=c.want{t.Fatalf("got %s want %s",got,c.want)}})}
}
