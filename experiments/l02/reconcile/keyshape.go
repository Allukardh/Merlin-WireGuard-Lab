package reconcile

import (
 "bytes"
 "crypto/ecdh"
 "crypto/ed25519"
 "crypto/x509"
 "encoding/base64"
 "encoding/pem"
 "strings"
)

// Classifies public encodings only. Never returns or changes public material.
// A parsed encoding is not a certificate validation or proof of possession.
func clientKeyShape(s string) string {
 if s==""{return "unknown"}
 if len(s)>8192{return "other-present"}
 if _,e:=decodeCanonical(s,32);e==nil{return "base64-32"}
 derType:=func(der []byte)string{
  key,e:=x509.ParsePKIXPublicKey(der);if e!=nil{return ""}
  canonical,e:=x509.MarshalPKIXPublicKey(key);if e!=nil||!bytes.Equal(canonical,der){return ""}
  switch k:=key.(type){case ed25519.PublicKey: return "ed25519";case *ecdh.PublicKey:if k.Curve()==ecdh.X25519(){return "x25519"}}
  return "other"
 }
 trimmed:=strings.TrimSpace(s)
 if strings.HasPrefix(trimmed,"-----BEGIN PUBLIC KEY-----")&&strings.Count(trimmed,"-----BEGIN ")==1&&strings.Count(trimmed,"-----END ")==1{
  b,rest:=pem.Decode([]byte(trimmed));if b!=nil&&b.Type=="PUBLIC KEY"&&len(b.Headers)==0&&len(bytes.TrimSpace(rest))==0{
   if t:=derType(b.Bytes);t!=""{return "pem-spki-"+t}
  }
  return "other-present"
 }
 if b,e:=base64.StdEncoding.Strict().DecodeString(s);e==nil&&base64.StdEncoding.EncodeToString(b)==s{
  if t:=derType(b);t!=""{return "base64-spki-"+t}
 }
 return "other-present"
}
