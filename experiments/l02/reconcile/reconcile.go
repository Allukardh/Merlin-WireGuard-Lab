// Offline positive-evidence model; no account, router, or private key access.
package reconcile

import (
 "crypto/sha512"
 "encoding/base64"
 "errors"
 "strings"
)

type Slot struct { Name, PublicKey string }
type Record struct { Fingerprint, Serial, Mode string; Expiry, Refresh int64; FeaturesPresent bool; Metadata Metadata }
type Match struct { Slot, State, Expiry, Refresh string; FeaturesPresent bool; Metadata Metadata }

func decodeCanonical(s string, size int) ([]byte,error) {
 b,e:=base64.StdEncoding.Strict().DecodeString(s)
 if e!=nil || len(b)!=size || base64.StdEncoding.EncodeToString(b)!=s {return nil,errors.New("invalid encoding")}
 var nz byte;for _,v:=range b{nz|=v};if nz==0{return nil,errors.New("zero material")};return b,nil
}
func PublicFingerprint(s string)(string,error){
 b,e:=decodeCanonical(s,32);if e!=nil{return "",e};h:=sha512.Sum512(b);return base64.StdEncoding.EncodeToString(h[:]),nil
}
// Reconcile observes a single response, not a complete or atomic inventory.
// Invalid remote records invalidate the snapshot, not individual local keys.
// Missing matches never imply revocation; no result authorizes a mutation.
func Reconcile(slots []Slot, records []Record, now int64)([]Match,error){
 if len(slots)>5||len(records)>51||now<=0{return nil,errors.New("outside observation bounds")}
 by:=map[string][]Record{};serials:=map[string]bool{}
 for _,r:=range records{
  if _,e:=decodeCanonical(r.Fingerprint,64);e!=nil||r.Mode!="persistent"||strings.TrimSpace(r.Serial)==""||serials[r.Serial]{return nil,errors.New("invalid inventory record")}
  serials[r.Serial]=true;by[r.Fingerprint]=append(by[r.Fingerprint],r)
 }
 names:=map[string]bool{};keys:=map[string]int{};fingerprints:=make([]string,len(slots));out:=make([]Match,len(slots))
 for i,s:=range slots{
  if len(s.Name)!=4||s.Name[:3]!="wgc"||s.Name[3]<'1'||s.Name[3]>'5'||names[s.Name]{return nil,errors.New("invalid slot set")};names[s.Name]=true
  out[i]=Match{Slot:s.Name,State:"local-key-unknown",Expiry:"unknown",Refresh:"unknown"}
  fp,e:=PublicFingerprint(s.PublicKey);if e==nil{fingerprints[i]=fp;keys[fp]++}
 }
 for i,fp:=range fingerprints{
  m:=&out[i];if fp==""{continue};if keys[fp]>1{m.State="local-key-shared";continue}
  rs:=by[fp];if len(rs)==0{m.State="not-observed";continue};if len(rs)!=1{m.State="remote-ambiguous";continue}
  r:=rs[0];m.State="positive-match";m.FeaturesPresent=r.FeaturesPresent;m.Metadata=r.Metadata
  if r.Expiry>0{if r.Expiry<=now{m.Expiry="expired"}else{m.Expiry="not-expired"}}
  if r.Refresh>0{if r.Refresh<=now{m.Refresh="due"}else{m.Refresh="future"}}
 }
 return out,nil
}
