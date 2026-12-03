// Linux-only catalogue and independent v1 status audit. No login, refresh or provisioning.
package main

import (
 "encoding/json"
 "errors"
 "compress/gzip"
 "net"
 "fmt"
 "io"
 "net/http"
 "os"
 "strings"
 "syscall"
 "time"
)

const sessionPath="/opt/merlin-wireguard-lab/go-auth-05/session.json"
const origin="https://mail.proton.me/api"
const identity="Other_0.1.0"
const maxBody=16<<20

type session struct { UID,AccessToken,RefreshToken,InitialScope string }

const cataloguePath="/vpn/v1/logicals?SecureCoreFilter=all&WithState=true"
const loadsPath="/vpn/v1/loads"

type peer struct { ID,EntryIP,ExitIP,Domain,Label,X25519PublicKey string }
type logical struct {
 ID,Name,EntryCountry,ExitCountry,HostCountry,City string
 Tier,Features,Load,Status *int
 Score *float64
 Servers []peer
}
type envelope struct {
 Code int
 LogicalServers []logical
 StatusID string
 ResponseMetadata *struct{ ListIsTruncated *bool }
}
func loadSession()(session,bool){
 var s session
 fd,err:=syscall.Open(sessionPath,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return s,false}
 f:=os.NewFile(uintptr(fd),"session")
 defer f.Close()
 var st syscall.Stat_t
 if syscall.Fstat(fd,&st)!=nil || st.Mode&syscall.S_IFMT!=syscall.S_IFREG || st.Mode&0777!=0600 || st.Uid!=uint32(os.Geteuid()) || st.Size<1 || st.Size>65536{return s,false}
 d:=json.NewDecoder(io.LimitReader(f,65537))
 if d.Decode(&s)!=nil{return session{},false}
 var extra any
 if d.Decode(&extra)!=io.EOF{return session{},false}
 for _,v:=range []string{s.UID,s.AccessToken,s.RefreshToken}{
  if v==""||strings.ContainsAny(v,"\r\n\x00"){return session{},false}
 }
 return s,true
}

func read(c *http.Client,s session,path string)(envelope,bool){
 var e envelope
 if path!=cataloguePath&&path!=loadsPath{return e,false}
 req,err:=http.NewRequest(http.MethodGet,origin+path,nil)
 if err!=nil{return e,false}
 req.Header.Set("x-pm-appversion",identity)
 req.Header.Set("x-pm-uid",s.UID)
 req.Header.Set("Authorization","Bearer "+s.AccessToken)
 req.Header.Set("Accept","application/json")
 resp,err:=c.Do(req)
 if err!=nil{fmt.Println("STOP: transport failed");return e,false}
 defer resp.Body.Close()
 fmt.Printf("HTTP=%d ObservedUTC=%s\n",resp.StatusCode,time.Now().UTC().Format(time.RFC3339))
 for _,k:=range []string{"Date","Last-Modified"}{
  if t,err:=http.ParseTime(resp.Header.Get(k));err==nil{fmt.Printf("%s=%s\n",k,t.UTC().Format(time.RFC3339))}else{fmt.Printf("%s=unknown\n",k)}
 }
 started:=time.Now()
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,maxBody+1))
 defer func(){for i:=range raw{raw[i]=0}}()
 fmt.Printf("Body_bytes=%d ContentLength=%d AutoDecompressed=%t Read_ms=%d Limit_bytes=%d\n",len(raw),resp.ContentLength,resp.Uncompressed,time.Since(started).Milliseconds(),maxBody)
 if err!=nil{
  var ne net.Error
  kind:="other_read_error"
  switch {case errors.Is(err,io.ErrUnexpectedEOF):kind="unexpected_eof";case errors.Is(err,gzip.ErrChecksum):kind="gzip_checksum";case errors.Is(err,gzip.ErrHeader):kind="gzip_header";case errors.As(err,&ne)&&ne.Timeout():kind="timeout"}
  fmt.Printf("STOP: body_read_error=%s\n",kind);return e,false
 }
 if len(raw)>maxBody{fmt.Println("STOP: body_size_limit");return e,false}
 if json.Unmarshal(raw,&e)!=nil{fmt.Println("STOP: unexpected response format");return envelope{},false}
 fmt.Printf("API code=%d\n",e.Code)
 if resp.StatusCode!=200||e.Code!=1000{fmt.Println("STOP: provider did not accept access");return envelope{},false}
 if len(e.LogicalServers)==0{fmt.Println("STOP: empty catalogue or loads");return envelope{},false}
 return e,true
}
func valid(l logical)bool{return l.Load!=nil&&*l.Load>=0&&*l.Load<=100&&l.Status!=nil&&(*l.Status==0||*l.Status==1)&&l.Score!=nil}
func run(c *http.Client,s session)int{
 fmt.Println("=== CATALOGUE ===")
 v,ok:=read(c,s,cataloguePath)
 if !ok{return 1}
 byID:=map[string]logical{}
 countries,peerIDs,ingress:=map[string]bool{},map[string]bool{},map[string]bool{}
 paid,br,brIPv6,brP2P,brBoth,peers,missingID,duplicateID,missingCore,missingPeer,missingLabel,missingHost:=0,0,0,0,0,0,0,0,0,0,0,0
 for _,l:=range v.LogicalServers{
  if l.ID==""{missingID++}else{if _,exists:=byID[l.ID];exists{duplicateID++};byID[l.ID]=l}
  if l.ExitCountry!=""{countries[l.ExitCountry]=true}
  if l.Name==""||l.ExitCountry==""||l.EntryCountry==""||l.Tier==nil||l.Features==nil||len(l.Servers)==0{missingCore++}
  if l.HostCountry==""{missingHost++}
  if l.Tier!=nil&&*l.Tier==2{paid++}
  if l.ExitCountry=="BR"&&strings.HasPrefix(l.Name,"BR#"){
   br++
   if l.Features!=nil{f:=*l.Features;if f&16!=0{brIPv6++};if f&4!=0{brP2P++};if f&20==20{brBoth++}}
  }
  for _,p:=range l.Servers{
   peers++
   if p.ID!=""{peerIDs[p.ID]=true}
   if p.EntryIP!=""{ingress[p.EntryIP]=true}
   if p.ID==""||p.EntryIP==""||p.X25519PublicKey==""{missingPeer++}
   if p.Label==""{missingLabel++}
  }
 }
 fmt.Printf("Logicals=%d UniqueLogicalIDs=%d Countries=%d Tier2=%d\n",len(v.LogicalServers),len(byID),len(countries),paid)
 fmt.Printf("BR_direct=%d BR_IPv6=%d BR_P2P=%d BR_both=%d\n",br,brIPv6,brP2P,brBoth)
 fmt.Printf("Peer_entries=%d UniquePeerIDs=%d UniqueIngress=%d\n",peers,len(peerIDs),len(ingress))
 fmt.Printf("MissingLogicalID=%d DuplicateLogicalID=%d MissingCoreFields=%d MissingPeerFields=%d MissingLabel=%d UnknownHostCountry=%d\n",missingID,duplicateID,missingCore,missingPeer,missingLabel,missingHost)
 fmt.Printf("StatusID_present=%t\n",v.StatusID!="")
 if v.ResponseMetadata==nil||v.ResponseMetadata.ListIsTruncated==nil{fmt.Println("ListIsTruncated=unknown")}else{fmt.Printf("ListIsTruncated=%t\n",*v.ResponseMetadata.ListIsTruncated)}
 if missingID+duplicateID>0{fmt.Println("STOP: catalogue IDs cannot be matched safely");return 1}
 fmt.Println("=== INDEPENDENT LOADS ===")
 w,ok:=read(c,s,loadsPath)
 if !ok{return 1}
 seen:=map[string]bool{}
 matched,extra,duplicates,invalid,changed,compared:=0,0,0,0,0,0
 for _,l:=range w.LogicalServers{
  if l.ID==""{invalid++;continue}
  if seen[l.ID]{duplicates++;continue}
  seen[l.ID]=true
  old,exists:=byID[l.ID]
  if !exists{extra++;continue}
  matched++
  if !valid(l){invalid++;continue}
  if old.Load!=nil{compared++;if *old.Load!=*l.Load{changed++}}
 }
 fmt.Printf("Load_entries=%d Matched=%d Missing=%d Extra=%d Duplicate=%d Invalid=%d\n",len(w.LogicalServers),matched,len(byID)-matched,extra,duplicates,invalid)
 fmt.Printf("Loads_compared=%d Loads_changed=%d\n",compared,changed)
 if matched!=len(byID)||duplicates+invalid+extra!=0{fmt.Println("STOP: status not safe to publish as full matched snapshot");return 1}
 fmt.Println("V1 ID-matched status: PASS")
 fmt.Println("Provider completeness and v2 revision: not established")
 fmt.Println("Refresh: not attempted")
 return 0
}
type brokenBody struct{sent bool}
func(b *brokenBody)Read(p []byte)(int,error){if b.sent{return 0,io.ErrUnexpectedEOF};b.sent=true;return copy(p,[]byte("{")),nil}
func(b *brokenBody)Close()error{return nil}
type fakeTransport struct{calls,mode int}
func(f *fakeTransport)RoundTrip(r *http.Request)(*http.Response,error){
 f.calls++
 if r.Method!="GET"||r.URL.Host!="mail.proton.me"||r.Header.Get("x-pm-appversion")!=identity||r.Header.Get("Authorization")!="Bearer fixture-only"{return nil,fmt.Errorf("fixture request invalid")}
 status,body:=200,""
 if f.calls==1&&r.URL.Path=="/api/vpn/v1/logicals"&&r.URL.RawQuery=="SecureCoreFilter=all&WithState=true"{
  body=`{"Code":1000,"LogicalServers":[{"ID":"a","Name":"BR#1","Tier":2,"Features":20,"EntryCountry":"BR","ExitCountry":"BR","Load":40,"Score":2,"Status":1,"Servers":[{"ID":"p","EntryIP":"192.0.2.1","X25519PublicKey":"fixture","Label":"fixture"}]}]}`
  if f.mode==1{status=403;body=`{"Code":2011}`}
 }else if f.calls==2&&r.URL.Path=="/api/vpn/v1/loads"&&r.URL.RawQuery==""&&f.mode!=1{
  body=`{"Code":1000,"LogicalServers":[{"ID":"a","Load":42,"Score":3,"Status":1}]}`
  if f.mode==2{body=`{"Code":1000,"LogicalServers":[{"ID":"b","Load":42,"Score":3,"Status":1}]}`}
  if f.mode==3{body=`{"Code":1000,"LogicalServers":[{"ID":"a","Load":101,"Score":3,"Status":1}]}`}
 }else{return nil,fmt.Errorf("unexpected fixture request")}
 if f.calls==1&&f.mode==4{return &http.Response{StatusCode:200,Body:&brokenBody{},Header:make(http.Header),ContentLength:-1},nil}
 if f.calls==1&&f.mode==5{body=strings.Repeat(" ",maxBody+1)}
 return &http.Response{StatusCode:status,Body:io.NopCloser(strings.NewReader(body)),Header:make(http.Header),ContentLength:int64(len(body))},nil
}
func selftest()int{
 s:=session{UID:"fixture",AccessToken:"fixture-only",RefreshToken:"fixture-only"}
 for mode:=0;mode<6;mode++{
  f:=&fakeTransport{mode:mode}
  rc:=run(&http.Client{Transport:f},s)
  wantCalls:=2;if mode==1||mode==4||mode==5{wantCalls=1}
  if (rc==0)!=(mode==0)||f.calls!=wantCalls{return 1}
 }
 fmt.Println("OFFLINE FIXTURE: PASS (6 cases, no network)")
 return 0
}
func main(){
 if len(os.Args)==2&&os.Args[1]=="--selftest"{os.Exit(selftest())}
 if len(os.Args)!=2||os.Args[1]!="--read-once"{fmt.Println("STOP: explicit --selftest or --read-once required");os.Exit(1)}
 s,ok:=loadSession()
 if !ok{fmt.Println("STOP: local session unavailable or unsafe");os.Exit(1)}
 fmt.Println("Local session reload: PASS")
 t:=http.DefaultTransport.(*http.Transport).Clone()
 t.Proxy=nil
 t.DisableKeepAlives=true
 defer t.CloseIdleConnections()
 c:=&http.Client{Transport:t,Timeout:60*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 rc:=run(c,s)
 fmt.Printf("catalogue_audit_exit=%d\n",rc)
 os.Exit(rc)
}
