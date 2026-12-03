// Linux-only, operator-run read-only admission probe. No login, refresh or provisioning.
package main

import (
 "encoding/json"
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
type envelope struct {
 Code int
 VPN *struct { MaxTier *int; Status *int; MaxConnect *int }
 LogicalServers []struct { Name string; Tier *int; ExitCountry string; Status *int; Load *int; Servers []struct{ ID string; EntryIP string; Label string; X25519PublicKey string } }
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
 if path!="/vpn/v2" && path!="/vpn/v1/logicals?SecureCoreFilter=all&WithState=true"{return e,false}
 req,err:=http.NewRequest(http.MethodGet,origin+path,nil)
 if err!=nil{return e,false}
 req.Header.Set("x-pm-appversion",identity)
 req.Header.Set("x-pm-uid",s.UID)
 req.Header.Set("Authorization","Bearer "+s.AccessToken)
 req.Header.Set("Accept","application/json")
 resp,err:=c.Do(req)
 if err!=nil{fmt.Println("STOP: transport failed; no retry");return e,false}
 defer resp.Body.Close()
 fmt.Printf("HTTP %d\n",resp.StatusCode)
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,maxBody+1))
 if err!=nil||len(raw)>maxBody{fmt.Println("STOP: response unavailable or too large");return e,false}
 defer func(){for i:=range raw{raw[i]=0}}()
 if json.Unmarshal(raw,&e)!=nil{fmt.Println("STOP: unexpected response format");return envelope{},false}
 fmt.Printf("API code: %d\n",e.Code)
 if resp.StatusCode!=200||e.Code!=1000{fmt.Println("STOP: provider did not accept access");return envelope{},false}
 return e,true
}
func run(c *http.Client,s session)int{
 fmt.Println("VPN account read:")
 v,ok:=read(c,s,"/vpn/v2")
 if !ok{return 1}
 if v.VPN==nil||v.VPN.MaxTier==nil||v.VPN.Status==nil||v.VPN.MaxConnect==nil{fmt.Println("STOP: incomplete VPN account metadata");return 1}
 fmt.Printf("VPN account access: PASS\nMaxTier=%d Status=%d MaxConnect=%d\n",*v.VPN.MaxTier,*v.VPN.Status,*v.VPN.MaxConnect)
 if *v.VPN.MaxTier<2{fmt.Println("STOP: expected paid account tier not demonstrated");return 1}
 fmt.Println("VPN catalogue read:")
 v,ok=read(c,s,"/vpn/v1/logicals?SecureCoreFilter=all&WithState=true")
 if !ok{return 1}
 if len(v.LogicalServers)==0{fmt.Println("STOP: empty or absent catalogue");return 1}
 countries:=map[string]bool{}
 paid,br,peers,loads,invalidLoads,missingStatus:=0,0,0,0,0,0
 for _,l:=range v.LogicalServers{
  if l.ExitCountry!=""{countries[l.ExitCountry]=true}
  if l.Tier!=nil&&*l.Tier==2{paid++}
  if l.ExitCountry=="BR"&&strings.HasPrefix(l.Name,"BR#"){br++}
  peers+=len(l.Servers)
  if l.Load!=nil{if *l.Load>=0&&*l.Load<=100{loads++}else{invalidLoads++}}
  if l.Status==nil{missingStatus++}
 }
 fmt.Printf("Catalogue response: PASS\nLogicals=%d Countries=%d Tier2=%d BR_direct=%d Peers=%d\nLoad_valid=%d Load_invalid=%d Load_missing=%d Status_missing=%d\n",len(v.LogicalServers),len(countries),paid,br,peers,loads,invalidLoads,len(v.LogicalServers)-loads-invalidLoads,missingStatus)
 fmt.Println("Completeness and status revision: not established")
 fmt.Println("Refresh: not attempted")
 return 0
}
type fakeTransport struct{calls int;deny bool}
func(f *fakeTransport)RoundTrip(r *http.Request)(*http.Response,error){
 f.calls++
 if r.Method!="GET"||r.URL.Host!="mail.proton.me"||r.Header.Get("x-pm-appversion")!=identity||r.Header.Get("Authorization")!="Bearer fixture-only"{return nil,fmt.Errorf("fixture request invalid")}
 status,body:=200,""
 if f.calls==1&&r.URL.Path=="/api/vpn/v2"{
  body="{\"Code\":1000,\"VPN\":{\"MaxTier\":2,\"Status\":1,\"MaxConnect\":10}}"
  if f.deny{status=403;body="{\"Code\":2011}"}
 }else if f.calls==2&&r.URL.Path=="/api/vpn/v1/logicals"&&r.URL.RawQuery=="SecureCoreFilter=all&WithState=true"&&!f.deny{
  body="{\"Code\":1000,\"LogicalServers\":[{\"Name\":\"BR#1\",\"Tier\":2,\"ExitCountry\":\"BR\",\"Load\":40,\"Status\":1,\"Servers\":[{}]}]}"
 }else{return nil,fmt.Errorf("unexpected fixture request")}
 return &http.Response{StatusCode:status,Body:io.NopCloser(strings.NewReader(body)),Header:make(http.Header)},nil
}
func selftest()int{
 s:=session{UID:"fixture",AccessToken:"fixture-only",RefreshToken:"fixture-only"}
 f:=&fakeTransport{}
 if run(&http.Client{Transport:f},s)!=0||f.calls!=2{return 1}
 f=&fakeTransport{deny:true}
 if run(&http.Client{Transport:f},s)==0||f.calls!=1{return 1}
 fmt.Println("OFFLINE FIXTURE: PASS (2 cases, no network)")
 return 0
}
func main(){
 if len(os.Args)==2&&os.Args[1]=="--selftest"{os.Exit(selftest())}
 if len(os.Args)!=2||os.Args[1]!="--read-once"{fmt.Println("STOP: explicit --selftest or --read-once required");os.Exit(1)}
 s,ok:=loadSession()
 if !ok{fmt.Println("STOP: local session unavailable or unsafe");os.Exit(1)}
 fmt.Println("Local session reload: PASS (owner/mode/schema)")
 t:=http.DefaultTransport.(*http.Transport).Clone()
 t.Proxy=nil
 t.DisableKeepAlives=true
 defer t.CloseIdleConnections()
 c:=&http.Client{Transport:t,Timeout:60*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 rc:=run(c,s)
 fmt.Printf("vpn_read_exit=%d\n",rc)
 os.Exit(rc)
}
