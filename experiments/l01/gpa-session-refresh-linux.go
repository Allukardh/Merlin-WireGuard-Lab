// Linux-only, one operator-authorized refresh of the Lab's own session.
package main

import (
 "bytes"
 "crypto/rand"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "io"
 "net/http"
 "os"
 "path/filepath"
 "strings"
 "syscall"
 "time"
)

const root="/opt/merlin-wireguard-lab/go-auth-05"
const endpoint="https://mail.proton.me/api/auth/v4/refresh"
const identity="Other_0.1.0"
type session struct{ UID,AccessToken,RefreshToken,InitialScope string }
type refreshRequest struct{ UID,RefreshToken,ResponseType,GrantType,RedirectURI,State string }
type refreshResponse struct{ Code int; UID,AccessToken,RefreshToken string }
func valid(s session)bool{
 for _,v:=range []string{s.UID,s.AccessToken,s.RefreshToken}{if v==""||strings.ContainsAny(v,"\r\n\x00"){return false}}
 return true
}
func load(dir string)(session,bool){
 var s session
 fd,err:=syscall.Open(filepath.Join(dir,"session.json"),syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return s,false}; f:=os.NewFile(uintptr(fd),"session");defer f.Close()
 var st syscall.Stat_t
 if syscall.Fstat(fd,&st)!=nil||st.Mode&syscall.S_IFMT!=syscall.S_IFREG||st.Mode&0777!=0600||st.Uid!=uint32(os.Geteuid())||st.Size<1||st.Size>65536{return s,false}
 d:=json.NewDecoder(io.LimitReader(f,65537));if d.Decode(&s)!=nil{return session{},false};var extra any
 if d.Decode(&extra)!=io.EOF||!valid(s){return session{},false};return s,true
}
func refresh(c *http.Client,s session)(session,bool){
 var nonce [32]byte;if _,err:=rand.Read(nonce[:]);err!=nil{return session{},false}
 body,err:=json.Marshal(refreshRequest{s.UID,s.RefreshToken,"token","refresh_token","https://protonmail.ch",hex.EncodeToString(nonce[:])});if err!=nil{return session{},false}
 defer func(){for i:=range body{body[i]=0}}()
 req,err:=http.NewRequest(http.MethodPost,endpoint,bytes.NewReader(body));if err!=nil{return session{},false}
 req.Header.Set("Content-Type","application/json");req.Header.Set("Accept","application/json");req.Header.Set("x-pm-appversion",identity)
 resp,err:=c.Do(req);if err!=nil{fmt.Println("STOP: refresh transport uncertain; no retry");return session{},false};defer resp.Body.Close()
 fmt.Printf("Refresh HTTP=%d\n",resp.StatusCode)
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,65537));if err!=nil||len(raw)>65536{return session{},false}
 defer func(){for i:=range raw{raw[i]=0}}()
 var v refreshResponse;if json.Unmarshal(raw,&v)!=nil{fmt.Println("STOP: unexpected refresh response");return session{},false}
 fmt.Printf("Refresh API code=%d\n",v.Code)
 if resp.StatusCode!=200||v.Code!=1000{fmt.Println("STOP: refresh not accepted");return session{},false}
 next:=session{v.UID,v.AccessToken,v.RefreshToken,s.InitialScope}
 if next.UID!=s.UID||!valid(next){fmt.Println("STOP: invalid returned session");return session{},false}
 return next,true
}
func run(c *http.Client,dir string)int{
 d,err:=os.Lstat(dir);if err!=nil||!d.IsDir()||d.Mode().Perm()!=0700||d.Sys().(*syscall.Stat_t).Uid!=uint32(os.Geteuid()){fmt.Println("STOP: unsafe session directory");return 1}
 s,ok:=load(dir);if !ok{fmt.Println("STOP: unsafe session file");return 1};fmt.Println("Session reload: PASS")
 df,err:=os.Open(dir);if err!=nil{return 1};defer df.Close()
 marker,err:=os.OpenFile(filepath.Join(dir,"refresh-01.attempt"),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);if err!=nil{fmt.Println("STOP: refresh attempt marker exists or cannot be created");return 1}
 err=marker.Sync();closeErr:=marker.Close();if err!=nil||closeErr!=nil||df.Sync()!=nil{return 1}
 tmpPath:=filepath.Join(dir,"refresh-01.pending")
 tmp,err:=os.OpenFile(tmpPath,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);if err!=nil{fmt.Println("STOP: pending file unavailable");return 1};defer tmp.Close()
 next,ok:=refresh(c,s);if !ok{fmt.Println("STOP: preserve attempt marker; inspect session before any new action");return 1}
 fmt.Println("Provider refresh: PASS")
 fmt.Printf("AccessToken_changed=%t RefreshToken_changed=%t\n",next.AccessToken!=s.AccessToken,next.RefreshToken!=s.RefreshToken)
 err=json.NewEncoder(tmp).Encode(next);if err==nil{err=tmp.Sync()};if e:=tmp.Close();err==nil{err=e}
 if err!=nil{fmt.Println("STOP: save uncertain; preserve pending file, no retry");return 1}
 if err=os.Rename(tmpPath,filepath.Join(dir,"session.json"));err!=nil{fmt.Println("STOP: rename failed; preserve pending file, no retry");return 1}
 if df.Sync()!=nil{fmt.Println("STOP: directory sync failed; no retry");return 1}
 again,ok:=load(dir);if !ok||again!=next{fmt.Println("STOP: persisted session readback failed; no retry");return 1}
 fmt.Println("Atomic session save and reload: PASS")
 return 0
}
type fake struct{calls,mode int}
func(f *fake)RoundTrip(r *http.Request)(*http.Response,error){
 f.calls++;if f.calls!=1||r.Method!="POST"||r.URL.String()!=endpoint||r.Header.Get("x-pm-appversion")!=identity{return nil,fmt.Errorf("unexpected fixture request")}
 var q refreshRequest;if json.NewDecoder(r.Body).Decode(&q)!=nil||q.UID!="fixture"||q.RefreshToken!="fixture-ref"||q.GrantType!="refresh_token"||q.ResponseType!="token"||q.RedirectURI!="https://protonmail.ch"||len(q.State)!=64{return nil,fmt.Errorf("unexpected fixture body")}
 status,body:=200,`{"Code":1000,"UID":"fixture","AccessToken":"new-acc","RefreshToken":"new-ref"}`
 if f.mode==1{status=403;body=`{"Code":2011}`}else if f.mode==2{body=`{"Code":1000,"UID":"different","AccessToken":"new-acc","RefreshToken":"new-ref"}`}else if f.mode==3{body=`{"Code":1000}`}
 return &http.Response{StatusCode:status,Body:io.NopCloser(strings.NewReader(body)),Header:make(http.Header)},nil
}
func selftest()int{
 for mode:=0;mode<4;mode++{
  dir,err:=os.MkdirTemp("","lab-refresh-fixture-");if err!=nil{return 1}
  old:=session{"fixture","fixture-acc","fixture-ref","initial"};raw,_:=json.Marshal(old)
  if os.WriteFile(filepath.Join(dir,"session.json"),raw,0600)!=nil{os.RemoveAll(dir);return 1}
  f:=&fake{mode:mode};c:=&http.Client{Transport:f};rc:=run(c,dir);saved,ok:=load(dir)
  want:=old;if mode==0{want.AccessToken="new-acc";want.RefreshToken="new-ref"}
  second:=run(c,dir);os.RemoveAll(dir)
  if (rc==0)!=(mode==0)||!ok||saved!=want||f.calls!=1||second==0{return 1}
 }
 fmt.Println("OFFLINE FIXTURE: PASS (4 cases, replay blocked, no network)");return 0
}
func main(){
 syscall.Umask(0077)
 if len(os.Args)==2&&os.Args[1]=="--selftest"{os.Exit(selftest())}
 if len(os.Args)!=2||os.Args[1]!="--refresh-once"{fmt.Println("STOP: explicit --selftest or --refresh-once required");os.Exit(1)}
 t:=http.DefaultTransport.(*http.Transport).Clone();t.Proxy=nil;t.DisableKeepAlives=true;defer t.CloseIdleConnections()
 c:=&http.Client{Transport:t,Timeout:60*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 rc:=run(c,root);fmt.Printf("refresh_exit=%d\n",rc);os.Exit(rc)
}
