// Linux-only operator-run GPA login with manual Proton verification. No solver, refresh, VPN calls or automatic retry.
package main

import (
 "bufio"
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "net/http"
 "net/url"
 "os"
 "os/signal"
 "path/filepath"
 "strings"
 "syscall"
 "time"

 proton "github.com/ProtonMail/go-proton-api"
 "golang.org/x/sys/unix"
)

const root = "/opt/merlin-wireguard-lab/go-auth-05"

type gate struct {
 next http.RoundTripper
 count int
 total int
 lastStatus int
 stopped bool
 violated bool
 resumed bool
}

// Reopen only the documented second-stage human challenge, once, after manual completion.
// The caller must also verify the provider's typed 9001 response and obtain operator consent.
func (g *gate) allowVerifiedContinuation() bool {
 if g.violated || g.resumed || !g.stopped || g.count != 2 || g.total != 2 || g.lastStatus != 422 {
  return false
 }
 g.count=0
 g.lastStatus=0
 g.stopped=false
 g.resumed=true
 return true
}
func (g *gate) RoundTrip(r *http.Request) (*http.Response, error) {
 paths := []string{"/api/auth/v4/info", "/api/auth/v4", "/api/auth/v4/2fa"}
 if g.stopped || g.total >= 5 || g.count >= len(paths) || r.Method != "POST" ||
  r.URL.Scheme != "https" || r.URL.Host != "mail.proton.me" ||
  r.URL.Path != paths[g.count] || r.URL.RawQuery != "" || r.URL.User != nil {
  g.stopped = true
  g.violated = true
  return nil, errors.New("request outside first-login scope")
 }
 g.count++
 g.total++
 res, err := g.next.RoundTrip(r)
 if err != nil || res == nil {
  g.stopped = true
  g.violated = true
  fmt.Printf("Request %d stage %d: no confirmed response\n", g.total,g.count)
  return res, err
 }
 g.lastStatus=res.StatusCode
 fmt.Printf("Request %d stage %d HTTP %d\n", g.total,g.count,res.StatusCode)
 if res.StatusCode < 200 || res.StatusCode >= 300 { g.stopped = true }
 return res, err
}

type quiet struct{}
func (quiet) Errorf(string, ...interface{}) {}
func (quiet) Warnf(string, ...interface{}) {}
func (quiet) Debugf(string, ...interface{}) {}

func prompt(tty *os.File, rd *bufio.Reader, orig *unix.Termios, msg string) (string,error) {
 hidden := *orig
 hidden.Lflag &^= unix.ECHO
 if err := unix.IoctlSetTermios(int(tty.Fd()), unix.TCSETS, &hidden); err != nil { return "",err }
 fmt.Fprint(tty,msg)
 value,err := rd.ReadString('\n')
 restore := unix.IoctlSetTermios(int(tty.Fd()),unix.TCSETS,orig)
 fmt.Fprintln(tty)
 if restore != nil { return "",restore }
 if err != nil { return "",err }
 return strings.TrimSuffix(strings.TrimSuffix(value,"\n"),"\r"),nil
}
func failure(err error) {
 var e *proton.APIError
 if errors.As(err,&e) && e != nil {
  fmt.Printf("STOP: provider HTTP %d code %d\n",e.Status,e.Code)
  if e.IsHVError() { fmt.Println("Human verification required; no further attempt") }
 } else {
  fmt.Println("STOP: authentication operation failed; no raw error emitted")
 }
}
func run() int {
 syscall.Umask(0077)
 tty,err:=os.OpenFile("/dev/tty",os.O_RDWR,0)
 if err!=nil {fmt.Println("STOP: interactive TTY required");return 1}
 defer tty.Close()
 orig,err:=unix.IoctlGetTermios(int(tty.Fd()),unix.TCGETS)
 if err!=nil {fmt.Println("STOP: terminal unavailable");return 1}
 defer unix.IoctlSetTermios(int(tty.Fd()),unix.TCSETS,orig)
 sig:=make(chan os.Signal,1)
 signal.Notify(sig,os.Interrupt,syscall.SIGTERM)
 defer signal.Stop(sig)
 done:=make(chan struct{})
 defer close(done)
 go func(){select{case <-sig:
  _=unix.IoctlSetTermios(int(tty.Fd()),unix.TCSETS,orig)
  fmt.Println("\nSTOP: interrupted; inspect account sessions if needed")
  os.Exit(130)
 case <-done:}}()
 // Fresh directory doubles as an attempt marker. Never reuse on failure.
 if err=os.Mkdir(root,0700);err!=nil {fmt.Println("STOP: attempt directory unavailable or already exists");return 1}
 rd:=bufio.NewReader(tty)
 user,err:=prompt(tty,rd,orig,"Proton account (hidden): ")
 if err!=nil || strings.TrimSpace(user)=="" {fmt.Println("STOP: account input");return 1}
 pass,err:=prompt(tty,rd,orig,"Proton password (hidden): ")
 if err!=nil || pass=="" {fmt.Println("STOP: password input");return 1}
 base:=http.DefaultTransport.(*http.Transport).Clone()
 defer base.CloseIdleConnections()
 g:=&gate{next:base}
 m:=proton.New(proton.WithAppVersion("Other_0.1.0"),proton.WithTransport(g),proton.WithRetryCount(0),proton.WithLogger(quiet{}))
 defer m.Close()
 ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second)
 pw:=[]byte(pass);pass=""
 defer func(){for i:=range pw {pw[i]=0}}()
 user=strings.TrimSpace(user)
 client,auth,err:=m.NewClientWithLogin(ctx,user,pw)
 cancel()
 if err!=nil {
  var e *proton.APIError
  if !errors.As(err,&e) || e==nil || !e.IsHVError() || e.Status!=422 || g.violated || g.count!=2 || g.total!=2 || g.lastStatus!=422 || !g.stopped {
   failure(err);return 1
  }
  details,decodeErr:=e.GetHVDetails()
  if decodeErr!=nil || details==nil || strings.TrimSpace(details.Token)=="" || len(details.Methods)==0 {
   fmt.Println("STOP: incomplete provider verification details");return 1
  }
  for _,method:=range details.Methods {
   if strings.TrimSpace(method)=="" {fmt.Println("STOP: empty verification method");return 1}
  }
  // Same manual verification page as official Bridge CLI. No browser automation,
  // no frame modification, no token capture from another session, no automatic submission.
  q:=url.Values{"methods":{strings.Join(details.Methods,",")},"token":{details.Token}}
  verificationURL:=(&url.URL{Scheme:"https",Host:"verify.proton.me",Path:"/",RawQuery:q.Encode()}).String()
  fmt.Println("Human verification requested by provider.")
  fmt.Fprintln(tty,"PRIVATE: do not record or share the next URL. Open it in your browser and complete the Proton challenge yourself.")
  fmt.Fprintln(tty,verificationURL)
  deadline:=time.Now().Add(10*time.Minute)
  confirm,readErr:=prompt(tty,rd,orig,"Type DONE only after Proton confirms verification (or anything else to stop): ")
  verificationURL=""
  q=nil
  if readErr!=nil || confirm!="DONE" || time.Now().After(deadline) {
   fmt.Println("STOP: manual verification not confirmed or expired");return 1
  }
  if !g.allowVerifiedContinuation(){fmt.Println("STOP: continuation outside allowed state");return 1}
  fmt.Println("Operator confirmed manual verification; one continuation.")
  ctxHV,cancelHV:=context.WithTimeout(context.Background(),90*time.Second)
  client,auth,err=m.NewClientWithLoginWithHVToken(ctxHV,user,pw,details)
  cancelHV()
  details.Token=""
  if err!=nil {failure(err);return 1}
 }
 for i:=range pw {pw[i]=0};user=""
 if client==nil {fmt.Println("STOP: no client");return 1}
 defer client.Close()
 if auth.TwoFA.Enabled!=0 {
  if auth.TwoFA.Enabled!=proton.HasTOTP && auth.TwoFA.Enabled!=proton.HasFIDO2AndTOTP {fmt.Println("STOP: unsupported second factor");return 1}
  code,err:=prompt(tty,rd,orig,"Proton TOTP (hidden): ")
  if err!=nil || len(code)!=6 || strings.IndexFunc(code,func(r rune)bool{return r<'0'||r>'9'})>=0 {fmt.Println("STOP: TOTP input");return 1}
  ctx2,cancel2:=context.WithTimeout(context.Background(),60*time.Second)
  err=client.Auth2FA(ctx2,proton.Auth2FAReq{TwoFactorCode:code})
  cancel2();code=""
  if err!=nil {failure(err);return 1}
  fmt.Println("TOTP: PASS")
 } else {fmt.Println("TOTP: not requested by provider")}
 if auth.UID==""||auth.AccessToken==""||auth.RefreshToken=="" {fmt.Println("STOP: incomplete session");return 1}
 fmt.Println("Account authentication: PASS")
 // Only own newly issued session; scope from initial response is not a VPN grant.
 state:=struct{UID,AccessToken,RefreshToken,InitialScope string}{auth.UID,auth.AccessToken,auth.RefreshToken,auth.Scope}
 tmp,err:=os.OpenFile(filepath.Join(root,".session.tmp"),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if err!=nil {fmt.Println("STOP: local session save failed");return 1}
 defer os.Remove(tmp.Name())
 err=json.NewEncoder(tmp).Encode(state)
 if err==nil {err=tmp.Sync()}
 if e:=tmp.Close();err==nil {err=e}
 if err==nil {err=os.Rename(tmp.Name(),filepath.Join(root,"session.json"))}
 if err!=nil {fmt.Println("STOP: local session save failed");return 1}
 fmt.Println("Local session saved: PASS")
 fmt.Println("VPN scope: not tested")
 return 0
}
func main(){rc:=run();fmt.Printf("go_auth_exit=%d\n=== END ===\n",rc);os.Exit(rc)}
