package reconcile

import (
 "context"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "os"
 "os/exec"
 "strings"
 "syscall"
 "time"
)

const inventoryURL = "https://mail.proton.me/api/vpn/v1/certificate/all?Limit=51&Mode=persistent&Offset=0"
const sessionPath = "/opt/merlin-wireguard-lab/go-auth-05/session.json"
const maxBody = 4 << 20

type session struct { UID, AccessToken string }
func readSessionAt(path string) (session,error) {
 var s session
 fd,e:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0); if e!=nil{return s,errors.New("session unavailable")}
 f:=os.NewFile(uintptr(fd),"session"); defer f.Close(); var st syscall.Stat_t
 if syscall.Fstat(fd,&st)!=nil||st.Mode&syscall.S_IFMT!=syscall.S_IFREG||st.Mode&0777!=0600||st.Uid!=uint32(os.Geteuid())||st.Size<1||st.Size>65536{return s,errors.New("unsafe session")}
 d:=json.NewDecoder(io.LimitReader(f,65537)); if d.Decode(&s)!=nil{return s,errors.New("invalid session")};var tail any;if d.Decode(&tail)!=io.EOF{return s,errors.New("invalid session tail")}
 for _,v:=range []string{s.UID,s.AccessToken}{if v==""||strings.ContainsAny(v,"\r\n\x00"){return s,errors.New("invalid session fields")}}
 return s,nil
}

type boundedOutput struct { data []byte; overflow bool }
func(b *boundedOutput)Write(p []byte)(int,error){
 if len(p)>128-len(b.data){b.overflow=true;return 0,errors.New("output limit")};b.data=append(b.data,p...);return len(p),nil
}
type runPublicCommand func(path string,args ...string)(string,error)
func boundedCommand(path string,args ...string)(string,error){
 ctx,cancel:=context.WithTimeout(context.Background(),2*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,path,args...);cmd.WaitDelay=250*time.Millisecond;cmd.Env=[]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL=C"};var out boundedOutput;cmd.Stdout=&out;cmd.Stderr=io.Discard
 if e:=cmd.Run();e!=nil||out.overflow{return "",errors.New("public-key read failed")};return string(out.data),nil
}
func nativePath(path string)bool{switch path{case "/usr/sbin/wg","/usr/bin/wg","/sbin/wg","/bin/wg":return true};return false}
func publicReader(path string,run runPublicCommand)(ReadPublicKey,error){
 if !nativePath(path)||run==nil{return nil,errors.New("unapproved native wg path")}
 return func(slot string)(string,error){
  if len(slot)!=4||slot[:3]!="wgc"||slot[3]<'1'||slot[3]>'5'{return "",errors.New("outside slot scope")}
  value,e:=run(path,"show",slot,"public-key");if e!=nil||len(value)>128{return "",errors.New("public-key unavailable")}
  value=strings.TrimSuffix(value,"\n");if _,e:=PublicFingerprint(value);e!=nil{return "",errors.New("invalid public-key output")};return value,nil
 },nil
}

type wireRecord struct { ClientKeyFingerprint, SerialNumber, Mode, ClientKey string; ExpirationTime, RefreshTime int64; Features map[string]json.RawMessage }
type wirePage struct { Code int; Total *int; Certificates *[]wireRecord }
// Use the already observed inventory endpoint, original Lab identity and exact
// first-page query. No feature negotiation, pagination, refresh or mutation.
func fetchPage(c *http.Client,s session)(Page,error){
 var p Page
 req,e:=http.NewRequest(http.MethodGet,inventoryURL,nil);if e!=nil{return p,errors.New("request invalid")}
 req.Header.Set("x-pm-appversion","Other_0.1.0");req.Header.Set("x-pm-uid",s.UID);req.Header.Set("Authorization","Bearer "+s.AccessToken);req.Header.Set("Accept","application/json")
 r,e:=c.Do(req);if e!=nil{return p,errors.New("inventory transport failed")};defer r.Body.Close();p.HTTP=r.StatusCode
 raw,e:=io.ReadAll(io.LimitReader(r.Body,maxBody+1));defer clear(raw);if e!=nil||len(raw)>maxBody{return p,errors.New("inventory body unavailable or oversized")}
 var v wirePage;if json.Unmarshal(raw,&v)!=nil{return p,errors.New("invalid inventory response")};p.API=v.Code
 if p.HTTP!=200||p.API!=1000{return p,errors.New("inventory not accepted")}
 if v.Certificates==nil||len(*v.Certificates)>51{return p,errors.New("invalid certificate list")}
 p.Total=v.Total;p.Records=make([]Record,0,len(*v.Certificates));for _,r:=range *v.Certificates{p.Records=append(p.Records,Record{r.ClientKeyFingerprint,r.SerialNumber,r.Mode,r.ExpirationTime,r.RefreshTime,len(r.Features)>0,describeMetadata(r.ClientKey,r.Features)})};return p,nil
}

func inventoryClient(t http.RoundTripper)*http.Client{
 return &http.Client{Transport:t,Timeout:45*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
}

// RunNative is invoked only by the explicit operator diagnostic command.
// status is returned even on rejection; matches never authorize a mutation.
func RunNative(path string)(Observation,PageStatus,error){
 var status PageStatus
 read,e:=publicReader(path,boundedCommand);if e!=nil{return Observation{},status,e}
 t:=http.DefaultTransport.(*http.Transport).Clone();t.Proxy=nil;t.DisableKeepAlives=true;defer t.CloseIdleConnections()
 c:=inventoryClient(t)
 out,e:=Observe(read,func()(Page,error){s,e:=readSessionAt(sessionPath);if e!=nil{return Page{},e};p,e:=fetchPage(c,s);status=PageStatus{p.HTTP,p.API};return p,e},time.Now().Unix());return out,status,e
}
type PageStatus struct { HTTP, API int }
