// L02.3g independent persistent inventory observation; no feature negotiation or mutations.
package main

import (
 "encoding/json"
 "fmt"
 "io"
 "net/http"
 "net/url"
 "os"
 "strconv"
 "strings"
 "syscall"
 "time"
)

const origin = "https://mail.proton.me/api"
const sessionPath = "/opt/merlin-wireguard-lab/go-auth-05/session.json"
const pageSize = 51
const maxPages = 8
const maxBody = 4 << 20

type session struct { UID, AccessToken string }
type cert struct { SerialNumber, ClientKeyFingerprint, Mode string; ExpirationTime, RefreshTime *int64; Features map[string]json.RawMessage }
type envelope struct { Code int; FeatureFlags map[string]*bool; Certificates *[]cert; Total *int }
type summary struct { ReportedTotal *int; Pages, Rows, Distinct, Expired, UnknownExpiry, UnknownRefresh, WithFeatures, AmbiguousFingerprints int; End string }

func readSession() (session,error) { return readSessionAt(sessionPath) }
func readSessionAt(path string) (session,error) {
 var s session
 fd,e:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0); if e!=nil{return s,fmt.Errorf("session unavailable")}
 f:=os.NewFile(uintptr(fd),"session"); defer f.Close(); var st syscall.Stat_t
 if syscall.Fstat(fd,&st)!=nil||st.Mode&syscall.S_IFMT!=syscall.S_IFREG||st.Mode&0777!=0600||st.Uid!=uint32(os.Geteuid())||st.Size<1||st.Size>65536{return s,fmt.Errorf("unsafe session")}
 d:=json.NewDecoder(io.LimitReader(f,65537)); if d.Decode(&s)!=nil{return s,fmt.Errorf("invalid session")};var tail any;if d.Decode(&tail)!=io.EOF{return s,fmt.Errorf("invalid session tail")}
 for _,v:=range []string{s.UID,s.AccessToken}{if v==""||strings.ContainsAny(v,"\r\n\x00"){return s,fmt.Errorf("invalid session fields")}}
 return s,nil
}
func get(c *http.Client,s session,path string,q url.Values)(envelope,error){
 var v envelope
 if path!="/vpn/v1/certificate/all"{return v,fmt.Errorf("outside scope")}
 u:=origin+path;if len(q)>0{u+="?"+q.Encode()};req,e:=http.NewRequest(http.MethodGet,u,nil);if e!=nil{return v,fmt.Errorf("request invalid")}
 req.Header.Set("x-pm-appversion","Other_0.1.0");req.Header.Set("x-pm-uid",s.UID);req.Header.Set("Authorization","Bearer "+s.AccessToken);req.Header.Set("Accept","application/json")
 r,e:=c.Do(req);if e!=nil{return v,fmt.Errorf("transport failed")};defer r.Body.Close()
 raw,e:=io.ReadAll(io.LimitReader(r.Body,maxBody+1));defer func(){for i:=range raw{raw[i]=0}}()
 if e!=nil||len(raw)>maxBody{return v,fmt.Errorf("body unavailable or too large")};if json.Unmarshal(raw,&v)!=nil{return v,fmt.Errorf("invalid response")}
 fmt.Printf("HTTP=%d API=%d\n",r.StatusCode,v.Code);if r.StatusCode!=200||v.Code!=1000{return v,fmt.Errorf("access not accepted; no retry")};return v,nil
}
func inventory(c *http.Client,s session,now int64)(summary,error){return inventoryBounded(c,s,now,maxPages)}
func inventoryBounded(c *http.Client,s session,now int64,budget int)(summary,error){
 var a summary;var terminalErr error;serials:=map[string]bool{};latest:=map[string]cert{};cursor:="";offset:=0;mode:="";reportedTotal:=-1;ambiguous:=map[string]bool{}
 for i:=0;i<budget;i++{
  q:=url.Values{"Mode":{"persistent"},"Limit":{strconv.Itoa(pageSize)},"Offset":{strconv.Itoa(offset)}};if cursor!=""{q.Set("BeginID",cursor)}
  v,e:=get(c,s,"/vpn/v1/certificate/all",q);if e!=nil{return a,e};a.Pages++;a.ReportedTotal=v.Total
  if v.Certificates==nil{return a,fmt.Errorf("missing certificate list")};rows:=*v.Certificates;if len(rows)>pageSize{return a,fmt.Errorf("page exceeds requested limit")}
  nextMode:="offset";if v.Total!=nil{if *v.Total<0||*v.Total<len(rows){return a,fmt.Errorf("invalid total")};nextMode="cursor";if reportedTotal<0{reportedTotal=*v.Total}else if reportedTotal!=*v.Total{return a,fmt.Errorf("total changed; contract uncertain")}};if mode!=""&&mode!=nextMode{return a,fmt.Errorf("pagination contract changed")};mode=nextMode
  for _,r:=range rows{if r.Mode!="persistent"||r.SerialNumber==""||r.ClientKeyFingerprint==""||serials[r.SerialNumber]{return a,fmt.Errorf("unexpected mode, missing ID or repeated serial")};serials[r.SerialNumber]=true;a.Rows++;old,ok:=latest[r.ClientKeyFingerprint];if ok{ambiguous[r.ClientKeyFingerprint]=true};if !ok||(r.ExpirationTime!=nil&&(old.ExpirationTime==nil||*r.ExpirationTime>*old.ExpirationTime)){latest[r.ClientKeyFingerprint]=r}}
  if v.Total!=nil&&a.Rows>*v.Total{return a,fmt.Errorf("observed rows exceed total")};if v.Total!=nil&&a.Rows==*v.Total{a.End="reported-total";break}
  if len(rows)<pageSize{if v.Total!=nil{a.End="short-page-total-disagrees";terminalErr=fmt.Errorf("total exceeds observed rows at end");break};a.End="short-page";break}
  if mode=="cursor"{cursor=rows[len(rows)-1].SerialNumber}else{offset+=len(rows)}
 }
 if a.End==""{a.End="page-budget";terminalErr=fmt.Errorf("page budget exhausted")};a.Distinct=len(latest);a.AmbiguousFingerprints=len(ambiguous)
 for k,r:=range latest{if ambiguous[k]{continue};if r.ExpirationTime==nil||*r.ExpirationTime<=0{a.UnknownExpiry++}else if *r.ExpirationTime<=now{a.Expired++};if r.RefreshTime==nil||*r.RefreshTime<=0{a.UnknownRefresh++};if len(r.Features)>0{a.WithFeatures++}}
 return a,terminalErr
}
func run(c *http.Client,s session,now int64)error{
 fmt.Println("Feature negotiation: NOT REQUESTED; unknown; provisioning disabled")
 a,e:=inventoryBounded(c,s,now,1);if a.End==""{return e};total:="unknown";if a.ReportedTotal!=nil{total=strconv.Itoa(*a.ReportedTotal)};fmt.Printf("ReportedTotal=%s Completeness=unproven\n",total);fmt.Printf("Pages=%d Rows=%d DistinctFingerprints=%d Expired=%d UnknownExpiry=%d UnknownRefresh=%d WithFeatures=%d AmbiguousFingerprints=%d End=%s\n",a.Pages,a.Rows,a.Distinct,a.Expired,a.UnknownExpiry,a.UnknownRefresh,a.WithFeatures,a.AmbiguousFingerprints,a.End)
 fmt.Println("Traversal observed; atomic completeness, revocation, local key possession and spare capacity unproven");return e
}
type fake struct{calls int; bodies []string; deny bool}
func(f *fake)RoundTrip(r *http.Request)(*http.Response,error){
 if r.Method!="GET"||r.URL.Host!="mail.proton.me"||r.Header.Get("Authorization")!="Bearer synthetic"||f.calls>=len(f.bodies){return nil,fmt.Errorf("unexpected fixture request")};i:=f.calls;f.calls++
 if r.URL.Path!="/api/vpn/v1/certificate/all"||r.URL.Query().Get("Mode")!="persistent"||r.URL.Query().Get("Limit")!="51"{return nil,fmt.Errorf("bad fixture scope")}
 if i==1&&r.URL.Query().Get("BeginID")!="s50"&&r.URL.Query().Get("Offset")!="51"{return nil,fmt.Errorf("bad fixture continuation")}
 status:=200;if f.deny{status=403};return &http.Response{StatusCode:status,Body:io.NopCloser(strings.NewReader(f.bodies[i])),Header:make(http.Header)},nil
}
func page(n,start int,total *int)string{rows:=[]cert{};expiry:=int64(200);for i:=start;i<start+n;i++{rows=append(rows,cert{SerialNumber:fmt.Sprintf("s%d",i),ClientKeyFingerprint:fmt.Sprintf("f%d",i),Mode:"persistent",ExpirationTime:&expiry})};b,_:=json.Marshal(envelope{Code:1000,Certificates:&rows,Total:total});return string(b)}
func selftest()error{
 total:=52;bad:=51;cases:=[]struct{name string;pages []string;deny bool;want int;fail bool}{{"empty explicit",[]string{page(0,0,nil)},false,0,false},{"cursor",[]string{page(51,0,&total),page(1,51,&total)},false,52,false},{"offset",[]string{page(51,0,nil),page(1,51,nil)},false,52,false},{"duplicate",[]string{page(51,0,&total),page(1,50,&total)},false,0,true},{"missing list",[]string{`{"Code":1000}`},false,0,true},{"denial",[]string{page(0,0,nil)},true,0,true},{"inconsistent total",[]string{page(1,0,&bad)},false,0,true},{"mode change",[]string{page(51,0,&total),page(1,51,nil)},false,0,true},{"malformed",[]string{"{"},false,0,true}}
 for _,x:=range cases{f:=&fake{bodies:x.pages,deny:x.deny};a,e:=inventory(&http.Client{Transport:f},session{UID:"fixture",AccessToken:"synthetic"},100);if (e!=nil)!=x.fail||(!x.fail&&a.Rows!=x.want)||f.calls!=len(x.pages){return fmt.Errorf("fixture failed: %s",x.name)};fmt.Println("PASS",x.name)};fmt.Println("OFFLINE FIXTURE: PASS (9 cases, no network)");return nil
}
func main(){if len(os.Args)!=2{os.Exit(1)};if os.Args[1]=="--selftest"{if selftest()!=nil{os.Exit(1)};return};if os.Args[1]!="--inventory-once"{os.Exit(1)};s,e:=readSession();if e!=nil{fmt.Println("STOP:",e);os.Exit(1)};t:=http.DefaultTransport.(*http.Transport).Clone();t.Proxy=nil;t.DisableKeepAlives=true;defer t.CloseIdleConnections();c:=&http.Client{Transport:t,Timeout:45*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}};fmt.Println("ObservationUTC="+time.Now().UTC().Format(time.RFC3339));if e=run(c,s,time.Now().Unix());e!=nil{fmt.Println("STOP:",e);os.Exit(1)};fmt.Println("inventory_only_exit=0")}
