// L01 read-only regional audit. Own Lab session; no login, refresh or tunnel changes.
package main
import (
 "encoding/json"; "fmt"; "io"; "net/http"; "net"; "os"; "sort"; "strings"; "syscall"; "time"
)
const root="/opt/merlin-wireguard-lab/go-auth-05/session.json"
const origin="https://mail.proton.me/api"
const catalog="/vpn/v1/logicals?SecureCoreFilter=all&WithState=true"
const loads="/vpn/v1/loads"
const limit=16<<20
type session struct{UID,AccessToken,RefreshToken string}
type peer struct{ID,EntryIP,Label,X25519PublicKey string}
type logical struct{ID,Name,ExitCountry,EntryCountry,HostCountry string; Tier,Features,Load,Status *int; Score *float64; Servers []peer}
type envelope struct{Code int; LogicalServers []logical; ResponseMetadata *struct{ListIsTruncated *bool}}
func loadSession()(session,error){
 var s session
 fd,e:=syscall.Open(root,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0);if e!=nil{return s,e}
 f:=os.NewFile(uintptr(fd),"session");defer f.Close();var st syscall.Stat_t
 if syscall.Fstat(fd,&st)!=nil||st.Mode&syscall.S_IFMT!=syscall.S_IFREG||st.Mode&0777!=0600||st.Uid!=uint32(os.Geteuid())||st.Size<1||st.Size>65536{return s,fmt.Errorf("unsafe session")}
 d:=json.NewDecoder(io.LimitReader(f,65537));if d.Decode(&s)!=nil{return s,fmt.Errorf("invalid session")};var extra any;if d.Decode(&extra)!=io.EOF{return s,fmt.Errorf("invalid session tail")}
 for _,v:=range []string{s.UID,s.AccessToken,s.RefreshToken}{if v==""||strings.ContainsAny(v,"\r\n\x00"){return s,fmt.Errorf("invalid session fields")}}
 return s,nil
}
func get(c *http.Client,s session,path string)(envelope,error){
 var v envelope;if path!=catalog&&path!=loads{return v,fmt.Errorf("path outside scope")}
 req,e:=http.NewRequest("GET",origin+path,nil);if e!=nil{return v,e};req.Header.Set("x-pm-appversion","Other_0.1.0");req.Header.Set("x-pm-uid",s.UID);req.Header.Set("Authorization","Bearer "+s.AccessToken);req.Header.Set("Accept","application/json")
 r,e:=c.Do(req);if e!=nil{return v,fmt.Errorf("transport error")};defer r.Body.Close();fmt.Printf("HTTP=%d ObservedUTC=%s\n",r.StatusCode,time.Now().UTC().Format(time.RFC3339))
 for _,k:=range []string{"Date","Last-Modified"}{if t,e:=http.ParseTime(r.Header.Get(k));e==nil{fmt.Printf("%s=%s\n",k,t.UTC().Format(time.RFC3339))}else{fmt.Printf("%s=unknown\n",k)}}
 start:=time.Now();raw,e:=io.ReadAll(io.LimitReader(r.Body,limit+1));defer func(){for i:=range raw{raw[i]=0}}();fmt.Printf("Body_bytes=%d Read_ms=%d AutoDecompressed=%t\n",len(raw),time.Since(start).Milliseconds(),r.Uncompressed)
 if e!=nil{if e==io.ErrUnexpectedEOF{return v,fmt.Errorf("unexpected EOF")};if ne,ok:=e.(net.Error);ok&&ne.Timeout(){return v,fmt.Errorf("timeout")};return v,fmt.Errorf("body read error")};if len(raw)>limit{return v,fmt.Errorf("body size limit")}
 if json.Unmarshal(raw,&v)!=nil{return v,fmt.Errorf("invalid JSON")};fmt.Printf("API code=%d\n",v.Code);if r.StatusCode!=200||v.Code!=1000||len(v.LogicalServers)==0{return v,fmt.Errorf("access denied or empty result")};return v,nil
}
// ISO 3166-1 codes for geographic Americas, including territories. Exit country is not physical location.
const south=" AR BO BR CL CO EC FK GF GY PE PY SR UY VE "
const americas=south+" AG AI AW BB BL BM BQ BS BZ CA CR CU CW DM DO GD GL GP GT HN HT JM KN KY LC MF MQ MS MX NI PA PM PR SV SX TC TT US VC VG VI "
func region(code string)string{if len(code)!=2{return ""};if strings.Contains(south," "+code+" "){return "South"};if strings.Contains(americas," "+code+" "){return "OtherAmericas"};return ""}
type stats struct{n,ipv6,p2p,both,stream,hostUnknown,hostOutside,labelPresent int; ingress,bothIngress map[string]bool}
func add(m map[string]*stats,l logical){
 k:=l.ExitCountry;t:=m[k];if t==nil{t=&stats{ingress:map[string]bool{},bothIngress:map[string]bool{}};m[k]=t};t.n++;f:=*l.Features;if f&16!=0{t.ipv6++};if f&4!=0{t.p2p++};if f&20==20{t.both++};if f&8!=0{t.stream++};if l.HostCountry==""{t.hostUnknown++}else if region(l.HostCountry)==""{t.hostOutside++};label:=false
 for _,p:=range l.Servers{if net.ParseIP(p.EntryIP)!=nil&&p.ID!=""&&p.X25519PublicKey!=""{t.ingress[p.EntryIP]=true;if f&20==20{t.bothIngress[p.EntryIP]=true};if p.Label!=""{label=true}}};if label{t.labelPresent++}
}
func audit(v,w envelope)error{
 by:=map[string]logical{};for _,l:=range v.LogicalServers{if l.ID==""{return fmt.Errorf("missing ID")};if _,ok:=by[l.ID];ok{return fmt.Errorf("duplicate catalogue ID")};by[l.ID]=l}
 seen:=map[string]bool{};m:=map[string]*stats{};changed,eligible:=0,0
 for _,s:=range w.LogicalServers{l,ok:=by[s.ID];if !ok||seen[s.ID]||s.Load==nil||*s.Load<0||*s.Load>100||s.Status==nil||(*s.Status!=0&&*s.Status!=1)||s.Score==nil{return fmt.Errorf("unmatched or invalid loads")};seen[s.ID]=true;if l.Load!=nil&&*l.Load!=*s.Load{changed++};if region(l.ExitCountry)!=""&&l.EntryCountry==l.ExitCountry&&l.Tier!=nil&&*l.Tier==2&&l.Features!=nil&&*l.Features&1==0&&*s.Status==1{add(m,l);eligible++}}
 if len(seen)!=len(by){return fmt.Errorf("missing loads")};fmt.Printf("Logicals=%d Matched=%d Loads_changed=%d\n",len(by),len(seen),changed);if v.ResponseMetadata!=nil&&v.ResponseMetadata.ListIsTruncated!=nil{fmt.Printf("ListIsTruncated=%t\n",*v.ResponseMetadata.ListIsTruncated)}else{fmt.Println("ListIsTruncated=unknown")}
 fmt.Println("=== AMERICAS: online tier2 direct logicals; capabilities, not final WGC eligibility ===");fmt.Println("CC Region Logical IPv6 P2P Both Streaming Ingress BothIngress LabelPresent HostUnknown HostOutsideAmericas")
 keys:=[]string{};for k:=range m{keys=append(keys,k)};sort.Strings(keys);for _,k:=range keys{t:=m[k];fmt.Printf("%s %s %d %d %d %d %d %d %d %d %d %d\n",k,region(k),t.n,t.ipv6,t.p2p,t.both,t.stream,len(t.ingress),len(t.bothIngress),t.labelPresent,t.hostUnknown,t.hostOutside)};fmt.Printf("Regional_logicals=%d Regional_countries=%d\n",eligible,len(m));fmt.Println("No latency, throughput, port forwarding or physical-host proof; v1 freshness/revision unknown")
 if eligible==0{return fmt.Errorf("no regional candidates")};return nil
}
func run(c *http.Client,s session)error{fmt.Println("=== CATALOGUE ===");v,e:=get(c,s,catalog);if e!=nil{return e};fmt.Println("=== LOADS ===");w,e:=get(c,s,loads);if e!=nil{return e};return audit(v,w)}
func ptr(n int)*int{return &n};func selftest()error{
 score:=1.0;l:=logical{ID:"a",ExitCountry:"BR",EntryCountry:"BR",Tier:ptr(2),Features:ptr(20),Load:ptr(30),Servers:[]peer{{ID:"p",EntryIP:"192.0.2.1",Label:"0",X25519PublicKey:"fake"}}};v:=envelope{LogicalServers:[]logical{l}};w:=envelope{LogicalServers:[]logical{{ID:"a",Load:ptr(40),Status:ptr(1),Score:&score}}};if audit(v,w)!=nil{return fmt.Errorf("valid fixture")};w.LogicalServers[0].ID="b";if audit(v,w)==nil{return fmt.Errorf("missing ID fixture")};w.LogicalServers[0].ID="a";w.LogicalServers[0].Load=ptr(101);if audit(v,w)==nil{return fmt.Errorf("invalid load fixture")};if region("PY")!="South"||region("US")!="OtherAmericas"||region("DE")!=""||region("")!=""{return fmt.Errorf("region fixture")};m:=map[string]*stats{};add(m,l);if m["BR"].both!=1||len(m["BR"].bothIngress)!=1||m["BR"].labelPresent!=1{return fmt.Errorf("feature fixture")};fmt.Println("OFFLINE FIXTURE: PASS (5 checks, no network)");return nil
}
func main(){if len(os.Args)!=2{os.Exit(1)};if os.Args[1]=="--selftest"{if e:=selftest();e!=nil{fmt.Println("STOP:",e);os.Exit(1)};return};if os.Args[1]!="--read-once"{os.Exit(1)};s,e:=loadSession();if e!=nil{fmt.Println("STOP: session unavailable");os.Exit(1)};fmt.Println("Local session reload: PASS");t:=http.DefaultTransport.(*http.Transport).Clone();t.Proxy=nil;t.DisableKeepAlives=true;defer t.CloseIdleConnections();c:=&http.Client{Transport:t,Timeout:60*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}};if e=run(c,s);e!=nil{fmt.Println("STOP:",e);os.Exit(1)};fmt.Println("regional_audit_exit=0")}
