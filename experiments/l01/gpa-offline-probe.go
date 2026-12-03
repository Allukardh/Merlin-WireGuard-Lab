package main
import ("context"; "encoding/json"; "errors"; "fmt"; "io"; "net/http"; "os"; "runtime"; "strings"; "time"; proton "github.com/ProtonMail/go-proton-api")
type fixture struct { calls int }
func (f *fixture) RoundTrip(r *http.Request) (*http.Response,error) {
 f.calls++
 if r.URL.Host != "example.invalid" || r.Method != "POST" || r.URL.Path != "/auth/v4/info" { return nil,errors.New("unexpected fixture request") }
 body := "{\"Code\":9001,\"Error\":\"Offline fixture\",\"Details\":{\"Methods\":[\"captcha\"]}}"
 return &http.Response{StatusCode:422, Status:"422 Unprocessable Entity", Header:http.Header{"Content-Type":[]string{"application/json"},"Date":[]string{"Wed, 02 Dec 2026 12:00:00 GMT"}}, Body:io.NopCloser(strings.NewReader(body)), Request:r},nil
}
func check(name string, ok bool) { if !ok {fmt.Println(name+": FAIL");os.Exit(1)};fmt.Println(name+": PASS") }
func main() {
 fmt.Printf("Runtime: %s/%s\n",runtime.GOOS,runtime.GOARCH)
 f:=&fixture{}
 m:=proton.New(proton.WithHostURL("https://example.invalid"),proton.WithTransport(f),proton.WithRetryCount(0))
 defer m.Close()
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 client,_,err:=m.NewClientWithLogin(ctx,"offline-fixture",[]byte("dummy"))
 check("No client created",client==nil && err!=nil)
 var api *proton.APIError
 check("Typed API error",errors.As(err,&api) && api!=nil)
 check("Challenge status and code",api.Status==422 && api.IsHVError() && api.Code==9001)
 var details struct { Methods []string }
 check("Challenge details",json.Unmarshal(api.Details,&details)==nil && len(details.Methods)==1 && details.Methods[0]=="captcha")
 check("Exactly one simulated request",f.calls==1)
 fmt.Println("=== GPA OFFLINE END ===")
}
