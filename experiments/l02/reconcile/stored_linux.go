package reconcile

import (
 "net/http"
 "time"
)

// RunStored uses the same existing read-only inventory contract. The supplied
// key is used locally only, not placed in a URL, header or request body.
func RunStored(key string)(Observation,PageStatus,error){
 var status PageStatus
 t:=http.DefaultTransport.(*http.Transport).Clone();t.Proxy=nil;t.DisableKeepAlives=true;defer t.CloseIdleConnections()
 c:=inventoryClient(t)
 out,e:=ObserveStored(key,func()(Page,error){s,e:=readSessionAt(sessionPath);if e!=nil{return Page{},e};p,e:=fetchPage(c,s);status=PageStatus{p.HTTP,p.API};return p,e},time.Now().Unix());return out,status,e
}
