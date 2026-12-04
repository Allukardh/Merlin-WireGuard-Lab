package reconcile

import (
 "encoding/json"
 "strings"
 "testing"
)

func TestMetadata(t *testing.T){
 cases:=[]struct{name,body,client string;check func(Metadata)bool}{
  {"missing",`{}`,"",func(m Metadata)bool{return m.NetShield=="unknown"&&m.ModerateNAT=="unknown"&&m.ClientKeyShape=="unknown"}},
  {"explicit values",`{"NetShieldLevel":0,"SplitTCP":true,"PortForwarding":true,"RandomNAT":true,"SafeMode":false,"Bouncing":"0","platform":"Router"}`,pk,func(m Metadata)bool{return m.NetShield=="0"&&m.Accelerator=="on"&&m.NATPMP=="on"&&m.ModerateNAT=="off"&&m.NonstandardPorts=="on"&&m.Bouncing=="present"&&m.Platform=="router"&&m.ClientKeyShape=="base64-32"&&m.NATCombination=="no-conflict-observed"}},
  {"conflict",`{"PortForwarding":true,"RandomNAT":false}`,"opaque-client",func(m Metadata)bool{return m.NATCombination=="conflict"&&m.ClientKeyShape=="other-present"}},
  {"wrong types",`{"NetShieldLevel":"2","SplitTCP":1,"Bouncing":0,"peerIp":true,"platform":[]}`,"",func(m Metadata)bool{return m.NetShield=="invalid"&&m.Accelerator=="invalid"&&m.Bouncing=="invalid"&&m.PeerIP=="invalid"&&m.Platform=="invalid"}},
  {"null and false",`{"NetShieldLevel":null,"SplitTCP":false,"RandomNAT":null}`,"",func(m Metadata)bool{return m.NetShield=="unknown"&&m.Accelerator=="off"&&m.ModerateNAT=="unknown"}},
  {"peer metadata",`{"peerName":"synthetic-hidden-name","peerIp":"192.0.2.1","peerPublicKey":"`+pk+`","future-hidden-field":"synthetic-hidden-value"}`,"",func(m Metadata)bool{return m.PeerName=="present"&&m.PeerIP=="ipv4"&&m.PeerKey=="base64-32"&&m.UnknownFields==1}},
  {"ipv6 peer",`{"peerIp":"2001:db8::1","peerPublicKey":"invalid"}`,"",func(m Metadata)bool{return m.PeerIP=="ipv6"&&m.PeerKey=="invalid"}},
  {"ipv6 zone held",`{"peerIp":"fe80::1%eth0"}`,"",func(m Metadata)bool{return m.PeerIP=="invalid"}},
  {"mapped address held",`{"peerIp":"::ffff:192.0.2.1"}`,"",func(m Metadata)bool{return m.PeerIP=="invalid"}},
 }
 for _,c:=range cases{t.Run(c.name,func(t *testing.T){var f map[string]json.RawMessage;if e:=json.Unmarshal([]byte(c.body),&f);e!=nil{t.Fatal(e)};m:=describeMetadata(c.client,f);if !c.check(m){t.Fatal("classification")};b,_:=json.Marshal(m);for _,raw:=range []string{pk,"opaque-client","synthetic-hidden","192.0.2.1","2001:db8::1"}{if strings.Contains(string(b),raw){t.Fatal("raw metadata emitted")}}})}
}
