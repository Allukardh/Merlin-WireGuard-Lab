package reconcile

import (
 "encoding/json"
 "net/netip"
 "strings"
)

// Metadata contains only bounded, normalized observation categories, not raw
// provider strings. It describes recorded features, never current eligibility.
type Metadata struct {
 ClientKeyShape, NetShield, Accelerator, NATPMP, ModerateNAT, NonstandardPorts string
 Bouncing, PeerName, PeerIP, PeerKey, Platform, NATCombination string
 UnknownFields int
}

func featureValue(raw json.RawMessage, allowed ...string) string {
 if len(raw)==0 || strings.TrimSpace(string(raw))=="null" {return "unknown"}
 v:=strings.TrimSpace(string(raw));for _,a:=range allowed{if v==a{return a}}
 return "invalid"
}
func boolFeature(raw json.RawMessage,invert bool)string{
 v:=featureValue(raw,"true","false");if v=="unknown"||v=="invalid"{return v}
 if (v=="true")!=invert{return "on"};return "off"
}
func textFeature(raw json.RawMessage, classify func(string)string)string{
 if len(raw)==0||strings.TrimSpace(string(raw))=="null"{return "unknown"}
 var s string;if json.Unmarshal(raw,&s)!=nil||s==""||strings.TrimSpace(s)!=s{return "invalid"};return classify(s)
}
func describeMetadata(client string,f map[string]json.RawMessage)Metadata{
 m:=Metadata{ClientKeyShape:"unknown",NetShield:featureValue(f["NetShieldLevel"],"0","1","2"),Accelerator:boolFeature(f["SplitTCP"],false),NATPMP:boolFeature(f["PortForwarding"],false),ModerateNAT:boolFeature(f["RandomNAT"],true),NonstandardPorts:boolFeature(f["SafeMode"],true),NATCombination:"unknown"}
 if client!=""{m.ClientKeyShape="other-present";if _,e:=decodeCanonical(client,32);e==nil{m.ClientKeyShape="base64-32"}}
 present:=func(string)string{return "present"}
 m.Bouncing=textFeature(f["Bouncing"],present);m.PeerName=textFeature(f["peerName"],present)
 m.PeerIP=textFeature(f["peerIp"],func(s string)string{a,e:=netip.ParseAddr(s);if e!=nil||a.Zone()!=""||a.Is4In6(){return "invalid"};if a.Is4(){return "ipv4"};return "ipv6"})
 m.PeerKey=textFeature(f["peerPublicKey"],func(s string)string{if _,e:=decodeCanonical(s,32);e!=nil{return "invalid"};return "base64-32"})
 m.Platform=textFeature(f["platform"],func(s string)string{if s=="Router"{return "router"};return "other"})
 if m.NATPMP=="on"&&m.ModerateNAT=="on"{m.NATCombination="conflict"}else if (m.NATPMP=="on"||m.NATPMP=="off")&&(m.ModerateNAT=="on"||m.ModerateNAT=="off"){m.NATCombination="no-conflict-observed"}
 for k:=range f{switch k{case "NetShieldLevel","SplitTCP","PortForwarding","RandomNAT","SafeMode","Bouncing","peerName","peerIp","peerPublicKey","platform":default:m.UnknownFields++}}
 return m
}
