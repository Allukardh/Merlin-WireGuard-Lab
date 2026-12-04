package main

import (
 "fmt"
 "io"
 "os"
 "strconv"
 "merlin-wireguard-lab/reconcile"
)

func run(args []string,w io.Writer,observe func(string)(reconcile.Observation,reconcile.PageStatus,error))int{
 if len(args)!=2||args[0]!="--reconcile-once"{fmt.Fprintln(w,"Usage: reconcile-read --reconcile-once /absolute/native/wg");return 2}
 fmt.Fprintln(w,"Feature eligibility unknown; no mutation; completeness unproven")
 out,status,e:=observe(args[1]);fmt.Fprintf(w,"HTTP=%d API=%d\n",status.HTTP,status.API)
 if e!=nil{fmt.Fprintln(w,"STOP: observation unavailable; no retry");return 1}
 total:="unknown";if out.ReportedTotal!=nil{total=strconv.Itoa(*out.ReportedTotal)}
 fmt.Fprintf(w,"Rows=%d ReportedTotal=%s Completeness=%s\n",out.Rows,total,out.Completeness)
 for _,m:=range out.Matches{fmt.Fprintf(w,"%s State=%s Expiry=%s Refresh=%s FeaturesPresent=%t\n",m.Slot,m.State,m.Expiry,m.Refresh,m.FeaturesPresent);if m.State=="positive-match"{x:=m.Metadata;fmt.Fprintf(w,"  Recorded NetShield=%s Accelerator=%s NATPMP=%s ModerateNAT=%s NonstandardPorts=%s NATCombination=%s ClientKeyShape=%s Bouncing=%s PeerName=%s PeerIP=%s PeerKey=%s Platform=%s UnknownFields=%d\n",x.NetShield,x.Accelerator,x.NATPMP,x.ModerateNAT,x.NonstandardPorts,x.NATCombination,x.ClientKeyShape,x.Bouncing,x.PeerName,x.PeerIP,x.PeerKey,x.Platform,x.UnknownFields)}}
 fmt.Fprintln(w,"Positive identity evidence only; reuse, renewal, capacity and eligibility unproven")
 return 0
}
func main(){if len(os.Args)>1&&os.Args[1]=="--stored-once"{os.Exit(runStored(os.Args[1:],os.Stdin,os.Stdout,reconcile.RunStored))};os.Exit(run(os.Args[1:],os.Stdout,reconcile.RunNative))}
