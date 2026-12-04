package main

import (
 "fmt"
 "os"
 "strconv"
 "merlin-wireguard-lab/reconcile"
)

func main(){
 if len(os.Args)!=3||os.Args[1]!="--reconcile-once"{fmt.Println("Usage: reconcile-read --reconcile-once /absolute/native/wg");os.Exit(2)}
 fmt.Println("Feature eligibility unknown; no mutation; completeness unproven")
 out,status,e:=reconcile.RunNative(os.Args[2]);fmt.Printf("HTTP=%d API=%d\n",status.HTTP,status.API)
 if e!=nil{fmt.Println("STOP:",e);os.Exit(1)}
 total:="unknown";if out.ReportedTotal!=nil{total=strconv.Itoa(*out.ReportedTotal)}
 fmt.Printf("Rows=%d ReportedTotal=%s Completeness=%s\n",out.Rows,total,out.Completeness)
 for _,m:=range out.Matches{fmt.Printf("%s State=%s Expiry=%s Refresh=%s FeaturesPresent=%t\n",m.Slot,m.State,m.Expiry,m.Refresh,m.FeaturesPresent)}
 fmt.Println("Positive identity evidence only; reuse, renewal, capacity and eligibility unproven")
}
