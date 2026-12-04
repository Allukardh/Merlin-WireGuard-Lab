package main

import (
 "encoding/json"
 "fmt"
 "io"
 "merlin-wireguard-lab/reconcile"
)

func runStored(args []string,r io.Reader,w io.Writer,observe func(string)(reconcile.Observation,reconcile.PageStatus,error))int{
 if len(args)!=1||args[0]!="--stored-once"{fmt.Fprintln(w,"Usage: reconcile-read --stored-once < derived-public-key.txt");return 2}
 key,e:=reconcile.ReadStoredPublic(r);if e!=nil{fmt.Fprintln(w,"STOP: invalid public input; no request");return 2}
 fmt.Fprintln(w,"Stored public identity only; active state, eligibility and completeness unproven")
 out,status,e:=observe(key);fmt.Fprintf(w,"HTTP=%d API=%d\n",status.HTTP,status.API)
 if e!=nil{fmt.Fprintln(w,"STOP: observation unavailable; no retry");return 1}
 if e:=json.NewEncoder(w).Encode(out);e!=nil{return 1}
 return 0
}
