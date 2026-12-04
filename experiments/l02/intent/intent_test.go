// Offline filesystem experiment. No provider, router or transmission code.
package intent

import (
 "errors"
 "os"
 "path/filepath"
 "sync"
 "sync/atomic"
 "testing"
)

// Reserve the one-shot attempt before any hypothetical remote effect.
// A pre-existing marker, including an empty or corrupt one, blocks replay.
// Any failure is a hold, never permission to remove the marker or retry.
func reserve(dir string) error {
 f, err := os.OpenFile(filepath.Join(dir,"attempt"),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if err != nil { return errors.New("attempt held") }
 _, w := f.WriteString("reserved-v1\n")
 s := f.Sync()
 c := f.Close()
 if w != nil || s != nil || c != nil { return errors.New("attempt durability uncertain") }
 d, err := os.Open(dir)
 if err != nil { return errors.New("directory durability uncertain") }
 s = d.Sync(); c = d.Close()
 if s != nil || c != nil { return errors.New("directory durability uncertain") }
 return nil
}

func TestReservation(t *testing.T) {
 t.Run("fresh and restart",func(t *testing.T){
  d:=t.TempDir()
  if err:=reserve(d);err!=nil{t.Fatal(err)}
  p:=filepath.Join(d,"attempt")
  b,e:=os.ReadFile(p);if e!=nil||string(b)!="reserved-v1\n"{t.Fatal("missing marker")}
  st,e:=os.Stat(p);if e!=nil||st.Mode().Perm()!=0600{t.Fatal("mode")}
  if reserve(d)==nil{t.Fatal("replayed")}
  b,e=os.ReadFile(p);if e!=nil||string(b)!="reserved-v1\n"{t.Fatal("marker changed")}
 })
 t.Run("concurrent callers",func(t *testing.T){
  d:=t.TempDir();var wins atomic.Int32;var wg sync.WaitGroup
  for i:=0;i<32;i++{wg.Add(1);go func(){defer wg.Done();if reserve(d)==nil{wins.Add(1)}}()};wg.Wait()
  if wins.Load()!=1{t.Fatalf("winners=%d",wins.Load())}
 })
 for _,v:=range []string{"","partial","unexpected"}{t.Run("existing marker "+v,func(t *testing.T){
  d:=t.TempDir();p:=filepath.Join(d,"attempt");if e:=os.WriteFile(p,[]byte(v),0600);e!=nil{t.Fatal(e)}
  if reserve(d)==nil{t.Fatal("replayed")};b,e:=os.ReadFile(p);if e!=nil||string(b)!=v{t.Fatal("overwritten")}
 })}
 t.Run("symlink",func(t *testing.T){
  d:=t.TempDir();target:=filepath.Join(d,"target");if e:=os.Symlink(target,filepath.Join(d,"attempt"));e!=nil{t.Fatal(e)}
  if reserve(d)==nil{t.Fatal("followed symlink")};if _,e:=os.Stat(target);!os.IsNotExist(e){t.Fatal("target created")}
 })
 t.Run("directory marker",func(t *testing.T){d:=t.TempDir();if e:=os.Mkdir(filepath.Join(d,"attempt"),0700);e!=nil{t.Fatal(e)};if reserve(d)==nil{t.Fatal("replaced directory")}})
 t.Run("missing parent",func(t *testing.T){if reserve(filepath.Join(t.TempDir(),"missing"))==nil{t.Fatal("accepted missing parent")}})
}
