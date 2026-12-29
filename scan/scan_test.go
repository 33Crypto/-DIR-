package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindsWithoutValue(t *testing.T) {
	dir := t.TempDir()
	val := "ghp_" + strings.Repeat("A", 36)
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("ok\ntoken = \""+val+"\"\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "b.txt"), []byte("nothing here\n"), 0o600)
	os.MkdirAll(filepath.Join(dir, ".lock33"), 0o700)
	os.WriteFile(filepath.Join(dir, ".lock33", "v"), []byte(val), 0o600)
	f, err := Tree(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(f) != 1 || f[0].Line != 2 || !strings.HasSuffix(f[0].Path, "a.txt") {
		t.Fatalf("got %+v", f)
	}
	if strings.Contains(f[0].Rule, val) || strings.Contains(f[0].Path, val) {
		t.Fatal("finding leaked the value")
	}
}

func TestAllowMarker(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.go")
	os.WriteFile(p, []byte(`password = "examplepassword" // dir:allow`+"\n"), 0o600)
	if f := File(p); len(f) != 0 {
		t.Fatalf("got %+v", f)
	}
}
