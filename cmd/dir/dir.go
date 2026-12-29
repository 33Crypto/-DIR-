// Command DIR is the LOCK33 DIR gate: every module passes it before a
// #Commit or #Push.
//
//	DIR [dir ...]        (default: current directory)
//
// For each dir it runs, in order:
//  1. gofmt -l        (Go modules only)
//  2. go vet ./...    (Go modules only)
//  3. go test ./...   (Go modules only)
//  4. secret scan     (every dir; reports path:line and rule, never the value)
//
// Exit status 0 means every dir passed; 1 means at least one step failed.
package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/33Crypto/-DIR-/scan"
)

func main() {
	dirs := os.Args[1:]
	if len(dirs) == 0 {
		dirs = []string{"."}
	}
	failed := false
	for _, d := range dirs {
		if !checkDirectory(d) {
			failed = true
		}
	}
	if failed {
		fmt.Println("DIR: FAIL")
		os.Exit(1)
	}
	fmt.Println("DIR: PASS")
}

func checkDirectory(dir string) bool {
	abs, _ := filepath.Abs(dir)
	fmt.Printf("== %s\n", abs)
	ok := true
	if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
		ok = step(dir, "gofmt", func(out []byte, err error) bool {
			return err == nil && len(bytes.TrimSpace(out)) == 0
		}, "gofmt", "-l", ".") && ok
		ok = step(dir, "go vet", nil, "go", "vet", "./...") && ok
		ok = step(dir, "go test", nil, "go", "test", "./...") && ok
	} else {
		fmt.Println("   go steps   skipped (no go.mod)")
	}
	findings, err := scan.Tree(dir)
	switch {
	case err != nil:
		fmt.Printf("   secrets    FAIL (%v)\n", err)
		ok = false
	case len(findings) > 0:
		fmt.Printf("   secrets    FAIL (%d found; values not shown)\n", len(findings))
		for _, f := range findings {
			rel, _ := filepath.Rel(dir, f.Path)
			fmt.Printf("      %s:%d  %s\n", rel, f.Line, f.Rule)
		}
		ok = false
	default:
		fmt.Println("   secrets    ok")
	}
	return ok
}

func step(dir, name string, pass func([]byte, error) bool, cmd string, args ...string) bool {
	c := exec.Command(cmd, args...)
	c.Dir = dir
	out, err := c.CombinedOutput()
	good := err == nil
	if pass != nil {
		good = pass(out, err)
	}
	if good {
		fmt.Printf("   %-10s ok\n", name)
		return true
	}
	fmt.Printf("   %-10s FAIL\n", name)
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l != "" {
			fmt.Printf("      %s\n", l)
		}
	}
	return false
}
