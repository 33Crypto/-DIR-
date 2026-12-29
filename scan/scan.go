// Package scan looks for secret-looking text in a tree. It reports only the
// file path, line number, and rule name, never the matched value.
package scan

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Finding is one secret-looking line. It never carries the value.
type Finding struct {
	Path string
	Line int
	Rule string
}

type rule struct {
	name string
	re   *regexp.Regexp
}

var rules = []rule{
	{"private key block", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"GitHub token", regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b`)},
	{"AWS access key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"Slack token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`)},
	{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`)},
	{"Stripe secret key", regexp.MustCompile(`\b[rs]k_live_[0-9A-Za-z]{20,}\b`)},
	{"assigned secret", regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|token|private[_-]?key)\b\s*[:=]\s*["'][^"'\s]{8,}["']`)},
}

// Skipped directories: version control, dependencies, and the vault's own
// data folder, which DIR must never open.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "__pycache__": true,
	".lock33": true, ".venv": true,
}

var binaryExt = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true,
	".zip": true, ".zst": true, ".gz": true, ".tar": true, ".pdf": true, ".docx": true,
	".pyc": true, ".exe": true, ".so": true, ".pack": true, ".idx": true, ".rev": true,
}

const maxSize = 2 << 20 // 2 MiB

// Tree scans root and returns findings sorted by walk order.
func Tree(root string) ([]Finding, error) {
	var out []Finding
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		if binaryExt[strings.ToLower(filepath.Ext(p))] || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		if info, e := d.Info(); e != nil || info.Size() > maxSize || !info.Mode().IsRegular() {
			return nil
		}
		out = append(out, File(p)...)
		return nil
	})
	return out, err
}

// File scans one file.
func File(p string) []Finding {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if strings.IndexByte(line, 0) >= 0 {
			return nil // binary
		}
		if strings.Contains(line, "dir:allow") {
			continue
		}
		for _, r := range rules {
			if r.re.MatchString(line) {
				out = append(out, Finding{Path: p, Line: n, Rule: r.name})
				break
			}
		}
	}
	return out
}
