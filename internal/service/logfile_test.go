package service

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServiceLogPaths(t *testing.T) {
	p := Paths{Root: "root"}
	if got := p.Logs("sync"); got != filepath.Join("root", "logs", "sync") {
		t.Fatalf("Logs(sync) = %q", got)
	}
	if got := p.Logs("audit"); got != filepath.Join("root", "logs", "audit") {
		t.Fatalf("Logs(audit) = %q", got)
	}
}

func TestDriftPaths(t *testing.T) {
	p := Paths{Root: "root"}
	if got := p.Desired(); got != filepath.Join("root", "state", "desired.json") {
		t.Fatalf("Desired() = %q", got)
	}
	if got := p.DriftState(); got != filepath.Join("root", "state", "sync", "drift.json") {
		t.Fatalf("DriftState() = %q", got)
	}
}

func TestRotatingLogWritesUTCLinesAndMirrors(t *testing.T) {
	dir := t.TempDir()
	var mirror bytes.Buffer
	l := newRotatingLog(filepath.Join(dir, logName), 1<<20, 3, &mirror)
	l.now = func() time.Time { return time.Date(2026, 12, 7, 3, 4, 5, 0, time.FixedZone("PST", -8*3600)) }
	l.Printf("sync: rule %d aborted: %s", 0, "ldap_error")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, logName))
	if err != nil {
		t.Fatal(err)
	}
	want := "2026-12-07T11:04:05.000Z sync: rule 0 aborted: ldap_error\n"
	if string(b) != want {
		t.Fatalf("file %q, want %q", b, want)
	}
	if !strings.Contains(mirror.String(), want) {
		t.Fatalf("stderr mirror %q", mirror.String())
	}
}

func TestRotatingLogRotatesBySizeKeepingThreeFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, logName)
	l := newRotatingLog(path, 100, 3, nil)
	for i := 0; i < 40; i++ {
		l.Printf("line %02d %s", i, strings.Repeat("x", 20))
	}
	l.Close()
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "service.log,service.log.1,service.log.2" {
		t.Fatalf("files %v", names)
	}
	for _, n := range names {
		st, _ := os.Stat(filepath.Join(dir, n))
		if st.Size() > 100 {
			t.Fatalf("%s is %d bytes, cap 100", n, st.Size())
		}
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "line 39") {
		t.Fatalf("newest line not in the current file: %q", b)
	}
}

func TestRotatingLogMissingFolderDoesNotFail(t *testing.T) {
	l := newRotatingLog(filepath.Join(t.TempDir(), "absent", logName), 100, 3, nil)
	l.Printf("nothing breaks")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}
