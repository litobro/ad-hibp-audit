package tui

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReadEventsMergesNewest(t *testing.T) {
	root := t.TempDir()
	audit, cli, out := filepath.Join(root, "audit"), filepath.Join(root, "cli"), filepath.Join(root, "out")
	writeFile(t, audit, "events-2026-12-09.jsonl",
		`{"id":1001,"name":"audit end","severity":3,"time":"2026-12-09T01:00:00Z","fields":{"scanned":"10","errors":"0"}}`+"\n")
	writeFile(t, audit, "events-2026-12-10.jsonl",
		`{"id":1000,"name":"audit start","severity":1,"time":"2026-12-10T01:00:00Z"}`+"\n"+
			"not json\n"+
			`{"id":1001,"name":"audit end","severity":3,"time":"2026-12-10T01:30:00Z","fields":{"scanned":"6655","errors":"0"}}`+"\n")
	writeFile(t, cli, "events-2026-12-10.jsonl",
		`{"id":1900,"name":"admin action","severity":5,"time":"2026-12-10T02:00:00Z","fields":{"action":"pause","reason":"line one\nline two"}}`+"\n")
	writeFile(t, cli, "notes.txt", "ignored\n")
	// The output folder repeats an audit event: shown once.
	writeFile(t, out, "events-2026-12-10.jsonl",
		`{"id":1001,"name":"audit end","severity":3,"time":"2026-12-10T01:30:00Z","fields":{"scanned":"6655","errors":"0"}}`+"\n")

	rows, err := ReadEvents([]string{audit, cli, out, filepath.Join(root, "missing")}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows = %+v", rows)
	}
	// Newest first.
	if rows[0].ID != 1900 || rows[1].ID != 1001 || rows[2].ID != 1000 {
		t.Fatalf("order = %+v", rows)
	}
	if rows[1].Summary != "errors=0 scanned=6655" || rows[1].Severity != 3 || rows[1].Name != "audit end" {
		t.Fatalf("row = %+v", rows[1])
	}
	if strings.Contains(rows[0].Summary, "\n") || !strings.Contains(rows[0].Summary, "reason=line one line two") {
		t.Fatalf("summary = %q", rows[0].Summary)
	}

	all, err := ReadEvents([]string{audit, cli, out}, 10)
	if err != nil || len(all) != 4 {
		t.Fatalf("all = %+v, %v", all, err)
	}
}

func TestReadEventsSkipsUnreadableFolder(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	root := t.TempDir()
	good, bad := filepath.Join(root, "good"), filepath.Join(root, "bad")
	writeFile(t, good, "events-2026-12-10.jsonl", `{"id":1001,"name":"audit end","severity":3,"time":"2026-12-10T01:30:00Z"}`+"\n")
	writeFile(t, bad, "events-2026-12-10.jsonl", `{"id":1002,"name":"x","severity":3,"time":"2026-12-10T01:30:00Z"}`+"\n")
	if err := os.Chmod(bad, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(bad, 0o700) })
	rows, err := ReadEvents([]string{good, bad}, 10)
	var p *Partial
	if !errors.As(err, &p) || len(p.Notes) != 1 || !strings.Contains(p.Notes[0], bad) {
		t.Fatalf("err = %v", err)
	}
	if len(rows) != 1 || rows[0].ID != 1001 {
		t.Fatalf("rows = %+v", rows)
	}
}
