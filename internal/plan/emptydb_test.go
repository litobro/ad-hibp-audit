package plan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/state"
)

// TestEmptyWALDatabaseNeedsNoJournal proves the pre-created database opens,
// migrates and accepts writes when the directory forbids creating new
// files and only the pre-created -wal and -shm exist: no rollback journal
// is ever needed.
func TestEmptyWALDatabaseNeedsNoJournal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	for name, b := range map[string][]byte{"audit.db": emptyWALDatabase(), "audit.db-wal": nil, "audit.db-shm": nil,
		"state.db": emptyWALDatabase(), "state.db-wal": nil, "state.db-shm": nil} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })

	a, err := state.OpenAudit(filepath.Join(dir, "audit.db"), false)
	if err != nil {
		t.Fatalf("open audit.db: %v", err)
	}
	if _, _, err := a.Mode(); err != nil {
		t.Fatalf("read after migrate: %v", err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := state.OpenState(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatalf("open state.db: %v", err)
	}
	if err := s.Register("group", "G", [16]byte{1}, false); err != nil {
		t.Fatalf("write: %v", err)
	}
	s.Close()
	ro, err := state.OpenAudit(filepath.Join(dir, "audit.db"), true)
	if err != nil {
		t.Fatalf("read-only open: %v", err)
	}
	if _, _, err := ro.Mode(); err != nil {
		t.Fatalf("read-only read: %v", err)
	}
	ro.Close()
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if filepath.Ext(e.Name()) == ".db-journal" {
			t.Fatalf("journal created: %s", e.Name())
		}
	}
}
