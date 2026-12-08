package config

import "testing"

func TestEveryKeyClassified(t *testing.T) {
	for _, p := range LeafPaths() {
		if _, ok := readerTable[p]; !ok {
			t.Errorf("unclassified config key %s", p)
		}
	}
	for p := range readerTable {
		found := false
		for _, l := range LeafPaths() {
			found = found || l == p
		}
		if !found {
			t.Errorf("table entry %s is not a config key", p)
		}
	}
}

func TestReplicateRestartsSync(t *testing.T) {
	if !NeedsSyncRestart([]KeyChange{{Path: "domains[0].dc.replicate"}}) {
		t.Fatal()
	}
	if NeedsSyncRestart([]KeyChange{{Path: "domains[0].audit.grace_days"}}) {
		t.Fatal("audit-only key")
	}
	if NeedsSyncRestart(nil) {
		t.Fatal("no changes")
	}
}

func TestReaderOf(t *testing.T) {
	if ReaderOf("domains[0].shadow[1].include[0].ou") != ReaderSync {
		t.Fatal("nested index")
	}
	if ReaderOf("domains[0].audit.scope[3]") != ReaderBoth {
		t.Fatal("scope")
	}
	if ReaderOf("no.such.key") != ReaderBoth {
		t.Fatal("unknown must be both")
	}
}
