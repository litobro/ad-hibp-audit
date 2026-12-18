package service

import (
	"path/filepath"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/plan"
)

func TestPSOPaths(t *testing.T) {
	p := Paths{Root: filepath.Join("r")}
	for got, want := range map[string]string{
		p.PSODir():         filepath.Join("r", "state", "pso"),
		p.PSOStaged():      filepath.Join("r", "state", "pso", "staged.json"),
		p.PSODue():         filepath.Join("r", "state", "pso", "due.json"),
		p.PSOResults():     filepath.Join("r", "state", "pso", "results.jsonl"),
		p.PSOPause():       filepath.Join("r", "state", "pso", "pause.json"),
		p.PSOEvents():      filepath.Join("r", "events", "pso"),
		p.PSORelayCursor(): filepath.Join("r", "state", "sync", "relay-pso.cursor"),
	} {
		if got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
	for _, name := range []string{PSOServiceName, plan.PSOService} {
		if name != "adhibp-pso" {
			t.Errorf("PSOServiceName %q, plan.PSOService %q", PSOServiceName, plan.PSOService)
		}
	}
}
