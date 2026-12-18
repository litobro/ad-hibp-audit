package cli

import (
	"strings"
	"testing"
)

// C1: adhibp-sync adds its start-pso job and the PSO relay only when
// policies.staging is on at its start, so an apply that turns staging on
// (or off) restarts it.
func TestApplyStagingTogglesRestartSync(t *testing.T) {
	h := installed(t)
	h.syncRestarts = 0
	h.writeStagingConfig(nil)
	if code := h.apply("staging on"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if h.syncRestarts != 1 || !strings.Contains(h.out.String(), "domains[0].policies.staging") {
		t.Fatalf("staging on: restarts %d\n%s", h.syncRestarts, h.out.String())
	}
	h.syncRestarts = 0
	h.editConfig("staging: true", "staging: false")
	if code := h.apply("staging off"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if h.syncRestarts != 1 || !strings.Contains(h.out.String(), "domains[0].policies.staging") {
		t.Fatalf("staging off: restarts %d\n%s", h.syncRestarts, h.out.String())
	}
}
