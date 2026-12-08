package cli

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

func (h *harness) rollback(in string, args ...string) int {
	h.t.Helper()
	h.reset()
	h.e.in = strings.NewReader(in)
	return runRollback(h.args(args...), h.e)
}

func (h *harness) configBytes() []byte {
	h.t.Helper()
	b, err := os.ReadFile(h.paths().Config())
	if err != nil {
		h.t.Fatal(err)
	}
	return b
}

// twoVersions applies v1, changes the config and applies v2.
func twoVersions(t *testing.T) (*harness, []byte) {
	h := installed(t)
	v1 := h.configBytes()
	h.editConfig("min_length: 15", "min_length: 16")
	if code := h.apply("tighten"); code != 0 {
		t.Fatalf("apply v2: %s", h.err.String())
	}
	return h, v1
}

func TestRollbackAppliesAndRecords(t *testing.T) {
	h, v1 := twoVersions(t)
	if code := h.rollback("", "1", "--yes", "-m", "x"); code != 0 {
		t.Fatalf("rollback: exit %d: %s", code, h.err.String())
	}
	if string(h.configBytes()) != string(v1) {
		t.Fatal("file is not version 1")
	}
	vs := h.versions()
	if len(vs) != 3 || vs[0].ID != 3 || vs[0].Kind != "rollback" {
		t.Fatalf("versions %+v", vs)
	}
	ev := h.event(events.EvAdminAction)
	if ev == nil || ev.Fields["action"] != "rollback" || ev.Fields["config_version"] != "3" || ev.Fields["from_version"] != "1" || ev.Fields["config_sha256"] == "" {
		t.Fatalf("1900 = %+v", ev)
	}
	for _, e := range h.events {
		if e.ID == events.EvAdminAction && e.Fields["action"] == "apply" {
			t.Fatal("rollback also emitted an apply 1900")
		}
	}
}

func TestRollbackRefusesUnappliedEdits(t *testing.T) {
	h, _ := twoVersions(t)
	h.editConfig("min_length: 16", "min_length: 17")
	before := h.configBytes()
	if code := h.rollback("", "1", "--yes", "-m", "x"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(h.err.String(), "adhibp.yaml has edits not yet applied") {
		t.Fatalf("stderr %q", h.err.String())
	}
	if string(h.configBytes()) != string(before) || len(h.versions()) != 2 {
		t.Fatal("state changed")
	}
}

func TestRollbackDiscardEdits(t *testing.T) {
	h, v1 := twoVersions(t)
	h.editConfig("min_length: 16", "min_length: 17")
	if code := h.rollback("", "1", "--yes", "--discard-edits", "-m", "x"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if string(h.configBytes()) != string(v1) || len(h.versions()) != 3 {
		t.Fatal("not rolled back")
	}
}

func TestRollbackInvalidVersion(t *testing.T) {
	h, _ := twoVersions(t)
	vs := h.versions()
	bad := append([]byte("bogus_key: 1\n"), vs[0].Config...)
	if _, err := h.historyReg().AddVersion(state.ConfigVersion{
		AppliedAt: h.now, Caller: "x", Reason: "bad", Kind: "apply", Config: bad, SHA256: "ff",
	}); err != nil {
		t.Fatal(err)
	}
	// the file matches the latest version's SHA so the edits check is not hit
	if code := h.rollback("", "3", "--yes", "--discard-edits", "-m", "x"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(h.err.String(), "version 3 does not validate with this build") || !strings.Contains(h.err.String(), "bogus_key") {
		t.Fatalf("stderr %q", h.err.String())
	}
}

func TestRollbackDeclinedRestoresFile(t *testing.T) {
	h, _ := twoVersions(t)
	before := h.configBytes()
	if code := h.rollback("n\n", "1", "-m", "x"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if string(h.configBytes()) != string(before) {
		t.Fatal("file not restored byte for byte")
	}
	if !strings.Contains(h.err.String(), "adhibp.yaml restored; nothing applied") {
		t.Fatalf("stderr %q", h.err.String())
	}
	if len(h.versions()) != 2 {
		t.Fatal("version written")
	}
	for _, e := range h.events {
		if e.ID == events.EvAdminAction {
			t.Fatalf("1900 emitted: %+v", e)
		}
	}
}

func TestRollbackAcceptsYes(t *testing.T) {
	h, v1 := twoVersions(t)
	if code := h.rollback("YES\n", "1", "-m", "x"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if string(h.configBytes()) != string(v1) {
		t.Fatal("not rolled back")
	}
}

func TestRollbackNoHistory(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	if code := h.rollback("", "1", "--yes", "-m", "x"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(h.err.String(), "no config history yet") {
		t.Fatalf("stderr %q", h.err.String())
	}
}

func TestRollbackApplyFailureKeepsFileAndEmitsPartial(t *testing.T) {
	h, v1 := twoVersions(t)
	h.e.openAdmin = func(context.Context, string, string) (ad.Admin, error) {
		return failUpdate{Admin: h.adm}, nil
	}
	if code := h.rollback("", "1", "--yes", "-m", "x"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if string(h.configBytes()) != string(v1) {
		t.Fatal("file must hold version 1 after a partial apply")
	}
	if !strings.Contains(h.err.String(), "adhibp plan") {
		t.Fatalf("stderr %q", h.err.String())
	}
	ev := h.event(events.EvAdminAction)
	if ev == nil || ev.Fields["action"] != "rollback" || ev.Fields["outcome"] != "partial" {
		t.Fatalf("1900 = %+v", ev)
	}
	if len(h.versions()) != 2 {
		t.Fatal("version written")
	}
}

// failUpdate makes every PSO update fail, as a permission error would.
type failUpdate struct {
	ad.Admin
	err error
}

func (f failUpdate) UpdatePSO(context.Context, string, ad.PSOSettings) error {
	if f.err != nil {
		return f.err
	}
	return os.ErrPermission
}

// A stale-plan error raised while changes run is not "nothing changed": the
// file keeps version N and the 1900 says partial.
func TestRollbackMidRunStaleErrorKeepsFile(t *testing.T) {
	h, v1 := twoVersions(t)
	h.e.openAdmin = func(context.Context, string, string) (ad.Admin, error) {
		return failUpdate{h.adm, plan.ErrStalePlan}, nil
	}
	if code := h.rollback("", "1", "--yes", "-m", "x"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if string(h.configBytes()) != string(v1) {
		t.Fatal("file must hold version 1")
	}
	if strings.Contains(h.err.String(), "nothing applied") {
		t.Fatalf("stderr %q", h.err.String())
	}
	ev := h.event(events.EvAdminAction)
	if ev == nil || ev.Fields["action"] != "rollback" || ev.Fields["outcome"] != "partial" {
		t.Fatalf("1900 = %+v", ev)
	}
}
