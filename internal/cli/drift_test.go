package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/plan"
)

func (h *harness) drift(args ...string) (int, string) {
	h.t.Helper()
	return h.cmdOut(runDrift, args...)
}

// firstPSO returns a managed PSO of the fake directory.
func (h *harness) firstPSO() ad.PSOInfo {
	h.t.Helper()
	ps, err := h.adm.ListPSOs(context.Background())
	if err != nil || len(ps) == 0 {
		h.t.Fatalf("no PSOs: %v", err)
	}
	return ps[0]
}

// installedDrift is installed plus the config file in the fake host: the
// harness keeps adhibp.yaml on disk, which the fake host does not see.
func installedDrift(t *testing.T) *harness {
	t.Helper()
	h := installed(t)
	d, _ := h.desired()
	for _, p := range d.Paths {
		if _, ok := h.host.Paths[p.Path]; !ok && strings.HasSuffix(p.Path, "adhibp.yaml") {
			h.host.Paths[p.Path] = plan.FakePath{SDDL: p.SDDL}
		}
	}
	return h
}

func TestDriftNone(t *testing.T) {
	h := installedDrift(t)
	code, out := h.drift()
	if code != 0 || !strings.Contains(out, "0 differences (version ") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if !strings.Contains(out, "desired.json: version ") {
		t.Fatalf("no desired.json line: %s", out)
	}
}

func TestDriftListsPSOSetting(t *testing.T) {
	h := installedDrift(t)
	p := h.firstPSO()
	p.Settings.MinLength = 12
	h.adm.SetPSO(p.GUID, p)
	code, out := h.drift()
	if code != 1 || !strings.Contains(out, "min_length: expected 15, found 12 [adoptable]") || !strings.Contains(out, "1 differences (version ") {
		t.Fatalf("exit %d: %s\n%s", code, out, h.err.String())
	}
	if len(h.events) != 0 {
		t.Fatalf("drift emitted events: %v", h.ids())
	}
}

func TestDriftMarksAdminOnlyRows(t *testing.T) {
	h := installedDrift(t)
	for sid := range h.host.Rights {
		h.host.Rights[sid] = false
	}
	code, out := h.drift()
	if code != 1 || !strings.Contains(out, "logon-right ") || !strings.Contains(out, "(not watched hourly)") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestDriftIgnoresDesiredFile(t *testing.T) {
	h := installedDrift(t)
	p := h.firstPSO()
	p.Settings.MinLength = 12
	h.adm.SetPSO(p.GUID, p)
	d, fp := h.desired()
	for i := range d.PSOs {
		d.PSOs[i].Settings.MinLength = 12
	}
	fp.Data, _ = json.Marshal(d)
	h.host.Paths[plan.DesiredPath(h.root)] = fp
	code, out := h.drift()
	if code != 1 || !strings.Contains(out, "min_length: expected 15, found 12") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestDriftShowsStaleDesired(t *testing.T) {
	h := installedDrift(t)
	for h.versions()[0].ID < 4 {
		h.now = h.now.Add(time.Hour)
		a, b := "min_length: 15", "min_length: 16"
		if strings.Contains(string(h.configBytes()), b) {
			a, b = b, a
		}
		h.editConfig(a, b)
		if code := h.apply("again"); code != 0 {
			t.Fatalf("apply: %s", h.err.String())
		}
	}
	d, fp := h.desired()
	d.Version = 3
	fp.Data, _ = json.Marshal(d)
	h.host.Paths[plan.DesiredPath(h.root)] = fp
	_, out := h.drift()
	if !strings.Contains(out, "desired.json: version 3 is stale (latest 4); the hourly check uses it until the next apply") {
		t.Fatalf("output: %s", out)
	}
}

func TestDriftDesiredMissing(t *testing.T) {
	h := installedDrift(t)
	delete(h.host.Paths, plan.DesiredPath(h.root))
	code, out := h.drift()
	if code != 1 || !strings.Contains(out, "desired.json: missing") {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestDriftNoHistory(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	code, _ := h.drift()
	if code != 1 || !strings.Contains(h.err.String(), "no applied config version yet; run adhibp apply") {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
}

func TestDriftExitCodes(t *testing.T) {
	for _, c := range []struct{ diffs, errs, want int }{{0, 0, 0}, {1, 0, 1}, {0, 1, 3}, {2, 1, 1}} {
		if got := driftExit(c.diffs, c.errs); got != c.want {
			t.Errorf("driftExit(%d,%d) = %d, want %d", c.diffs, c.errs, got, c.want)
		}
	}
}

func TestDriftSubcommandsNotYet(t *testing.T) {
	h := installedDrift(t)
	for _, sub := range []string{"revert", "adopt"} {
		code, out := h.drift(sub)
		if code != 2 || !strings.Contains(out+h.err.String(), "not available yet") {
			t.Fatalf("%s: exit %d %s", sub, code, out)
		}
	}
	if code, _ := h.drift("bogus"); code != 2 {
		t.Fatalf("bogus: exit %d", code)
	}
}
