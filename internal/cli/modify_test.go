package cli

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/cli/wizard"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
)

// scriptWizard answers by key; unlisted fields keep their prefilled value.
// It also records what validate says about every answer.
func (h *harness) scriptWizard(answers map[string]string) (*[]error, *[]wizard.Field) {
	var verrs []error
	var offered []wizard.Field
	h.e.modWizard = func(fs []wizard.Field, validate func(k, v string) error, _ io.Reader, _ io.Writer) ([]wizard.Field, error) {
		offered = append([]wizard.Field(nil), fs...)
		out := append([]wizard.Field(nil), fs...)
		for i := range out {
			if v, ok := answers[out[i].Key]; ok {
				if err := validate(out[i].Key, v); err != nil {
					verrs = append(verrs, err)
				}
				out[i].Value = v
			}
		}
		return out, nil
	}
	return &verrs, &offered
}

func (h *harness) modify(args ...string) int {
	h.reset()
	return runInit(h.args(append([]string{"--modify"}, args...)...), h.e)
}

func TestModifyWritesBakAndDiff(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	old := h.configBytes()
	h.scriptWizard(map[string]string{"domains[0].dc.replicate": "dc7.corp.contoso.com"})
	if code := h.modify("-m", "pin replication DC"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	bak, err := os.ReadFile(h.paths().Config() + ".bak")
	if err != nil || !bytes.Equal(bak, old) {
		t.Fatalf("bak: %v", err)
	}
	if !strings.Contains(h.out.String(), "domains[0].dc.replicate: nearest → dc7.corp.contoso.com") || !strings.Contains(h.out.String(), "next: adhibp plan") {
		t.Fatalf("out %q", h.out.String())
	}
	ev := h.event(events.EvAdminAction)
	if ev == nil || ev.Fields["action"] != "init_modify" || ev.Fields["reason"] != "pin replication DC" || ev.Fields["config_version"] != "" {
		t.Fatalf("1900 = %+v", ev)
	}
	if v, _ := os.ReadFile(h.paths().Config()); !strings.Contains(string(v), "replicate: dc7.corp.contoso.com") {
		t.Fatalf("not written:\n%s", v)
	}
	if _, err := os.Stat(plan.ApplyDBPath(h.root)); err == nil {
		t.Fatal("modify touched the registry")
	}
	// A second run replaces the .bak with the new current bytes.
	cur := h.configBytes()
	h.scriptWizard(map[string]string{"domains[0].dc.replicate": "nearest"})
	if code := h.modify("-m", "undo"); code != 0 {
		t.Fatal(h.err.String())
	}
	if bak, _ := os.ReadFile(h.paths().Config() + ".bak"); !bytes.Equal(bak, cur) {
		t.Fatal("bak not replaced")
	}
}

func TestModifyRejectsMissingOU(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	old := h.configBytes()
	verrs, _ := h.scriptWizard(map[string]string{"domains[0].shadow[0].include": "OU=Nope," + testDomainDN})
	if code := h.modify("-m", "x"); code == 0 {
		t.Fatal("accepted a missing OU")
	}
	if len(*verrs) != 1 {
		t.Fatalf("validate errors %v", *verrs)
	}
	if !bytes.Equal(h.configBytes(), old) {
		t.Fatal("file changed")
	}
	if _, err := os.Stat(h.paths().Config() + ".bak"); err == nil {
		t.Fatal("bak written")
	}
	if h.event(events.EvAdminAction) != nil {
		t.Fatal("event emitted")
	}
}

func TestModifyRejectsTakenPrecedence(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	old := h.configBytes()
	h.adm.AddPSO("Legacy-Policy", ad.PSOSettings{Precedence: 30})
	verrs, _ := h.scriptWizard(map[string]string{"domains[0].policies.baseline.precedence": "30"})
	if code := h.modify("-m", "x"); code == 0 {
		t.Fatal("accepted a taken precedence")
	}
	if len(*verrs) != 1 || !strings.Contains((*verrs)[0].Error(), "Legacy-Policy") {
		t.Fatalf("validate errors %v", *verrs)
	}
	if !bytes.Equal(h.configBytes(), old) {
		t.Fatal("file changed")
	}
	// Rotate and baseline must differ, and rotate must stay below baseline.
	verrs, _ = h.scriptWizard(map[string]string{"domains[0].policies.rotate.precedence": "20"})
	if code := h.modify("-m", "x"); code == 0 || len(*verrs) != 1 {
		t.Fatalf("rotate==baseline accepted: %d %v", code, *verrs)
	}
}

func TestModifyValidatesKinds(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	verrs, _ := h.scriptWizard(map[string]string{
		"domains[0].policies.baseline.lockout.duration": "soon",
		"domains[0].audit.window":                       "25:00",
		"schedule.hashes":                               "9am",
		"domains[0].audit.grace_days":                   "-3",
	})
	if code := h.modify("-m", "x"); code == 0 || len(*verrs) != 4 {
		t.Fatalf("exit %d, validate errors %v", code, *verrs)
	}
}

func TestModifyNoChanges(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	old := h.configBytes()
	h.scriptWizard(nil)
	if code := h.modify("-m", "x"); code != 0 {
		t.Fatal(h.err.String())
	}
	if !strings.Contains(h.out.String(), "no changes") || !bytes.Equal(h.configBytes(), old) || h.event(events.EvAdminAction) != nil {
		t.Fatalf("out %q", h.out.String())
	}
	if _, err := os.Stat(h.paths().Config() + ".bak"); err == nil {
		t.Fatal("bak written")
	}
}

func TestModifyOffersFieldsPrefilled(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	_, offered := h.scriptWizard(nil)
	if code := h.modify("-m", "x"); code != 0 {
		t.Fatal(h.err.String())
	}
	got := map[string]string{}
	for _, f := range *offered {
		got[f.Key] = f.Value
	}
	if got["domains[0].dc.prefer"] != "pdc" || got["domains[0].policies.baseline.min_length"] != "15" ||
		got["domains[0].shadow[0].include"] != staffOU || got["domains[0].policies.baseline.lockout.duration"] != "15m0s" {
		t.Fatalf("offered %v", got)
	}
	if _, ok := got["outputs.syslog[0].target"]; ok {
		t.Fatal("offered a syslog field with no syslog configured")
	}
}

func TestModifyUsageErrors(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.scriptWizard(nil)
	if code := h.modify(); code != 2 {
		t.Fatalf("no -m: exit %d", code)
	}
	if code := h.modify("-m", "x", "--domain", "corp.contoso.com"); code != 2 {
		t.Fatalf("with --domain: exit %d", code)
	}
}

// An answer left as it was is not checked again: an OU deleted from the
// directory since must not keep the operator from changing anything else.
func TestModifyAcceptsUnchangedAnswer(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.RemoveOU(staffOU)
	verrs, _ := h.scriptWizard(map[string]string{
		"domains[0].shadow[0].include": staffOU, // Enter on the current value
		"domains[0].dc.replicate":      "dc7.corp.contoso.com",
	})
	if code := h.modify("-m", "pin replication DC"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if len(*verrs) != 0 {
		t.Fatalf("validate errors %v", *verrs)
	}
	if v, _ := os.ReadFile(h.paths().Config()); !strings.Contains(string(v), "replicate: dc7.corp.contoso.com") || !strings.Contains(string(v), staffOU) {
		t.Fatalf("not written:\n%s", v)
	}
}
