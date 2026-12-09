package cli

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/plan"
)

// desired parses the desired.json the fake host holds.
func (h *harness) desired() (drift.Desired, plan.FakePath) {
	h.t.Helper()
	fp, ok := h.host.Paths[plan.DesiredPath(h.host.Root())]
	if !ok {
		h.t.Fatalf("desired.json not written; stderr %s", h.err.String())
	}
	var d drift.Desired
	if err := json.Unmarshal(fp.Data, &d); err != nil {
		h.t.Fatalf("desired.json: %v", err)
	}
	return d, fp
}

func (h *harness) desiredWrites() int {
	n := 0
	for _, c := range h.host.Calls {
		if c == "write:"+plan.DesiredPath(h.host.Root()) {
			n++
		}
	}
	return n
}

func TestApplyWritesDesired(t *testing.T) {
	h := installed(t)
	vs := h.versions()
	d, fp := h.desired()
	if d.Format != drift.FormatVersion || d.Version != vs[0].ID || d.ConfigSHA256 != vs[0].SHA256 || !d.Written.Equal(h.now) {
		t.Fatalf("desired header %d %d %q %v; version %+v", d.Format, d.Version, d.ConfigSHA256, d.Written, vs[0])
	}
	if d.SyncSID == "" || fp.SDDL != "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;"+d.SyncSID+")" {
		t.Fatalf("desired.json ACL %q (sync %s)", fp.SDDL, d.SyncSID)
	}
	if len(d.PSOs) != 2 || len(d.Groups) == 0 || len(d.Targets) == 0 || len(d.Paths) == 0 {
		t.Fatalf("desired state incomplete: %+v", d)
	}
	// A config change records version 2, and desired.json follows it.
	h.now = h.now.Add(1e9)
	h.editConfig("min_length: 15", "min_length: 16")
	if code := h.apply("longer"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if d, _ := h.desired(); d.Version != h.versions()[0].ID || d.Version == vs[0].ID || d.PSOs[0].Settings.MinLength != 16 {
		t.Fatalf("desired after version 2: %d %+v", d.Version, d.PSOs)
	}
}

func TestIdenticalApplyRewritesDesired(t *testing.T) {
	h := installed(t)
	want := h.versions()[0].ID
	p := plan.DesiredPath(h.host.Root())

	// Present, at the latest version, but its content out of date (here:
	// no PSOs): an apply with an unchanged config rewrites it anyway.
	d, fp := h.desired()
	d.PSOs = nil
	fp.Data, _ = json.Marshal(d)
	h.host.Paths[p] = fp
	n := h.desiredWrites()
	if code := h.apply("again"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if h.desiredWrites() != n+1 || len(h.versions()) != 1 {
		t.Fatalf("identical apply: %d desired writes (want %d), %d versions", h.desiredWrites(), n+1, len(h.versions()))
	}
	if d, _ := h.desired(); d.Version != want || len(d.PSOs) != 2 {
		t.Fatalf("desired not rewritten: version %d, %d PSOs", d.Version, len(d.PSOs))
	}

	// Missing: rewritten.
	delete(h.host.Paths, p)
	if code := h.apply("again"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if d, _ := h.desired(); d.Version != want {
		t.Fatalf("version %d, want %d", d.Version, want)
	}

	// Unreadable, or another version: rewritten.
	for _, data := range []string{"not json", `{"format": 1, "version": 99}`} {
		fp := h.host.Paths[p]
		fp.Data = []byte(data)
		h.host.Paths[p] = fp
		if code := h.apply("again"); code != 0 {
			t.Fatalf("apply: exit %d: %s", code, h.err.String())
		}
		if d, _ := h.desired(); d.Version != want {
			t.Fatalf("after %q: version %d, want %d", data, d.Version, want)
		}
	}
	if len(h.versions()) != 1 {
		t.Fatalf("versions %d", len(h.versions()))
	}
}

func TestDesiredWriteFailureExits1AfterApply(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddOU("CN=Users," + testDomainDN)
	h.host.FailOn["WriteFileAtomic"] = errors.New("disk full")
	if code := h.apply("first install"); code != 1 {
		t.Fatalf("apply: exit %d, want 1: %s", code, h.err.String())
	}
	const msg = "desired.json not written: disk full; the hourly drift check reports it until the next apply"
	if !strings.Contains(h.err.String(), msg) {
		t.Fatalf("stderr %q", h.err.String())
	}
	// The changes were applied and recorded.
	if len(h.versions()) != 1 || !strings.Contains(h.out.String(), "applied ") {
		t.Fatalf("apply not recorded: %s", h.out.String())
	}
	if ev := h.event(1900); ev == nil {
		t.Fatalf("no 1900 event: %v", h.ids())
	}
	// The next apply, with nothing to change, writes it.
	delete(h.host.FailOn, "WriteFileAtomic")
	if code := h.apply("again"); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if d, _ := h.desired(); d.Version != h.versions()[0].ID {
		t.Fatalf("desired version %d", d.Version)
	}
}

// apply writes desired.json at the path the layout names (plan.DesiredPath),
// not a separately joined one, so plan finds and checks the same file.
func TestApplyWritesDesiredAtLayoutPath(t *testing.T) {
	h := installed(t)
	if _, ok := h.host.Paths[plan.DesiredPath(h.host.Root())]; !ok {
		t.Fatalf("desired.json not at %q", plan.DesiredPath(h.host.Root()))
	}
}
