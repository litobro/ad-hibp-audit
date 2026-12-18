package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/stage"
)

// stagedEntries returns the entries of staged.json when cfg has
// policies.staging, else none (the file is not read). An unreadable file is
// an error: planning past it could apply a staged setting early.
func stagedEntries(cfg *config.Config, paths service.Paths) ([]stage.Entry, error) {
	if !cfg.Domain().Policies.Staging {
		return nil, nil
	}
	s, err := stage.ReadStaged(paths.PSOStaged())
	if err != nil {
		return nil, fmt.Errorf("staged changes: %w", err)
	}
	return s.Entries, nil
}

// withoutEntries returns es without the entries named by ids.
func withoutEntries(es []stage.Entry, ids []string) []stage.Entry {
	var out []stage.Entry
	for _, e := range es {
		if !slices.Contains(ids, e.ID) {
			out = append(out, e)
		}
	}
	return out
}

// cancelStaged removes the entries ids from staged.json, rewrites
// staged.json and then due.json with their ACLs, and emits one 1900
// stage_cancel per entry removed. An id no longer in staged.json is
// skipped.
func (e *env) cancelStaged(ctx context.Context, adm ad.Admin, cfg *config.Config, host plan.Host, paths service.Paths, ids []string, reason string) error {
	s, err := stage.ReadStaged(paths.PSOStaged())
	if err != nil {
		return err
	}
	var gone []string
	for _, en := range s.Entries {
		if slices.Contains(ids, en.ID) {
			gone = append(gone, en.ID)
		}
	}
	if len(gone) == 0 {
		return nil
	}
	s.Entries = withoutEntries(s.Entries, gone)
	stagedSDDL, dueSDDL, err := plan.StagedFileSDDLs(ctx, cfg, adm)
	if err != nil {
		return err
	}
	write := func(sddl string) func(string, []byte) error {
		return func(path string, b []byte) error { return host.WriteFileAtomic(path, sddl, b) }
	}
	if err := stage.WriteStaged(write(stagedSDDL), paths.PSOStaged(), s); err != nil {
		return err
	}
	for _, id := range gone {
		e.adminAction("stage_cancel", reason, "id", id)
	}
	b, err := json.MarshalIndent(stage.DueOf(s), "", "  ")
	if err != nil {
		return err
	}
	return write(dueSDDL)(paths.PSODue(), append(b, '\n'))
}
