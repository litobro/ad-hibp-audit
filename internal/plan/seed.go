package plan

import (
	"fmt"

	"github.com/litobro/ad-hibp-audit/internal/state"
)

// seedAuditMode writes the config's enforcement mode into a newly created
// audit.db. It runs only when apply creates the file: from then on the
// ledger's mode is the authority and only `adhibp enforce` or the audit's
// auto switch changes it (design section 6.5). report-only, the schema's
// default, needs no write.
func seedAuditMode(db *state.AuditDB, mode string) error {
	m := state.Mode(mode)
	switch m {
	case state.ModeReportOnly:
		return nil
	case state.ModeAuto, state.ModeEnforced:
		return db.SetMode(m, "adhibp-apply", "initial mode from the config")
	}
	return fmt.Errorf("plan: cannot seed audit.db with enforcement mode %q", mode)
}
