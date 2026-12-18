package tui

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"
)

// Run without rights (a non-elevated administrator who is not in the status
// group) every pane said "Access is denied" and the title "Flagged (0)": the
// dashboard says what to do and does not claim a count it could not read.
func TestAccessDeniedSaysWhatToDo(t *testing.T) {
	src := sampleSource()
	denied := fmt.Errorf("open pipe: %w", fs.ErrPermission)
	src.statusErr, src.flagsErr, src.flags = denied, denied, nil
	m := newTestModel(t, src, false)
	v := m.View()
	wantIn(t, v, "elevated")
	wantIn(t, v, "status_group")
	if strings.Contains(v, "Flagged (0)") {
		t.Fatalf("an unreadable flag list shown as 0:\n%s", v)
	}
}
