package plan

import (
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/drift"
)

func TestHourlyReadable(t *testing.T) {
	for _, c := range []struct {
		name, sddl string
		want       bool
	}{
		{"root", rootSDDL, true}, {"admin", adminSDDL, false}, {"auditDir", auditDirSDDL, false},
		{"config", configSDDL, true}, {"namesKey", namesKeySDDL, true},
		{"inherit-only", "O:BAD:PAI(A;OIIO;FR;;;{sync})", false},
		{"deny", "O:BAD:PAI(D;;FR;;;{sync})", false},
		{"other trustee", "O:BAD:PAI(A;;FR;;;{audit})", false},
	} {
		if got := drift.HourlyReadable(c.sddl); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestHourlyReadableFlagToken(t *testing.T) {
	if !drift.HourlyReadable("O:BAD:PAI(A;CIOI;FR;;;{sync})") || drift.HourlyReadable("O:BAD:PAI(A;CIIO;FR;;;{sync})") {
		t.Fatal("flag token parsing")
	}
}
