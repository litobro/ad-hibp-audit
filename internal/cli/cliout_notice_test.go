package cli

import (
	"bytes"
	"strings"
	"testing"
)

// The "channels are not registered" notice goes to the command's own errOut
// (the dashboard buffers it instead of drawing over its screen) and once per
// process, not once per event (Fable R3 review M9).
func TestChannelNoticeOncePerProcessToErrOut(t *testing.T) {
	channelNoticed.Store(false)
	t.Cleanup(func() { channelNoticed.Store(false) })
	var buf bytes.Buffer
	e := &env{errOut: &buf}
	e.channelNotice("channels missing")
	e.channelNotice("channels missing")
	if got := buf.String(); strings.Count(got, "channels missing") != 1 || !strings.HasPrefix(got, "adhibp: ") {
		t.Fatalf("errOut = %q, want the notice once", got)
	}
}
