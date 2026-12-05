package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/service"
)

// sidSystem is LocalSystem.
const sidSystem = "S-1-5-18"

// checkPipeServer decides whether the process serving the status pipe may
// receive a request. A secret or a job request sent to a squatter that
// created the pipe first would leak or be ignored, so the server's token user
// must be the sync service's account (the sync gMSA) or SYSTEM.
// errPipeRefused marks a pipe whose server is not the sync service. It is
// final: the CLI neither starts the service nor retries.
var errPipeRefused = errors.New("pipe server is not the adhibp sync service: possible squatter")

func checkPipeServer(serverSID string, allowed []string) error {
	if serverSID == "" {
		return fmt.Errorf("%w (cannot tell who serves it); refusing to send", errPipeRefused)
	}
	for _, a := range allowed {
		if a != "" && a == serverSID {
			return nil
		}
	}
	return fmt.Errorf("%w (served by %s); refusing to send", errPipeRefused, serverSID)
}

// errPipeDown marks a failure to reach the pipe, as opposed to an error answer.
type errPipeDown struct{ err error }

func (e errPipeDown) Error() string { return e.err.Error() }
func (e errPipeDown) Unwrap() error { return e.err }

// askWithStart sends req; if the pipe is not there it starts adhibp-sync
// through the SCM and retries for a few seconds.
func (e *env) askWithStart(req service.Request) (service.Response, error) {
	ctx := context.Background()
	resp, err := e.ask(req)
	var down errPipeDown
	if !errors.As(err, &down) {
		return resp, err
	}
	if serr := e.startSync(ctx); serr != nil {
		return resp, fmt.Errorf("%s is not running and could not be started: %w (pipe: %v)", service.SyncServiceName, serr, down.err)
	}
	for i := 0; i < 10; i++ {
		e.sleep(time.Second)
		resp, err = e.ask(req)
		if !errors.As(err, &down) {
			return resp, err
		}
	}
	return resp, fmt.Errorf("started %s but its status pipe did not come up: %v", service.SyncServiceName, down.err)
}
