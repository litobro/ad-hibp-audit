//go:build windows

package cli

import (
	"golang.org/x/sys/windows/svc"
)

// runAsService runs check once under the service control manager: it reports
// Running, runs the check, then reports Stopped. This lets the check run as a
// throwaway service under a gMSA without service-control errors.
func runAsService(check func() (string, int)) (string, int, error) {
	h := &checkService{check: check}
	if err := svc.Run("adhibp-doctor", h); err != nil {
		return "", 1, err
	}
	return h.line, h.code, nil
}

type checkService struct {
	check func() (string, int)
	line  string
	code  int
}

func (h *checkService) Execute(_ []string, _ <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop}
	h.line, h.code = h.check()
	status <- svc.Status{State: svc.StopPending}
	return false, uint32(h.code)
}
