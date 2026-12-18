package plan

import (
	"os"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/drift"
)

// AdminHostReader adapts h to drift.HostReader for the administrator's
// drift commands, which also check the rows the hourly identity cannot read.
func AdminHostReader(h Host) drift.HostReader { return adminHost{h} }

type adminHost struct{ h Host }

func (a adminHost) Service(name string) (drift.ServiceWant, error) {
	s, ok, err := a.h.Service(name)
	if err != nil {
		return drift.ServiceWant{}, err
	}
	if !ok {
		return drift.ServiceWant{}, ad.ErrNotFound
	}
	sddl := s.SDDL
	if sddl != "" {
		if sddl, err = drift.NormalizeSDDL(sddl); err != nil {
			return drift.ServiceWant{}, err
		}
	}
	return drift.ServiceWant{Name: s.Name, Account: s.Account, StartType: string(s.StartType), Command: s.Command, SDDL: sddl}, nil
}

func (a adminHost) PathSDDL(path string) (string, error) {
	info, err := a.h.PathInfo(path)
	if err != nil {
		return "", err
	}
	if !info.Exists {
		return "", os.ErrNotExist
	}
	if info.Reparse {
		return "", drift.ErrReparsePoint
	}
	return drift.NormalizeSDDL(info.SDDL)
}

func (a adminHost) HasLogonRight(sid string) (bool, error) { return a.h.HasLogonRight(sid) }

func (a adminHost) EventSourceExists(name string) (bool, error) { return a.h.EventSource(name) }

func (a adminHost) EventChannelExists(name string) (bool, error) { return a.h.EventChannel(name) }
