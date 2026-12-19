// Package drift compares the live state of the objects adhibp manages with
// the last applied version (desired.json) and reports the differences.
package drift

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// FormatVersion is the desired.json format this build reads and writes.
// Format 2 holds PSOWant.AppliesTo as objectGUIDs; format 1 (DNs) is
// refused, so the hourly check reports desired_unreadable until the next
// apply rewrites the file.
const FormatVersion = 2

// Desired is the compared state of the last applied version, written by
// apply as state\desired.json and read by the hourly drift job.
type Desired struct {
	Format          int       `json:"format"`
	Version         int64     `json:"version"` // config version id
	ConfigSHA256    string    `json:"config_sha256"`
	Written         time.Time `json:"written"`
	SyncSID         string    `json:"sync_sid"`
	AuditSID        string    `json:"audit_sid"`
	PSOSID          string    `json:"pso_sid,omitempty"` // the PSO gMSA (policies.staging only)
	DomainAdminsSID string    `json:"domain_admins_sid"`
	// PSOContainer is the objectGUID of the Password Settings Container:
	// a managed PSO the sync identity cannot find is drift only when it
	// can see the container itself.
	PSOContainer ad.GUID     `json:"pso_container"`
	PSOs         []PSOWant   `json:"psos"`
	Groups       []GroupWant `json:"groups"`
	// Targets are the objects whose adhibp ACEs are compared (domain head,
	// groups, OUs, PSOs).
	Targets  []TargetWant  `json:"targets"`
	GMSAs    []GMSAWant    `json:"gmsas"`
	Services []ServiceWant `json:"services"`
	Paths    []PathWant    `json:"paths"`
	// LogonRights are the SIDs that need "log on as a service".
	LogonRights []string `json:"logon_rights"`
	EventSource string   `json:"event_source"`
	// EventChannels are the dedicated Event Log names that must be registered.
	EventChannels []string `json:"event_channels,omitempty"`
}

// PSOWant is a managed PSO. Fields names the settings the config sets
// (PSOFields names); precedence, name and applies-to are always compared.
type PSOWant struct {
	// Role is "baseline" or "rotate": which config policy the PSO is.
	// Never inferred from the PSO's position in Desired.PSOs.
	Role      string         `json:"role"`
	GUID      ad.GUID        `json:"guid"`
	Name      string         `json:"name"`
	Settings  ad.PSOSettings `json:"settings"`
	Fields    []string       `json:"fields"`
	AppliesTo []GroupRef     `json:"applies_to"`
	// Staged are the PSO's staged changes (policies.staging): Settings
	// holds the value before each one, and once its due time has passed
	// the staged value is accepted too.
	Staged []StagedWant `json:"staged,omitempty"`
}

// StagedWant is one setting of a staged PSO change: Attr is a PSOFields
// name and Value the staged value as FormatPSOValue renders it.
type StagedWant struct {
	Attr  string    `json:"attr"`
	Value string    `json:"value"`
	Due   time.Time `json:"due"`
	ID    string    `json:"id"`
}

// GroupRef is a group by objectGUID, with its name for display.
type GroupRef struct {
	GUID ad.GUID `json:"guid"`
	Name string  `json:"name"`
}

// GroupWant is a managed group.
type GroupWant struct {
	GUID      ad.GUID `json:"guid"`
	Name      string  `json:"name"` // sAMAccountName
	GroupType int32   `json:"group_type"`
}

// TargetWant is an object adhibp grants ACEs on; ACEs holds the SDDL
// (ad.ACE.SDDL) of each wanted adhibp ACE.
type TargetWant struct {
	GUID ad.GUID  `json:"guid"`
	Name string   `json:"name"`
	ACEs []string `json:"aces"`
}

// GMSAWant is a managed gMSA; Retrievers are the SIDs allowed to retrieve
// its password.
type GMSAWant struct {
	GUID       ad.GUID  `json:"guid"`
	SAM        string   `json:"sam"`
	Retrievers []string `json:"retrievers"`
}

// ServiceWant is an installed service's configuration.
type ServiceWant struct {
	Name      string `json:"name"`
	Account   string `json:"account"`
	StartType string `json:"start_type"`
	Command   string `json:"command"`
	SDDL      string `json:"sddl"`
}

// PathWant is a folder or file and its wanted security descriptor. Hourly
// is true when the sync identity can read it.
type PathWant struct {
	Path   string `json:"path"`
	SDDL   string `json:"sddl"`
	Hourly bool   `json:"hourly"`
}

// HostReader reads the host items of the desired state.
type HostReader interface {
	Service(name string) (ServiceWant, error)
	PathSDDL(path string) (string, error)
	HasLogonRight(sid string) (bool, error)
	EventSourceExists(name string) (bool, error)
	// EventChannelExists reports whether the dedicated log is registered
	// (source key present and log File value set).
	EventChannelExists(name string) (bool, error)
}

// Read loads a desired.json, refusing any format other than FormatVersion.
func Read(path string) (Desired, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Desired{}, err
	}
	var d Desired
	if err := json.Unmarshal(b, &d); err != nil {
		return Desired{}, fmt.Errorf("drift: %s: %w", path, err)
	}
	if d.Format != FormatVersion {
		return Desired{}, fmt.Errorf("drift: %s: format %d, this build reads format %d", path, d.Format, FormatVersion)
	}
	return d, nil
}

// Marshal returns d as indented JSON with every list in a stable order.
// d itself is not modified.
func (d Desired) Marshal() ([]byte, error) {
	byName := func(an, bn string, ag, bg ad.GUID) int {
		if c := cmp.Compare(an, bn); c != 0 {
			return c
		}
		return slices.Compare(ag[:], bg[:])
	}
	sorted := func(s []string) []string {
		if s == nil {
			return nil
		}
		s = slices.Clone(s)
		slices.Sort(s)
		return s
	}
	d.PSOs = slices.Clone(d.PSOs)
	for i := range d.PSOs {
		d.PSOs[i].Fields = sorted(d.PSOs[i].Fields)
		d.PSOs[i].AppliesTo = slices.Clone(d.PSOs[i].AppliesTo)
		slices.SortFunc(d.PSOs[i].AppliesTo, func(a, b GroupRef) int { return byName(a.Name, b.Name, a.GUID, b.GUID) })
	}
	slices.SortFunc(d.PSOs, func(a, b PSOWant) int { return byName(a.Name, b.Name, a.GUID, b.GUID) })
	d.Groups = slices.Clone(d.Groups)
	slices.SortFunc(d.Groups, func(a, b GroupWant) int { return byName(a.Name, b.Name, a.GUID, b.GUID) })
	d.Targets = slices.Clone(d.Targets)
	for i := range d.Targets {
		d.Targets[i].ACEs = sorted(d.Targets[i].ACEs)
	}
	slices.SortFunc(d.Targets, func(a, b TargetWant) int { return byName(a.Name, b.Name, a.GUID, b.GUID) })
	d.GMSAs = slices.Clone(d.GMSAs)
	for i := range d.GMSAs {
		d.GMSAs[i].Retrievers = sorted(d.GMSAs[i].Retrievers)
	}
	slices.SortFunc(d.GMSAs, func(a, b GMSAWant) int { return byName(a.SAM, b.SAM, a.GUID, b.GUID) })
	d.Services = slices.Clone(d.Services)
	slices.SortFunc(d.Services, func(a, b ServiceWant) int { return cmp.Compare(a.Name, b.Name) })
	d.Paths = slices.Clone(d.Paths)
	slices.SortFunc(d.Paths, func(a, b PathWant) int { return cmp.Compare(a.Path, b.Path) })
	d.LogonRights = sorted(d.LogonRights)
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
