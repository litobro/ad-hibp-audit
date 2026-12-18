package drift

import (
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// Attribute names of the host rows.
const (
	attrLogonRight = "log on as a service"
)

// ErrReparsePoint is returned by a HostReader for a path that is a symlink,
// junction or other reparse point: its ACL is not read, Compare reports it.
var ErrReparsePoint = errors.New("drift: path is a reparse point")

// notReadable reports whether a host read was refused (access denied).
func notReadable(err error) bool {
	return errors.Is(err, ad.ErrNotReadable) || errors.Is(err, fs.ErrPermission)
}

// addHost records a host finding; hourly says whether the sync identity can
// check the row.
func (c *comparer) addHost(f Finding, hourly bool) {
	f.Key = f.Kind + "|" + f.Object + "|" + f.Attribute
	f.Hourly = hourly
	c.found[f.Key] = f
}

// hostErr records an unreadable or failed host read as a CheckError.
func (c *comparer) hostErr(row string, err error) {
	d := err.Error()
	if notReadable(err) {
		d = DetailNotReadable
	}
	c.errs = append(c.errs, CheckError{Row: row, Detail: d})
}

func (c *comparer) hostRows(h HostReader, adminRows bool) {
	for _, s := range c.want.Services {
		if c.alive() {
			c.service(h, s, adminRows)
		}
	}
	for _, p := range c.want.Paths {
		if !c.alive() {
			return
		}
		if p.Hourly || adminRows {
			c.path(h, p)
		}
	}
	if !adminRows {
		return
	}
	for _, sid := range c.want.LogonRights {
		if !c.alive() {
			return
		}
		ok, err := h.HasLogonRight(sid)
		switch {
		case err != nil:
			c.hostErr("logon-right "+sid+" "+attrLogonRight, err)
		case !ok:
			c.addHost(Finding{Object: sid, Attribute: attrLogonRight, Expected: "granted", Found: "missing", Kind: "logon-right"}, false)
		}
	}
	if c.want.EventSource != "" && c.alive() {
		ok, err := h.EventSourceExists(c.want.EventSource)
		switch {
		case err != nil:
			c.hostErr("eventsource "+c.want.EventSource+" exists", err)
		case !ok:
			c.addHost(Finding{Object: c.want.EventSource, Attribute: "exists", Expected: "present", Found: "missing", Kind: "eventsource"}, false)
		}
	}
	for _, ch := range c.want.EventChannels {
		if !c.alive() {
			return
		}
		ok, err := h.EventChannelExists(ch)
		switch {
		case err != nil:
			c.hostErr("eventchannel "+ch+" exists", err)
		case !ok:
			c.addHost(Finding{Object: ch, Attribute: "exists", Expected: "present", Found: "missing", Kind: "eventchannel"}, false)
		}
	}
}

func (c *comparer) service(h HostReader, w ServiceWant, adminRows bool) {
	got, err := h.Service(w.Name)
	switch {
	case errors.Is(err, ad.ErrNotFound):
		c.addHost(Finding{Object: w.Name, Attribute: "exists", Expected: "present", Found: "missing", Kind: "service"}, true)
		return
	case err != nil:
		c.hostErr("service "+w.Name+" settings", err)
		return
	}
	if !strings.EqualFold(got.Account, w.Account) {
		c.addHost(Finding{Object: w.Name, Attribute: "account", Expected: w.Account, Found: got.Account, Kind: "service"}, true)
	}
	if got.StartType != w.StartType {
		c.addHost(Finding{Object: w.Name, Attribute: "start_type", Expected: w.StartType, Found: got.StartType, Kind: "service"}, true)
	}
	if got.Command != w.Command {
		c.addHost(Finding{Object: w.Name, Attribute: "command", Expected: w.Command, Found: got.Command, Kind: "service"}, true)
	}
	// An empty wanted SDDL means the service keeps its default DACL:
	// nothing to compare.
	if !adminRows || w.SDDL == "" {
		return
	}
	if got.SDDL == "" {
		c.errs = append(c.errs, CheckError{Row: "service " + w.Name + " sddl", Detail: DetailNotReadable})
		return
	}
	if !strings.EqualFold(got.SDDL, w.SDDL) {
		c.addHost(Finding{Object: w.Name, Attribute: "sddl", Expected: w.SDDL, Found: got.SDDL, Kind: "service"}, false)
	}
}

func (c *comparer) path(h HostReader, w PathWant) {
	got, err := h.PathSDDL(w.Path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		c.addHost(Finding{Object: w.Path, Attribute: "exists", Expected: "present", Found: "missing", Kind: "path"}, w.Hourly)
		return
	case errors.Is(err, ErrReparsePoint):
		c.addHost(Finding{Object: w.Path, Attribute: "reparse point", Expected: "a plain file or folder", Found: "reparse point", Kind: "path"}, w.Hourly)
		return
	case err != nil:
		c.hostErr("path "+w.Path+" acl", err)
		return
	}
	if !strings.EqualFold(got, w.SDDL) {
		c.addHost(Finding{Object: w.Path, Attribute: "acl", Expected: w.SDDL, Found: got, Kind: "path"}, w.Hourly)
	}
}

// HourlyReadable reports whether the {sync} trustee of an SDDL template
// holds READ_CONTROL (0x20000) on the path itself: an allow entry for the
// literal trustee "{sync}" without the inherit-only flag whose rights
// include it. The hourly job runs as that trustee, so it can read the
// path's ACL only then.
func HourlyReadable(sddlTemplate string) bool {
	i := strings.Index(sddlTemplate, "D:")
	if i < 0 {
		return false
	}
	rest := sddlTemplate[i+2:]
	for {
		open := strings.IndexByte(rest, '(')
		if open < 0 {
			return false
		}
		end := strings.IndexByte(rest[open:], ')')
		if end < 0 {
			return false
		}
		f := strings.Split(rest[open+1:open+end], ";")
		rest = rest[open+end+1:]
		if len(f) < 6 || f[0] != "A" || f[5] != "{sync}" || hasFlag(f[1], "IO") {
			continue
		}
		if sddlMask(f[2])&0x20000 != 0 {
			return true
		}
	}
}

// sddlMask decodes an SDDL rights field (hex or two-letter codes) into the
// bits HourlyReadable cares about; the standard-right codes are exact, the
// generic and file codes carry their well-known masks.
func sddlMask(s string) uint32 {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		v, _ := strconv.ParseUint(s[2:], 16, 32)
		return uint32(v)
	}
	codes := map[string]uint32{
		"FA": 0x1f01ff, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200a0,
		"GA": 0x20000, "GR": 0x20000, "GW": 0x20000, "GX": 0x20000, // generic maps include READ_CONTROL
		"RC": 0x20000, "SD": 0x10000, "WD": 0x40000, "WO": 0x80000,
	}
	var m uint32
	for i := 0; i+2 <= len(s); i += 2 {
		m |= codes[s[i:i+2]]
	}
	return m
}

// FakeHostReader is a HostReader over maps, for tests. Err, keyed by
// service name, path, SID or event source name, fails that read first.
type FakeHostReader struct {
	Services map[string]ServiceWant
	Paths    map[string]string
	Rights   map[string]bool
	Sources  map[string]bool
	Channels map[string]bool
	Err      map[string]error
}

func (f *FakeHostReader) Service(name string) (ServiceWant, error) {
	if err := f.Err[name]; err != nil {
		return ServiceWant{}, err
	}
	s, ok := f.Services[name]
	if !ok {
		return ServiceWant{}, ad.ErrNotFound
	}
	return s, nil
}

func (f *FakeHostReader) PathSDDL(path string) (string, error) {
	if err := f.Err[path]; err != nil {
		return "", err
	}
	s, ok := f.Paths[path]
	if !ok {
		return "", os.ErrNotExist
	}
	return s, nil
}

func (f *FakeHostReader) HasLogonRight(sid string) (bool, error) {
	if err := f.Err[sid]; err != nil {
		return false, err
	}
	return f.Rights[sid], nil
}

func (f *FakeHostReader) EventSourceExists(name string) (bool, error) {
	if err := f.Err[name]; err != nil {
		return false, err
	}
	return f.Sources[name], nil
}

func (f *FakeHostReader) EventChannelExists(name string) (bool, error) {
	if err := f.Err[name]; err != nil {
		return false, err
	}
	return f.Channels[name], nil
}

// hasFlag reports whether the SDDL ACE flags field holds the two-character
// token flag.
func hasFlag(flags, flag string) bool {
	for i := 0; i+2 <= len(flags); i += 2 {
		if flags[i:i+2] == flag {
			return true
		}
	}
	return false
}
