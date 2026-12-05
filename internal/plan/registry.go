package plan

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// ApplyRegistry is the Registry the CLI passes to plan, apply and
// uninstall: admin\apply.db, readable and writable only by SYSTEM and
// Administrators. apply creates the admin folder (with its ACL) itself, so
// on a first install the database cannot be opened until that step has
// run; until then registrations are held in memory and written, in order,
// by the first Register after the folder exists. The database is opened
// for each call and closed again, so apply can move a distrusted one aside.
type ApplyRegistry struct {
	Path string
	// Host re-checks apply.db (checkRegistry) immediately before any open
	// of an existing file. Its Root must be the folder above admin\.
	Host    Host
	pending []state.Object
	held    bool
}

// Holder is implemented by registries that can defer every write. apply
// holds the registry while a distrusted apply.db is still in place, so it
// is never opened, migrated or written, and releases it once that file has
// been moved aside.
type Holder interface {
	Hold()
	Release() error
}

var _ Holder = (*ApplyRegistry)(nil)

// Hold queues every registration in memory until Release.
func (r *ApplyRegistry) Hold() { r.held = true }

// Release ends Hold and writes the queue if the folder exists.
func (r *ApplyRegistry) Release() error {
	r.held = false
	return r.flush()
}

var _ Registry = (*ApplyRegistry)(nil)

// NewApplyRegistry returns the registry stored at path (…\admin\apply.db),
// checked through host before every open of an existing file.
func NewApplyRegistry(path string, host Host) *ApplyRegistry {
	return &ApplyRegistry{Path: path, Host: host}
}

// verify re-runs checkRegistry just before an existing apply.db is opened.
func (r *ApplyRegistry) verify() error {
	if r.Host == nil {
		return errors.New("plan: apply registry has no host to verify apply.db with")
	}
	t, err := checkRegistry(r.Host)
	if err != nil {
		return err
	}
	if !t.trusted {
		return fmt.Errorf("%w: %s (%s)", ErrUntrustedRegistry, r.Path, t.reason)
	}
	return nil
}

// sidesPresent reports an existing -wal, -shm or -journal next to apply.db.
func (r *ApplyRegistry) sidesPresent() error {
	for _, sfx := range sideFiles {
		if _, err := os.Lstat(r.Path + sfx); err == nil {
			return fmt.Errorf("%w: %s exists; refusing to open apply.db (plan again to move it aside)", ErrUntrustedRegistry, r.Path+sfx)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Registry lists the stored objects, then any still pending.
func (r *ApplyRegistry) Registry() ([]state.Object, error) {
	var out []state.Object
	if _, err := os.Stat(r.Path); err == nil {
		if err := r.verify(); err != nil {
			return nil, err
		}
		db, err := state.OpenApplyReadOnly(r.Path)
		if err != nil {
			return nil, err
		}
		out, err = db.Registry()
		db.Close()
		if err != nil {
			return nil, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return append(out, r.pending...), nil
}

// Register stores the object, or queues it while the folder is missing.
func (r *ApplyRegistry) Register(kind, name string, g ad.GUID, adopted bool) error {
	r.pending = append(r.pending, state.Object{Kind: kind, Name: name, GUID: g, Adopted: adopted})
	if r.held {
		return nil
	}
	return r.flush()
}

// flush writes the queue. A missing apply.db is created with O_EXCL
// (CREATE_NEW): an existing file is only ever one plan found trusted.
func (r *ApplyRegistry) flush() error {
	if len(r.pending) == 0 {
		return nil
	}
	if _, err := os.Stat(filepath.Dir(r.Path)); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := r.sidesPresent(); err != nil {
		return err
	}
	if _, err := os.Lstat(r.Path); errors.Is(err, fs.ErrNotExist) {
		f, err := os.OpenFile(r.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("create %s: %w", r.Path, err)
		}
		f.Close()
	} else if err != nil {
		return err
	} else if err := r.verify(); err != nil {
		return err
	}
	db, err := state.OpenApply(r.Path)
	if err != nil {
		return err
	}
	defer db.Close()
	for len(r.pending) > 0 {
		o := r.pending[0]
		if err := db.Register(o.Kind, o.Name, o.GUID, o.Adopted); err != nil {
			return fmt.Errorf("register %s %s: %w", o.Kind, o.Name, err)
		}
		r.pending = r.pending[1:]
	}
	return nil
}

// Pending lists registrations not yet written.
func (r *ApplyRegistry) Pending() []state.Object { return slices.Clone(r.pending) }
