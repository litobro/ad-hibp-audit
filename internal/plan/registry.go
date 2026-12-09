package plan

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// ErrRegistryUnusable means a trusted apply.db could not be recovered or
// read. Plan then moves it (and its side files) aside like an untrusted one.
var ErrRegistryUnusable = errors.New("plan: apply.db is unusable")

// ApplyRegistry is the Registry the CLI passes to plan, apply and
// uninstall: admin\apply.db, readable and writable only by SYSTEM and
// Administrators.
//
//   - Every open of an existing apply.db is preceded by checkRegistry, and
//     the create of a new one by the same check of admin\.
//   - apply creates admin\ (with its ACL) itself, so on a first install the
//     registry cannot be opened until that step has run; until then
//     registrations are held in memory and written, in order, by the first
//     Register after the folder exists.
//   - The database is opened for each call and closed again, so apply can
//     move a distrusted one aside.
//   - A side file left by an interrupted write (a hot -journal) is
//     recovered by a read-write open as the administrator before anything
//     else reads the file.
type ApplyRegistry struct {
	Path    string
	Host    Host
	pending []state.Object
	held    bool
}

var _ Registry = (*ApplyRegistry)(nil)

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

// NewApplyRegistry returns the registry at path, which must be
// applyDBPath(host.Root()) so that the file opened is the one checkRegistry
// examines.
func NewApplyRegistry(path string, host Host) (*ApplyRegistry, error) {
	if host == nil {
		return nil, errors.New("plan: apply registry needs a host")
	}
	if want := applyDBPath(host.Root()); path != want {
		return nil, fmt.Errorf("plan: apply registry path %s is not %s", path, want)
	}
	return &ApplyRegistry{Path: path, Host: host}, nil
}

// verify runs checkRegistry; anything but trusted is an error.
func (r *ApplyRegistry) verify() error {
	t, err := checkRegistry(r.Host)
	if err != nil {
		return err
	}
	if !t.trusted {
		return fmt.Errorf("%w: %s (%s)", ErrUntrustedRegistry, r.Path, t.reason)
	}
	return nil
}

func exists(p string) (bool, error) {
	_, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// sidesPresent reports an existing -wal, -shm or -journal next to apply.db.
func (r *ApplyRegistry) sidesPresent() (bool, error) {
	for _, sfx := range sideFiles {
		ok, err := exists(r.Path + sfx)
		if err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

// recover rolls back a hot journal (or folds in any side file) by opening
// apply.db read-write as the administrator, inside the verified admin\,
// then re-verifies. It does not migrate the file. The caller has verified
// the registry.
func (r *ApplyRegistry) recover() error {
	sides, err := r.sidesPresent()
	if err != nil || !sides {
		return err
	}
	db, err := state.OpenApplyExisting(r.Path)
	if err != nil {
		return fmt.Errorf("%w: recover %s: %v", ErrRegistryUnusable, r.Path, err)
	}
	if err := db.Close(); err != nil {
		return fmt.Errorf("%w: recover %s: %v", ErrRegistryUnusable, r.Path, err)
	}
	if err := r.verify(); err != nil {
		return err
	}
	if sides, err := r.sidesPresent(); err != nil {
		return err
	} else if sides {
		return fmt.Errorf("%w: %s still has side files after recovery", ErrRegistryUnusable, r.Path)
	}
	return nil
}

// Registry lists the stored objects, then any still pending.
func (r *ApplyRegistry) Registry() ([]state.Object, error) {
	var out []state.Object
	ok, err := exists(r.Path)
	if err != nil {
		return nil, err
	}
	if ok {
		if err := r.verify(); err != nil {
			return nil, err
		}
		if err := r.recover(); err != nil {
			return nil, err
		}
		db, err := state.OpenApplyReadOnly(r.Path)
		if errors.Is(err, state.ErrSchemaNewer) {
			// A newer build's file is not unusable: it must not be moved
			// aside, so plan stops here instead.
			return nil, fmt.Errorf("plan: %s was migrated by a newer build: %w", r.Path, err)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRegistryUnusable, err)
		}
		out, err = db.Registry()
		db.Close()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRegistryUnusable, err)
		}
	}
	return append(out, r.pending...), nil
}

// Register stores the object, or queues it while the folder is missing or
// the registry is held.
func (r *ApplyRegistry) Register(kind, name string, g ad.GUID, adopted bool) error {
	r.pending = append(r.pending, state.Object{Kind: kind, Name: name, GUID: g, Adopted: adopted})
	if r.held {
		return nil
	}
	return r.flush()
}

// Unregister forgets an object: any queued registration of it is dropped,
// and the stored row, if apply.db exists, is deleted (after the same checks
// as every open).
func (r *ApplyRegistry) Unregister(kind, name string) error {
	r.pending = slices.DeleteFunc(r.pending, func(o state.Object) bool { return o.Kind == kind && o.Name == name })
	if r.held {
		// The registry in place is being moved aside unread: nothing in it
		// survives, so there is nothing to forget.
		return nil
	}
	ok, err := exists(r.Path)
	if err != nil || !ok {
		return err
	}
	if err := r.flush(); err != nil {
		return err
	}
	if err := r.verify(); err != nil {
		return err
	}
	if err := r.recover(); err != nil {
		return err
	}
	db, err := state.OpenApply(r.Path)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.Unregister(kind, name)
}

// flush writes the queue once admin\ exists. Both branches first run
// checkRegistry: before a create it vets admin\ (trusted owner, admin-only
// protected DACL, no untrusted writer, no reparse point); before an open
// it vets admin\ and apply.db, then recovers any side file. A side file
// next to a missing apply.db is refused. A new apply.db is created with
// CREATE_NEW and owner BUILTIN\Administrators.
func (r *ApplyRegistry) flush() error {
	if len(r.pending) == 0 {
		return nil
	}
	dir, err := r.Host.PathInfo(adminDir(r.Host.Root()))
	if err != nil {
		return err
	}
	if !dir.Exists {
		return nil
	}
	if err := r.verify(); err != nil {
		return err
	}
	ok, err := exists(r.Path)
	if err != nil {
		return err
	}
	if ok {
		if err := r.recover(); err != nil {
			return err
		}
	} else {
		if sides, err := r.sidesPresent(); err != nil {
			return err
		} else if sides {
			return fmt.Errorf("%w: side files of %s exist without it (plan again to move them aside)", ErrUntrustedRegistry, r.Path)
		}
		if err := createAdminOwned(r.Path); err != nil {
			return fmt.Errorf("create %s: %w", r.Path, err)
		}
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
