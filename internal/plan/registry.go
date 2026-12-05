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

// StateRegistry is the Registry the CLI passes to plan and apply. state.db
// lives in state\sync, which apply itself creates with its ACL, so on a
// first install the registry cannot be opened until that step has run.
// Until then registrations are held in memory and written, in order, by
// the first Register after the folder exists. The database is opened for
// each call and closed again, so apply can move a pre-existing state.db
// aside.
type StateRegistry struct {
	Path    string
	pending []state.Object
}

var _ Registry = (*StateRegistry)(nil)

// NewStateRegistry returns the registry stored at path (…\state\sync\state.db).
func NewStateRegistry(path string) *StateRegistry { return &StateRegistry{Path: path} }

// Registry lists the stored objects, then any still pending.
func (r *StateRegistry) Registry() ([]state.Object, error) {
	var out []state.Object
	if _, err := os.Stat(r.Path); err == nil {
		db, err := state.OpenStateReadOnly(r.Path)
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
func (r *StateRegistry) Register(kind, name string, g ad.GUID, adopted bool) error {
	r.pending = append(r.pending, state.Object{Kind: kind, Name: name, GUID: g, Adopted: adopted})
	if _, err := os.Stat(filepath.Dir(r.Path)); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return r.flush()
}

func (r *StateRegistry) flush() error {
	db, err := state.OpenState(r.Path)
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

// Pending lists registrations not yet written (apply reports them if it
// stops before state\sync exists).
func (r *StateRegistry) Pending() []state.Object { return slices.Clone(r.pending) }
