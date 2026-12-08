package hashstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// ErrNoSpace means the volume lacks room for a new store version.
var ErrNoSpace = errors.New("hashstore: not enough free space for a store update")

// ErrCurrentUnreadable means root/hashes/current exists but the version it
// names (or the pointer itself) cannot be read, so there is no baseline for
// the 90% shrink check. Update refuses to run; an operator who has checked
// the store can retry with UpdateOptions.AllowUnreadableCurrent.
var ErrCurrentUnreadable = errors.New("hashstore: current store unreadable; no baseline for the shrink check")

// ErrPreviousUnreadable means root/hashes/previous names a version that
// cannot be read.
var ErrPreviousUnreadable = errors.New("hashstore: previous store unreadable")

// UpdateOptions changes how Update treats the existing store.
type UpdateOptions struct {
	// AllowUnreadableCurrent lets Update build a new store when the current
	// one cannot be read. The new store is then accepted without a shrink
	// check and recorded with no previous version. It is an operator
	// recovery switch; false by default.
	AllowUnreadableCurrent bool
}

// Source is recorded in the manifest of stores built by Update.
const Source = "https://api.pwnedpasswords.com/range/{prefix}?mode=ntlm"

// defaultEstimate is the size assumed for a new ntlm.bin when there is no
// previous store to measure.
const defaultEstimate = 30 << 30

// Update builds a new version under root/hashes/<UTC timestamp>/ by calling
// fetch, validates it against the current version, and only then points
// root/hashes/current at it (written to current.tmp, then renamed). The
// previous version is kept (and named in root/hashes/previous) and older
// ones are deleted.
//
// Before fetching it checks that free(root/hashes) is at least 1.10 × the
// current ntlm.bin size (30 GiB if there is none), else it returns
// ErrNoSpace. On any failure, including a fetch that returns without adding
// every prefix, the new directory is removed and current is not touched.
//
// If current exists but its pointer or manifest cannot be read, Update fails
// with ErrCurrentUnreadable before fetching and changes nothing.
func Update(ctx context.Context, root string, fetch func(ctx context.Context, w *Writer) error, free func(path string) (uint64, error)) (Manifest, error) {
	return UpdateWithOptions(ctx, root, UpdateOptions{}, fetch, free)
}

// UpdateWithOptions is Update with options.
func UpdateWithOptions(ctx context.Context, root string, o UpdateOptions, fetch func(ctx context.Context, w *Writer) error, free func(path string) (uint64, error)) (Manifest, error) {
	return update(ctx, root, prodBits, o, fetch, free)
}

func update(ctx context.Context, root string, bits int, o UpdateOptions, fetch func(ctx context.Context, w *Writer) error, free func(path string) (uint64, error)) (Manifest, error) {
	hdir := filepath.Join(root, "hashes")
	if err := os.MkdirAll(hdir, 0o755); err != nil {
		return Manifest{}, err
	}
	cur, prev, err := currentBaseline(hdir)
	if err != nil {
		if !o.AllowUnreadableCurrent {
			return Manifest{}, err
		}
		prev = nil // operator override: no shrink baseline
	}
	removeIncomplete(hdir, cur)

	estimate := uint64(defaultEstimate)
	if cur != "" {
		if fi, err := os.Stat(filepath.Join(hdir, cur, ntlmFile)); err == nil {
			estimate = uint64(fi.Size())
		}
	}
	need := estimate + estimate/10
	avail, err := free(hdir)
	if err != nil {
		return Manifest{}, fmt.Errorf("hashstore: reading free space: %w", err)
	}
	if avail < need {
		return Manifest{}, fmt.Errorf("%w: %d bytes free, %d needed", ErrNoSpace, avail, need)
	}

	dir, err := newVersionDir(hdir)
	if err != nil {
		return Manifest{}, err
	}
	w, err := newWriterN(dir, bits)
	if err != nil {
		os.RemoveAll(dir)
		return Manifest{}, err
	}
	m, err := build(ctx, w, fetch, prev)
	if err != nil {
		w.Close()
		os.RemoveAll(dir)
		return Manifest{}, err
	}

	// Record the old version as previous before flipping current, so the
	// audit always has the baseline the new store was checked against. With
	// no readable baseline, previous is removed rather than left stale.
	if prev != nil {
		err = writePointer(hdir, previousPointer, prev.Version)
	} else if err = os.Remove(filepath.Join(hdir, previousPointer)); errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err == nil {
		err = writePointer(hdir, currentPointer, m.Version)
	}
	if err != nil {
		os.RemoveAll(dir)
		return Manifest{}, err
	}
	prune(hdir, m.Version, cur)
	return m, nil
}

// currentBaseline returns the current version name and its manifest, or
// ("", nil, nil) when there is no current store. A current pointer that is
// invalid, or names a version whose manifest cannot be read or does not
// match, is ErrCurrentUnreadable; cur is still returned when it was a valid
// name, so removeIncomplete and prune leave that directory alone.
func currentBaseline(hdir string) (string, *Manifest, error) {
	cur, err := readPointer(hdir)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrCurrentUnreadable, err)
	}
	if cur == "" {
		return "", nil, nil
	}
	m, err := ReadManifest(filepath.Join(hdir, cur))
	if err != nil {
		return cur, nil, fmt.Errorf("%w: %v", ErrCurrentUnreadable, err)
	}
	if m.Version != cur {
		return cur, nil, fmt.Errorf("%w: manifest version %q, current %q", ErrCurrentUnreadable, m.Version, cur)
	}
	return cur, &m, nil
}

func build(ctx context.Context, w *Writer, fetch func(ctx context.Context, w *Writer) error, prev *Manifest) (Manifest, error) {
	if err := fetch(ctx, w); err != nil {
		return Manifest{}, err
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	m, err := w.Finish(Source)
	if err != nil {
		return Manifest{}, err
	}
	if err := Validate(m, prev); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// newVersionDir creates hdir/<UTC timestamp>, adding -2, -3... if a version
// with that name exists.
func newVersionDir(hdir string) (string, error) {
	base := time.Now().UTC().Format("20060102T150405Z")
	name := base
	for i := 2; ; i++ {
		dir := filepath.Join(hdir, name)
		err := os.Mkdir(dir, 0o755)
		if err == nil {
			return dir, nil
		}
		if !errors.Is(err, os.ErrExist) || i > 1000 {
			return "", err
		}
		name = base + "-" + strconv.Itoa(i)
	}
}

// writePointer atomically replaces the pointer file hdir/name with version.
func writePointer(hdir, name, version string) error {
	tmp := filepath.Join(hdir, name+".tmp")
	os.Remove(tmp)
	if err := writeFileSync(tmp, []byte(version+"\n")); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(hdir, name)); err != nil {
		os.Remove(tmp)
		return err
	}
	syncDir(hdir)
	return nil
}

// removeIncomplete deletes version directories without a manifest (left by
// a crashed update) other than cur, so they do not eat the free space.
func removeIncomplete(hdir, cur string) {
	for _, name := range versionDirs(hdir) {
		if name == cur {
			continue
		}
		if _, err := os.Stat(filepath.Join(hdir, name, manifestFile)); errors.Is(err, os.ErrNotExist) {
			os.RemoveAll(filepath.Join(hdir, name))
		}
	}
}

// prune deletes every version directory except cur and prev. It is best
// effort: a directory still in use (mapped by a running audit on Windows)
// survives and is retried on the next update.
func prune(hdir, cur, prev string) {
	for _, name := range versionDirs(hdir) {
		if name != cur && name != prev {
			os.RemoveAll(filepath.Join(hdir, name))
		}
	}
}

func versionDirs(hdir string) []string {
	ents, err := os.ReadDir(hdir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && validVersionName(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out
}

// PreviousManifest returns the manifest of the version named in
// root/hashes/previous: the store the current one was checked against when
// it was installed. It returns nil, nil only when no previous version is
// recorded (the first store, or one installed with AllowUnreadableCurrent).
// A recorded version that cannot be read is ErrPreviousUnreadable, never
// nil, so a caller cannot silently lose the shrink check. Like the rest of
// the store it is written by the sync identity, so it is untrusted.
func PreviousManifest(root string) (*Manifest, error) {
	hdir := filepath.Join(root, "hashes")
	name, err := readPointerFile(hdir, previousPointer)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPreviousUnreadable, err)
	}
	if name == "" {
		return nil, nil
	}
	m, err := ReadManifest(filepath.Join(hdir, name))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPreviousUnreadable, err)
	}
	if m.Version != name {
		return nil, fmt.Errorf("%w: manifest version %q, previous %q", ErrPreviousUnreadable, m.Version, name)
	}
	return &m, nil
}
