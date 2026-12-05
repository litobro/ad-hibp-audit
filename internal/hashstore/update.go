package hashstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"
)

// ErrNoSpace means the volume lacks room for a new store version.
var ErrNoSpace = errors.New("hashstore: not enough free space for a store update")

// Source is recorded in the manifest of stores built by Update.
const Source = "https://api.pwnedpasswords.com/range/{prefix}?mode=ntlm"

// defaultEstimate is the size assumed for a new ntlm.bin when there is no
// previous store to measure.
const defaultEstimate = 30 << 30

// Update builds a new version under root/hashes/<UTC timestamp>/ by calling
// fetch, validates it against the current version, and only then points
// root/hashes/current at it (written to current.tmp, then renamed). The
// previous version is kept and older ones are deleted.
//
// Before fetching it checks that free(root/hashes) is at least 1.10 × the
// current ntlm.bin size (30 GiB if there is none), else it returns
// ErrNoSpace. On any failure, including a fetch that returns without adding
// every prefix, the new directory is removed and current is not touched.
func Update(ctx context.Context, root string, fetch func(ctx context.Context, w *Writer) error, free func(path string) (uint64, error)) (Manifest, error) {
	return update(ctx, root, prodBits, fetch, free)
}

func update(ctx context.Context, root string, bits int, fetch func(ctx context.Context, w *Writer) error, free func(path string) (uint64, error)) (Manifest, error) {
	hdir := filepath.Join(root, "hashes")
	if err := os.MkdirAll(hdir, 0o755); err != nil {
		return Manifest{}, err
	}
	cur, err := readPointer(hdir)
	if err != nil {
		return Manifest{}, err
	}
	removeIncomplete(hdir, cur)

	var prev *Manifest
	estimate := uint64(defaultEstimate)
	if cur != "" {
		if fi, err := os.Stat(filepath.Join(hdir, cur, ntlmFile)); err == nil {
			estimate = uint64(fi.Size())
		}
		if m, err := ReadManifest(filepath.Join(hdir, cur)); err == nil {
			prev = &m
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

	if err := writePointer(hdir, m.Version); err != nil {
		os.RemoveAll(dir)
		return Manifest{}, err
	}
	prune(hdir, m.Version, cur)
	return m, nil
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

// writePointer atomically replaces hdir/current with version.
func writePointer(hdir, version string) error {
	tmp := filepath.Join(hdir, "current.tmp")
	os.Remove(tmp)
	if err := writeFileSync(tmp, []byte(version+"\n")); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(hdir, "current")); err != nil {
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

// PreviousManifest returns the manifest of the newest version under
// root/hashes other than the current one, or nil if there is none. Like the
// rest of the store it is written by the sync identity, so it is untrusted.
func PreviousManifest(root string) (*Manifest, error) {
	hdir := filepath.Join(root, "hashes")
	cur, err := readPointer(hdir)
	if err != nil {
		return nil, err
	}
	names := versionDirs(hdir)
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for _, name := range names {
		if name == cur {
			continue
		}
		m, err := ReadManifest(filepath.Join(hdir, name))
		if err == nil {
			return &m, nil
		}
	}
	return nil, nil
}
