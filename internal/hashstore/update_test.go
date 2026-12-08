package hashstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const plenty = uint64(1) << 40

func freeOf(n uint64) func(string) (uint64, error) {
	return func(string) (uint64, error) { return n, nil }
}

// fetchAll returns a fetch func that adds every bucket of f, failing after
// failAfter buckets when failAfter >= 0.
func fetchAll(f fixture, failAfter int) func(context.Context, *Writer) error {
	return func(ctx context.Context, w *Writer) error {
		for p := range 1 << testBits {
			if p == failAfter {
				return errors.New("download killed")
			}
			if err := w.AddRangeContext(ctx, uint32(p), strings.NewReader(f.body(p, false))); err != nil {
				return err
			}
		}
		return nil
	}
}

func readCurrent(t *testing.T, root string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "hashes", "current"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func listDirs(t *testing.T, root string) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(root, "hashes"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func TestUpdateFirstRun(t *testing.T) {
	root := t.TempDir()
	f := newFixture(10, 20)
	m, err := update(context.Background(), root, testBits, UpdateOptions{}, fetchAll(f, -1), freeOf(plenty))
	if err != nil {
		t.Fatal(err)
	}
	if readCurrent(t, root) != m.Version {
		t.Fatalf("current = %q, want %q", readCurrent(t, root), m.Version)
	}
	s, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Manifest().Count != uint64(len(f.all)) || !s.Contains(&f.all[7]) {
		t.Fatalf("store after update: %+v", s.Manifest())
	}
	if _, err := os.Stat(filepath.Join(root, "hashes", "current.tmp")); !os.IsNotExist(err) {
		t.Fatalf("current.tmp left behind: %v", err)
	}
}

func TestUpdateKeepsCurrentOnFailure(t *testing.T) {
	root := t.TempDir()
	f := newFixture(11, 20)
	old, err := update(context.Background(), root, testBits, UpdateOptions{}, fetchAll(f, -1), freeOf(plenty))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := update(context.Background(), root, testBits, UpdateOptions{}, fetchAll(f, 8), freeOf(plenty)); err == nil {
		t.Fatal("update succeeded although fetch failed halfway")
	}
	if got := readCurrent(t, root); got != old.Version {
		t.Fatalf("current moved to %q after a failed update", got)
	}
	if dirs := listDirs(t, root); len(dirs) != 1 || dirs[0] != old.Version {
		t.Fatalf("partial dir not removed: %v", dirs)
	}

	// A fetch that "succeeds" without adding every prefix must not flip either.
	short := func(ctx context.Context, w *Writer) error {
		return w.AddRangeContext(ctx, 0, strings.NewReader(f.body(0, false)))
	}
	if _, err := update(context.Background(), root, testBits, UpdateOptions{}, short, freeOf(plenty)); err == nil {
		t.Fatal("update succeeded with an incomplete store")
	}
	if got := readCurrent(t, root); got != old.Version {
		t.Fatalf("current moved to %q after an incomplete store", got)
	}

	// A store that shrank below 90% of the previous one must not flip.
	small := newFixture(12, 10)
	if _, err := update(context.Background(), root, testBits, UpdateOptions{}, fetchAll(small, -1), freeOf(plenty)); err == nil {
		t.Fatal("update succeeded with a shrunk store")
	}
	if got := readCurrent(t, root); got != old.Version {
		t.Fatalf("current moved to %q after a shrunk store", got)
	}
	if dirs := listDirs(t, root); len(dirs) != 1 {
		t.Fatalf("rejected dirs not removed: %v", dirs)
	}

	// Cancelling the context mid-fetch also leaves current alone.
	ctx, cancel := context.WithCancel(context.Background())
	cancelling := func(ctx context.Context, w *Writer) error {
		if err := w.AddRangeContext(ctx, 0, strings.NewReader(f.body(0, false))); err != nil {
			return err
		}
		cancel()
		return ctx.Err()
	}
	if _, err := update(ctx, root, testBits, UpdateOptions{}, cancelling, freeOf(plenty)); err == nil {
		t.Fatal("update succeeded after cancel")
	}
	if got := readCurrent(t, root); got != old.Version {
		t.Fatalf("current moved to %q after cancel", got)
	}
}

func TestUpdateNoSpace(t *testing.T) {
	root := t.TempDir()
	f := newFixture(13, 20)

	// No previous store: the estimate is 30 GiB.
	_, err := update(context.Background(), root, testBits, UpdateOptions{}, fetchAll(f, -1), freeOf(30<<30))
	if !errors.Is(err, ErrNoSpace) {
		t.Fatalf("err = %v, want ErrNoSpace", err)
	}
	if _, err := os.Stat(filepath.Join(root, "hashes", "current")); !os.IsNotExist(err) {
		t.Fatalf("current written despite ErrNoSpace: %v", err)
	}

	old, err := update(context.Background(), root, testBits, UpdateOptions{}, fetchAll(f, -1), freeOf(33<<30))
	if err != nil {
		t.Fatal(err)
	}

	// With a previous store the estimate is its ntlm.bin size × 1.10.
	size := uint64(len(f.all) * 16)
	need := size + size/10
	called := false
	fetch := func(ctx context.Context, w *Writer) error { called = true; return fetchAll(f, -1)(ctx, w) }
	_, err = update(context.Background(), root, testBits, UpdateOptions{}, fetch, freeOf(need-1))
	if !errors.Is(err, ErrNoSpace) {
		t.Fatalf("err = %v, want ErrNoSpace", err)
	}
	if called {
		t.Fatal("fetch ran although there was no space")
	}
	if got := readCurrent(t, root); got != old.Version {
		t.Fatalf("current moved to %q", got)
	}
	if _, err := update(context.Background(), root, testBits, UpdateOptions{}, fetchAll(f, -1), freeOf(need)); err != nil {
		t.Fatalf("exactly enough space: %v", err)
	}

	freeErr := func(string) (uint64, error) { return 0, errors.New("statfs failed") }
	if _, err := update(context.Background(), root, testBits, UpdateOptions{}, fetchAll(f, -1), freeErr); err == nil {
		t.Fatal("update ran although free space could not be read")
	}
}

func TestUpdateKeepsOnePrevious(t *testing.T) {
	root := t.TempDir()
	f := newFixture(14, 20)
	var versions []string
	for range 3 {
		m, err := update(context.Background(), root, testBits, UpdateOptions{}, fetchAll(f, -1), freeOf(plenty))
		if err != nil {
			t.Fatal(err)
		}
		versions = append(versions, m.Version)
	}
	// Leftover junk from a crashed run is pruned too.
	if err := os.MkdirAll(filepath.Join(root, "hashes", "00000000T000000Z"), 0o755); err != nil {
		t.Fatal(err)
	}
	m, err := update(context.Background(), root, testBits, UpdateOptions{}, fetchAll(f, -1), freeOf(plenty))
	if err != nil {
		t.Fatal(err)
	}
	versions = append(versions, m.Version)

	got := listDirs(t, root)
	want := []string{versions[2], versions[3]}
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("dirs = %v, want %v", got, want)
	}
	if readCurrent(t, root) != versions[3] {
		t.Fatalf("current = %q", readCurrent(t, root))
	}
	prev, err := PreviousManifest(root)
	if err != nil || prev == nil || prev.Version != versions[2] {
		t.Fatalf("PreviousManifest = %+v, %v; want %s", prev, err, versions[2])
	}
	for i := 0; i < 3; i++ {
		if versions[i] == versions[i+1] {
			t.Fatalf("duplicate version %q", versions[i])
		}
	}
}

func TestUpdateRefusesUnreadableCurrent(t *testing.T) {
	breakers := map[string]func(t *testing.T, hdir, ver string){
		"corrupt manifest": func(t *testing.T, hdir, ver string) {
			writeTestFile(t, filepath.Join(hdir, ver, manifestFile), "{not json")
		},
		"missing manifest": func(t *testing.T, hdir, ver string) {
			if err := os.Remove(filepath.Join(hdir, ver, manifestFile)); err != nil {
				t.Fatal(err)
			}
		},
		"current names a missing dir": func(t *testing.T, hdir, ver string) {
			writeTestFile(t, filepath.Join(hdir, "current"), "20990101T000000Z")
		},
		"current is not a version name": func(t *testing.T, hdir, ver string) {
			writeTestFile(t, filepath.Join(hdir, "current"), "../"+ver)
		},
		"manifest of another version": func(t *testing.T, hdir, ver string) {
			p := filepath.Join(hdir, ver, manifestFile)
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, p, strings.Replace(string(b), ver, "19990101T000000Z", 1))
		},
	}
	for name, breakIt := range breakers {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			hdir := filepath.Join(root, "hashes")
			old, err := update(context.Background(), root, testBits, UpdateOptions{}, fetchAll(newFixture(20, 20), -1), freeOf(plenty))
			if err != nil {
				t.Fatal(err)
			}
			breakIt(t, hdir, old.Version)
			pointer := readCurrent(t, root)
			dirs := strings.Join(listDirs(t, root), ",")

			// A tiny fetch (e.g. a proxy serving near-empty bodies) must not
			// slip past a missing shrink baseline.
			tiny := newFixture(21, 1)
			called := false
			fetch := func(ctx context.Context, w *Writer) error { called = true; return fetchAll(tiny, -1)(ctx, w) }
			_, err = update(context.Background(), root, testBits, UpdateOptions{}, fetch, freeOf(plenty))
			if !errors.Is(err, ErrCurrentUnreadable) {
				t.Fatalf("err = %v, want ErrCurrentUnreadable", err)
			}
			if called {
				t.Fatal("fetch ran although current was unreadable")
			}
			if readCurrent(t, root) != pointer || strings.Join(listDirs(t, root), ",") != dirs {
				t.Fatal("refused update changed the store")
			}

			// The operator override builds the store without a baseline and
			// records no previous version.
			m, err := update(context.Background(), root, testBits, UpdateOptions{AllowUnreadableCurrent: true}, fetchAll(tiny, -1), freeOf(plenty))
			if err != nil {
				t.Fatalf("override: %v", err)
			}
			if readCurrent(t, root) != m.Version {
				t.Fatal("override did not flip current")
			}
			prev, err := PreviousManifest(root)
			if err != nil || prev != nil {
				t.Fatalf("PreviousManifest after override = %+v, %v; want nil, nil", prev, err)
			}
		})
	}
}

func TestPreviousManifestUnreadable(t *testing.T) {
	root := t.TempDir()
	hdir := filepath.Join(root, "hashes")
	f := newFixture(22, 20)

	if prev, err := PreviousManifest(root); err != nil || prev != nil {
		t.Fatalf("empty root: %+v, %v; want nil, nil", prev, err)
	}
	first, err := update(context.Background(), root, testBits, UpdateOptions{}, fetchAll(f, -1), freeOf(plenty))
	if err != nil {
		t.Fatal(err)
	}
	if prev, err := PreviousManifest(root); err != nil || prev != nil {
		t.Fatalf("first store: %+v, %v; want nil, nil", prev, err)
	}
	if _, err := update(context.Background(), root, testBits, UpdateOptions{}, fetchAll(f, -1), freeOf(plenty)); err != nil {
		t.Fatal(err)
	}
	prev, err := PreviousManifest(root)
	if err != nil || prev == nil || prev.Version != first.Version {
		t.Fatalf("PreviousManifest = %+v, %v; want %s", prev, err, first.Version)
	}

	manifest := filepath.Join(hdir, first.Version, manifestFile)
	good, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(t *testing.T){
		"corrupt manifest": func(t *testing.T) { writeTestFile(t, manifest, "{") },
		"missing dir": func(t *testing.T) {
			writeTestFile(t, filepath.Join(hdir, "previous"), "20990101T000000Z")
		},
		"bad pointer": func(t *testing.T) { writeTestFile(t, filepath.Join(hdir, "previous"), "..") },
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			breakIt(t)
			defer writeTestFile(t, manifest, string(good))
			defer writeTestFile(t, filepath.Join(hdir, "previous"), first.Version)
			prev, err := PreviousManifest(root)
			if !errors.Is(err, ErrPreviousUnreadable) || prev != nil {
				t.Fatalf("PreviousManifest = %+v, %v; want ErrPreviousUnreadable", prev, err)
			}
		})
	}
}

func writeTestFile(t *testing.T, name, s string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}
