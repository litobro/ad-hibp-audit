package hashstore

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

const testBits = 4

// fixture is a deterministic set of hashes grouped by bucket for a 4-bit store.
type fixture struct {
	byBucket [][][16]byte
	all      [][16]byte
}

func newFixture(seed uint64, perBucket int) fixture {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	f := fixture{byBucket: make([][][16]byte, 1<<testBits)}
	seen := map[[16]byte]bool{}
	for p := range f.byBucket {
		for len(f.byBucket[p]) < perBucket {
			var h [16]byte
			for i := range h {
				h[i] = byte(r.Uint32())
			}
			h[0] = byte(p)<<4 | h[0]&0x0f
			if seen[h] {
				continue
			}
			seen[h] = true
			f.byBucket[p] = append(f.byBucket[p], h)
			f.all = append(f.all, h)
		}
	}
	return f
}

// body renders one bucket as an HIBP range body: SUFFIX:COUNT, CRLF, in
// shuffled order and mixed case so the writer cannot rely on either.
func (f fixture) body(p int, lower bool) string {
	var b strings.Builder
	hs := append([][16]byte(nil), f.byBucket[p]...)
	rand.Shuffle(len(hs), func(i, j int) { hs[i], hs[j] = hs[j], hs[i] })
	for i, h := range hs {
		s := strings.ToUpper(hex.EncodeToString(h[:]))[testBits/4:]
		if lower {
			s = strings.ToLower(s)
		}
		fmt.Fprintf(&b, "%s:%d\r\n", s, i+1)
	}
	return b.String()
}

// buildStore writes a complete 4-bit store into dir, adding buckets in a
// random order from several goroutines.
func buildStore(t *testing.T, dir string, f fixture) Manifest {
	t.Helper()
	w, err := newWriterN(dir, testBits)
	if err != nil {
		t.Fatal(err)
	}
	order := rand.Perm(1 << testBits)
	var wg sync.WaitGroup
	errs := make(chan error, len(order))
	for i, p := range order {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- w.AddRange(uint32(p), strings.NewReader(f.body(p, i%2 == 0)))
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	m, err := w.Finish("test")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// writeVersion builds a store under root/hashes/<version> and points current at it.
func writeVersion(t *testing.T, root, version string, f fixture) Manifest {
	t.Helper()
	m := buildStore(t, filepath.Join(root, "hashes", version), f)
	if err := os.WriteFile(filepath.Join(root, "hashes", "current"), []byte(version), 0o644); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestWriterOutOfOrder(t *testing.T) {
	root := t.TempDir()
	f := newFixture(1, 50)
	m := writeVersion(t, root, "v1", f)

	if m.Count != uint64(len(f.all)) || m.PrefixBits != testBits || m.Version != "v1" || m.Source != "test" {
		t.Fatalf("manifest = %+v", m)
	}

	raw, err := os.ReadFile(filepath.Join(root, "hashes", "v1", "ntlm.bin"))
	if err != nil {
		t.Fatal(err)
	}
	want := append([][16]byte(nil), f.all...)
	sort.Slice(want, func(i, j int) bool { return bytes.Compare(want[i][:], want[j][:]) < 0 })
	if len(raw) != len(want)*16 {
		t.Fatalf("ntlm.bin size %d, want %d", len(raw), len(want)*16)
	}
	for i, h := range want {
		if !bytes.Equal(raw[i*16:i*16+16], h[:]) {
			t.Fatalf("entry %d out of order", i)
		}
	}

	idx, err := os.ReadFile(filepath.Join(root, "hashes", "v1", "index.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if len(idx) != 4<<testBits {
		t.Fatalf("index.bin size %d", len(idx))
	}
	for p := range 1 << testBits {
		if got := binary.LittleEndian.Uint32(idx[p*4:]); got != uint32(p*50) {
			t.Fatalf("index[%d] = %d, want %d", p, got, p*50)
		}
	}

	if err := validate(m, nil, true); err != nil {
		t.Fatalf("full validate: %v", err)
	}

	s, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Manifest().Count != m.Count {
		t.Fatalf("store manifest count %d", s.Manifest().Count)
	}
	for _, h := range f.all {
		if !s.Contains(&h) {
			t.Fatalf("Contains(%x) = false", h)
		}
		n := h
		n[15] ^= 1 // a neighbour that was not added
		if s.Contains(&n) {
			t.Fatalf("Contains(neighbour %x) = true", n)
		}
	}
	var zero, ones [16]byte
	for i := range ones {
		ones[i] = 0xff
	}
	if s.Contains(&zero) || s.Contains(&ones) {
		t.Fatal("Contains true for an extreme hash that was not added")
	}

	h := f.all[0]
	if a := testing.AllocsPerRun(100, func() { s.Contains(&h) }); a != 0 {
		t.Fatalf("Contains allocates %v per call", a)
	}
}

func TestWriterDropsZeroCount(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "hashes", "v1")
	w, err := newWriterN(dir, testBits)
	if err != nil {
		t.Fatal(err)
	}
	kept := "0123456789ABCDEF0123456789ABCDE"    // 31 hex: bucket 0
	dropped := "1123456789ABCDEF0123456789ABCDE" // padding entry, count 0
	if err := w.AddRange(0, strings.NewReader(kept+":3\n"+dropped+":0\n")); err != nil {
		t.Fatal(err)
	}
	for p := uint32(1); p < 1<<testBits; p++ {
		if err := w.AddRange(p, strings.NewReader("")); err != nil {
			t.Fatal(err)
		}
	}
	m, err := w.Finish("test")
	if err != nil {
		t.Fatal(err)
	}
	if m.Count != 1 {
		t.Fatalf("Count = %d, want 1", m.Count)
	}
	if err := os.WriteFile(filepath.Join(root, "hashes", "current"), []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	k, _ := hex.DecodeString("0" + kept)
	d, _ := hex.DecodeString("0" + dropped)
	if !s.Contains((*[16]byte)(k)) {
		t.Fatal("kept hash missing")
	}
	if s.Contains((*[16]byte)(d)) {
		t.Fatal("count-0 hash present")
	}
}

func TestWriterRejectsBadInput(t *testing.T) {
	cases := map[string]struct {
		prefix uint32
		body   string
	}{
		"short suffix":     {0, "ABC:1\n"},
		"non-hex suffix":   {0, "0123456789ABCDEF0123456789ABCDZ:1\n"},
		"missing count":    {0, "0123456789ABCDEF0123456789ABCDE\n"},
		"bad count":        {0, "0123456789ABCDEF0123456789ABCDE:x\n"},
		"prefix too large": {1 << testBits, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w, err := newWriterN(t.TempDir(), testBits)
			if err != nil {
				t.Fatal(err)
			}
			defer w.Close()
			if err := w.AddRange(c.prefix, strings.NewReader(c.body)); err == nil {
				t.Fatal("AddRange accepted bad input")
			}
		})
	}
	t.Run("duplicate prefix", func(t *testing.T) {
		w, err := newWriterN(t.TempDir(), testBits)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		if err := w.AddRange(3, strings.NewReader("")); err != nil {
			t.Fatal(err)
		}
		if err := w.AddRange(3, strings.NewReader("")); err == nil {
			t.Fatal("second AddRange of the same prefix accepted")
		}
	})
}

func TestWriterBackpressure(t *testing.T) {
	w, err := newWriterN(t.TempDir(), testBits)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	w.window = 2 // buffer at most prefixes next..next+1

	if err := w.AddRange(1, strings.NewReader("")); err != nil {
		t.Fatal(err)
	}
	// Prefix 5 is beyond the window while 0 is missing: it must wait.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := w.AddRangeContext(ctx, 5, strings.NewReader("")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("AddRangeContext(5) = %v, want DeadlineExceeded; buffering is unbounded", err)
	}
	if got := w.buffered(); got != 1 {
		t.Fatalf("%d ranges buffered, want 1", got)
	}

	done := make(chan error, 1)
	go func() { done <- w.AddRange(5, strings.NewReader("")) }()
	for _, p := range []uint32{0, 2, 3, 4} {
		if err := w.AddRange(p, strings.NewReader("")); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// Close wakes a writer blocked on the window.
	go func() { done <- w.AddRange(15, strings.NewReader("")) }()
	time.Sleep(20 * time.Millisecond)
	w.Close()
	if err := <-done; !errors.Is(err, errWriterClosed) {
		t.Fatalf("blocked AddRange after Close = %v, want errWriterClosed", err)
	}
}

func TestValidateRejectsEmptyStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "v")
	w, err := newWriterN(dir, testBits)
	if err != nil {
		t.Fatal(err)
	}
	for p := uint32(0); p < 1<<testBits; p++ {
		if err := w.AddRange(p, strings.NewReader("")); err != nil {
			t.Fatal(err)
		}
	}
	m, err := w.Finish("test")
	if err != nil {
		t.Fatal(err)
	}
	if err := validate(m, nil, true); err == nil {
		t.Fatal("empty store validated")
	}
}

func TestFinishMissingPrefix(t *testing.T) {
	w, err := newWriterN(t.TempDir(), testBits)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for p := uint32(0); p < 1<<testBits; p++ {
		if p == 7 {
			continue
		}
		if err := w.AddRange(p, strings.NewReader("")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Finish("test"); err == nil {
		t.Fatal("Finish succeeded with prefix 7 missing")
	}
}

func TestNewWriterProductionBits(t *testing.T) {
	w, err := NewWriter(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if w.bits != 20 {
		t.Fatalf("NewWriter bits = %d, want 20", w.bits)
	}
	if err := w.AddRange(0, strings.NewReader("0123456789ABCDEF0123456789A:2\r\n")); err != nil {
		t.Fatalf("27-char suffix rejected: %v", err)
	}
	if err := w.AddRange(1, strings.NewReader("0123456789ABCDEF0123456789AB:2\r\n")); err == nil {
		t.Fatal("28-char suffix accepted at 20 bits")
	}
}

func TestValidateShrunk(t *testing.T) {
	f := newFixture(2, 10)
	cur := buildStore(t, filepath.Join(t.TempDir(), "v"), f) // 160 hashes

	prev := Manifest{Count: cur.Count * 100 / 90, PrefixBits: testBits} // 177: 160 is 90.4%
	if err := Validate(cur, &prev); err != nil {
		t.Fatalf("90%%: %v", err)
	}
	prev.Count = cur.Count * 100 / 89 // 179: 160 is 89.4%
	if err := Validate(cur, &prev); err == nil {
		t.Fatal("89% of previous count validated")
	}
	prev.Count = 100 // exactly 90% boundary on round numbers
	cur2 := cur
	cur2.Count = 90
	if err := checkCount(cur2, &prev); err != nil {
		t.Fatalf("exactly 90: %v", err)
	}
	cur2.Count = 89
	if err := checkCount(cur2, &prev); err == nil {
		t.Fatal("exactly 89 validated")
	}
}

func TestValidateCorruptFile(t *testing.T) {
	for _, name := range []string{"ntlm.bin", "index.bin"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "v")
			m := buildStore(t, dir, newFixture(3, 10))
			if err := Validate(m, nil); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(dir, name)
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			b[len(b)/2] ^= 0x01
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
			err = Validate(m, nil)
			if err == nil || !strings.Contains(err.Error(), "SHA-256") {
				t.Fatalf("err = %v, want SHA-256 mismatch", err)
			}
		})
	}
}

func TestValidateRejectsBrokenStores(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string, m *Manifest){
		"truncated ntlm.bin": func(t *testing.T, dir string, m *Manifest) {
			truncateAndRehash(t, dir, "ntlm.bin", m, 16)
		},
		"empty store": func(t *testing.T, dir string, m *Manifest) {
			truncateAndRehash(t, dir, "ntlm.bin", m, int(m.Count)*16)
			m.Count = 0
		},
		"count lies": func(t *testing.T, dir string, m *Manifest) { m.Count++ },
		"missing hash entry": func(t *testing.T, dir string, m *Manifest) {
			delete(m.SHA256, "index.bin")
		},
		"no hashes at all": func(t *testing.T, dir string, m *Manifest) { m.SHA256 = nil },
		"prefix bits mismatch": func(t *testing.T, dir string, m *Manifest) {
			m.PrefixBits = 8
		},
		"unsorted entries": func(t *testing.T, dir string, m *Manifest) {
			b := readFile(t, dir, "ntlm.bin")
			var tmp [16]byte
			copy(tmp[:], b[16:32])
			copy(b[16:32], b[32:48])
			copy(b[32:48], tmp[:])
			writeAndRehash(t, dir, "ntlm.bin", b, m)
		},
		"entry in wrong bucket": func(t *testing.T, dir string, m *Manifest) {
			b := readFile(t, dir, "ntlm.bin")
			b[0] = 0xf0 // first entry of bucket 0 now has prefix f
			writeAndRehash(t, dir, "ntlm.bin", b, m)
		},
		"index not monotonic": func(t *testing.T, dir string, m *Manifest) {
			b := readFile(t, dir, "index.bin")
			binary.LittleEndian.PutUint32(b[4*5:], 1)
			writeAndRehash(t, dir, "index.bin", b, m)
		},
		"index beyond count": func(t *testing.T, dir string, m *Manifest) {
			b := readFile(t, dir, "index.bin")
			binary.LittleEndian.PutUint32(b[len(b)-4:], uint32(m.Count+1))
			writeAndRehash(t, dir, "index.bin", b, m)
		},
		"version not dir name": func(t *testing.T, dir string, m *Manifest) { m.Version = "other" },
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "v")
			m := buildStore(t, dir, newFixture(4, 10))
			breakIt(t, dir, &m)
			if err := validate(m, nil, true); err == nil {
				t.Fatal("broken store validated")
			}
		})
	}
}

func TestOpenRejectsBrokenStores(t *testing.T) {
	t.Run("no current", func(t *testing.T) {
		if _, err := Open(t.TempDir()); err == nil {
			t.Fatal("Open succeeded with no current pointer")
		}
	})
	t.Run("current escapes", func(t *testing.T) {
		root := t.TempDir()
		writeVersion(t, root, "v1", newFixture(5, 5))
		if err := os.WriteFile(filepath.Join(root, "hashes", "current"), []byte("../hashes/v1"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(root); err == nil {
			t.Fatal("Open followed a current pointer with a path in it")
		}
	})
	t.Run("truncated ntlm.bin", func(t *testing.T) {
		root := t.TempDir()
		writeVersion(t, root, "v1", newFixture(6, 5))
		if err := os.Truncate(filepath.Join(root, "hashes", "v1", "ntlm.bin"), 32); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(root); err == nil {
			t.Fatal("Open accepted a truncated ntlm.bin")
		}
	})
}

func readFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// writeAndRehash replaces a file and fixes its manifest hash, so only the
// structural checks can catch the damage.
func writeAndRehash(t *testing.T, dir, name string, b []byte, m *Manifest) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
		t.Fatal(err)
	}
	sum, err := fileSHA256(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	m.SHA256[name] = sum
}

func truncateAndRehash(t *testing.T, dir, name string, m *Manifest, cut int) {
	t.Helper()
	b := readFile(t, dir, name)
	writeAndRehash(t, dir, name, b[:len(b)-cut], m)
}
