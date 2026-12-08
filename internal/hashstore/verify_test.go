package hashstore

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type countingHasher struct{ n int }

func (c *countingHasher) hash(p string) (string, error) { c.n++; return fileSHA256(p) }

// The full SHA-256 of a store version is computed once; a later validation
// of the same version with the same file identities skips it, keeping every
// cheap check (test-run fix item 6).
func TestValidateWithSkipsHashForKnownIdentity(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "20261203T001500Z")
	m := buildStore(t, dir, newFixture(11, 20))
	m.Version = "20261203T001500Z"
	h := &countingHasher{}
	v, err := ValidateWith(m, nil, ValidateOptions{Hasher: h.hash})
	if err != nil {
		t.Fatal(err)
	}
	if h.n != 2 || v.Version != m.Version || v.NTLM.Size != int64(m.Count)*16 || v.NTLMSHA != m.SHA256[ntlmFile] {
		t.Fatalf("first verify: %d hashes, %+v", h.n, v)
	}
	h.n = 0
	v2, err := ValidateWith(m, nil, ValidateOptions{Hasher: h.hash, Known: &v})
	if err != nil {
		t.Fatal(err)
	}
	if h.n != 0 {
		t.Fatalf("hashed %d files for an unchanged, verified version", h.n)
	}
	if v2 != v {
		t.Fatalf("verified record changed: %+v vs %+v", v2, v)
	}

	// An identity change (here the write time) forces a full re-verify.
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(dir, ntlmFile), later, later); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateWith(m, nil, ValidateOptions{Hasher: h.hash, Known: &v}); err != nil {
		t.Fatal(err)
	}
	if h.n != 2 {
		t.Fatalf("identity change: hashed %d files, want 2", h.n)
	}

	// A record for another version, or whose sums differ from the manifest
	// (the sync side rewrote it), is not trusted either.
	for _, k := range []Verified{
		func() Verified { x := v; x.Version = "20261202T001500Z"; return x }(),
		func() Verified { x := v; x.NTLMSHA = strings.Repeat("0", 64); return x }(),
	} {
		h.n = 0
		cur, _ := ValidateWith(m, nil, ValidateOptions{Hasher: h.hash})
		k.NTLM, k.Index = cur.NTLM, cur.Index
		h.n = 0
		if _, err := ValidateWith(m, nil, ValidateOptions{Hasher: h.hash, Known: &k}); err != nil {
			t.Fatal(err)
		}
		if h.n != 2 {
			t.Fatalf("untrusted record %+v: hashed %d files", k, h.n)
		}
	}
}

// A mismatched SHA-256 on the first verify still refuses the store.
func TestValidateWithMismatchRefuses(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "v")
	m := buildStore(t, dir, newFixture(12, 10))
	m.SHA256[ntlmFile] = strings.Repeat("ab", 32)
	if _, err := ValidateWith(m, nil, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("err = %v, want SHA-256 mismatch", err)
	}
}

// The cheap checks run even when the hash is skipped: a size change is
// caught (and also changes the identity).
func TestValidateWithKeepsCheapChecks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "v")
	m := buildStore(t, dir, newFixture(13, 10))
	v, err := ValidateWith(m, nil, ValidateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b := readFile(t, dir, ntlmFile)
	if err := os.WriteFile(filepath.Join(dir, ntlmFile), b[:len(b)-16], 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateWith(m, nil, ValidateOptions{Known: &v}); err == nil {
		t.Fatal("truncated store accepted on a known identity")
	}
}

// Lookup checks the bucket it searches: entries out of order or carrying
// another prefix are reported as an error, never as "not found".
func TestLookupDetectsCorruptBucket(t *testing.T) {
	root := t.TempDir()
	f := newFixture(14, 30)
	writeVersion(t, root, "20261203T001500Z", f)
	st, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	probe := f.byBucket[3][5]
	if found, err := st.Lookup(&probe); err != nil || !found {
		t.Fatalf("clean store: %v %v", found, err)
	}
	st.Close()

	// Reverse bucket 3 in place: still the right prefix, but unsorted.
	p := filepath.Join(root, "hashes", "20261203T001500Z", ntlmFile)
	b, _ := os.ReadFile(p)
	idx, _ := readIndex(filepath.Join(root, "hashes", "20261203T001500Z", indexFile), testBits, uint64(len(b)/16))
	lo, hi := int(idx[3]), int(bucketEnd(idx, 3, uint64(len(b)/16)))
	for i, j := lo, hi-1; i < j; i, j = i+1, j-1 {
		var tmp [16]byte
		copy(tmp[:], b[i*16:i*16+16])
		copy(b[i*16:i*16+16], b[j*16:j*16+16])
		copy(b[j*16:j*16+16], tmp[:])
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err = Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	bad := 0
	for _, h := range f.byBucket[3] {
		if _, err := st.Lookup(&h); err != nil {
			bad++
		}
	}
	if bad == 0 {
		t.Fatal("unsorted bucket never reported")
	}
}

// A lookup error carries nothing derived from the probe: no bucket number,
// no entry position, no hex from the hash (security review).
func TestLookupErrorHasNoProbeDetail(t *testing.T) {
	root := t.TempDir()
	f := newFixture(15, 30)
	writeVersion(t, root, "20261203T001500Z", f)
	p := filepath.Join(root, "hashes", "20261203T001500Z", ntlmFile)
	b, _ := os.ReadFile(p)
	for i := range b {
		b[i] = 0xEE // every entry has the wrong prefix for most buckets
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	probe := f.byBucket[3][0]
	_, err = st.Lookup(&probe)
	if err == nil {
		t.Fatal("corrupt bucket not reported")
	}
	msg := strings.ToLower(err.Error())
	hx := hex.EncodeToString(probe[:])
	for n := 1; n <= 4; n++ { // any leading nibble run of the probe, e.g. the bucket "3"
		if strings.Contains(msg, hx[:n]) && strings.ContainsAny(msg, "0123456789") {
			t.Fatalf("error %q contains probe-derived hex %q", msg, hx[:n])
		}
	}
	if err != ErrCorrupt {
		t.Fatalf("err %v, want the bare ErrCorrupt", err)
	}
}
