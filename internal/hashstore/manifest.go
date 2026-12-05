package hashstore

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Manifest describes one store version. It is written as manifest.json.
type Manifest struct {
	Version    string            `json:"version"`
	Count      uint64            `json:"count"`
	SHA256     map[string]string `json:"sha256"`
	Source     string            `json:"source"`
	Started    time.Time         `json:"started"`
	Finished   time.Time         `json:"finished"`
	PrefixBits int               `json:"prefix_bits"`

	// Dir is the version directory the manifest was read from or written
	// to. Validate checks the files in it. It is not stored.
	Dir string `json:"-"`
}

// sampledBuckets is how many random buckets Validate checks for order. Each
// production bucket is about 1-2k entries, so this reads roughly 32-64 MiB.
const sampledBuckets = 2048

// ReadManifest reads dir/manifest.json and sets Dir.
func ReadManifest(dir string) (Manifest, error) {
	b, err := os.ReadFile(filepath.Join(dir, manifestFile))
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("hashstore: %s: %w", filepath.Join(dir, manifestFile), err)
	}
	m.Dir = dir
	return m, nil
}

// Validate checks that the store described by cur is complete and
// consistent: a non-empty count of at least 90% of prev's (when prev is not
// nil), matching prefix bits, file sizes and SHA-256 sums that match the
// manifest, a monotonic index within the count, and a random sample of
// buckets that are sorted and hold only hashes with their prefix.
func Validate(cur Manifest, prev *Manifest) error { return validate(cur, prev, false) }

// validate is Validate; full checks the order of every bucket.
func validate(cur Manifest, prev *Manifest, full bool) error {
	if err := checkCount(cur, prev); err != nil {
		return err
	}
	if !validBits(cur.PrefixBits) {
		return fmt.Errorf("hashstore: unsupported prefix bits %d", cur.PrefixBits)
	}
	if cur.Dir == "" || filepath.Base(cur.Dir) != cur.Version {
		return fmt.Errorf("hashstore: manifest version %q does not match directory %q", cur.Version, cur.Dir)
	}

	ntlm := filepath.Join(cur.Dir, ntlmFile)
	index := filepath.Join(cur.Dir, indexFile)
	if err := checkSize(ntlm, int64(cur.Count)*16); err != nil {
		return err
	}
	if err := checkSize(index, int64(4)<<cur.PrefixBits); err != nil {
		return err
	}

	if len(cur.SHA256) != 2 {
		return fmt.Errorf("hashstore: manifest lists %d file hashes, want %s and %s", len(cur.SHA256), ntlmFile, indexFile)
	}
	for _, name := range []string{ntlmFile, indexFile} {
		want, ok := cur.SHA256[name]
		if !ok {
			return fmt.Errorf("hashstore: manifest has no SHA-256 for %s", name)
		}
		got, err := fileSHA256(filepath.Join(cur.Dir, name))
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("hashstore: %s SHA-256 mismatch: manifest %s, file %s", name, want, got)
		}
	}

	idx, err := readIndex(index, cur.PrefixBits, cur.Count)
	if err != nil {
		return err
	}
	return checkOrder(ntlm, idx, cur.Count, cur.PrefixBits, full)
}

// CheckCount applies only the count checks of Validate (empty, too large,
// prefix width changed, under 90% of prev) without reading the files. The
// audit uses it against its own record of the last accepted store.
func CheckCount(cur Manifest, prev *Manifest) error { return checkCount(cur, prev) }

// checkCount rejects an empty store, one too large for its index, one that
// shrank below 90% of prev, and one whose prefix width differs from prev.
func checkCount(cur Manifest, prev *Manifest) error {
	if cur.Count == 0 {
		return errors.New("hashstore: store is empty")
	}
	if cur.Count > math.MaxUint32 {
		return fmt.Errorf("hashstore: count %d exceeds the index range", cur.Count)
	}
	if prev == nil {
		return nil
	}
	if prev.PrefixBits != cur.PrefixBits {
		return fmt.Errorf("hashstore: prefix bits %d differ from previous store's %d", cur.PrefixBits, prev.PrefixBits)
	}
	// cur/prev >= 0.9, in integers. Counts are at most 2^32, so no overflow.
	if cur.Count*10 < prev.Count*9 {
		return fmt.Errorf("hashstore: store holds %d hashes, under 90%% of the previous %d", cur.Count, prev.Count)
	}
	return nil
}

func checkSize(name string, want int64) error {
	fi, err := os.Stat(name)
	if err != nil {
		return err
	}
	if fi.Size() != want {
		return fmt.Errorf("hashstore: %s is %d bytes, want %d", name, fi.Size(), want)
	}
	return nil
}

func fileSHA256(name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// readIndex loads index.bin and checks that it starts at 0, never decreases
// and never passes count.
func readIndex(name string, bits int, count uint64) ([]uint32, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	if len(b) != 4<<bits {
		return nil, fmt.Errorf("hashstore: %s is %d bytes, want %d", name, len(b), 4<<bits)
	}
	idx := make([]uint32, 1<<bits)
	for i := range idx {
		idx[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	if idx[0] != 0 {
		return nil, errors.New("hashstore: index does not start at 0")
	}
	for i := 1; i < len(idx); i++ {
		if idx[i] < idx[i-1] {
			return nil, fmt.Errorf("hashstore: index decreases at bucket %X", i)
		}
	}
	if uint64(idx[len(idx)-1]) > count {
		return nil, fmt.Errorf("hashstore: index passes the entry count %d", count)
	}
	return idx, nil
}

// bucketEnd is the entry after the last one of bucket p.
func bucketEnd(idx []uint32, p uint32, count uint64) uint64 {
	if int(p)+1 < len(idx) {
		return uint64(idx[p+1])
	}
	return count
}

// checkOrder reads sampled (or all) buckets and checks that their entries
// strictly increase and carry the bucket's prefix. Since buckets are laid
// out in prefix order, that makes the sampled part of the file sorted.
func checkOrder(name string, idx []uint32, count uint64, bits int, full bool) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()

	n := uint32(len(idx))
	var buckets []uint32
	if full || n <= sampledBuckets+2 {
		buckets = make([]uint32, n)
		for i := range buckets {
			buckets[i] = uint32(i)
		}
	} else {
		set := map[uint32]bool{0: true, n - 1: true}
		for len(set) < sampledBuckets+2 {
			set[rand.Uint32N(n)] = true
		}
		for p := range set {
			buckets = append(buckets, p)
		}
		sort.Slice(buckets, func(i, j int) bool { return buckets[i] < buckets[j] })
	}

	var prev, cur [16]byte
	for _, p := range buckets {
		lo, hi := uint64(idx[p]), bucketEnd(idx, p, count)
		r := bufio.NewReaderSize(io.NewSectionReader(f, int64(lo)*16, int64(hi-lo)*16), 1<<16)
		for i := lo; i < hi; i++ {
			if _, err := io.ReadFull(r, cur[:]); err != nil {
				return fmt.Errorf("hashstore: reading %s: %w", name, err)
			}
			if binary.BigEndian.Uint32(cur[:4])>>(32-bits) != p {
				return fmt.Errorf("hashstore: entry %d is not in bucket %X", i, p)
			}
			if i > lo && bytes.Compare(prev[:], cur[:]) >= 0 {
				return fmt.Errorf("hashstore: entries out of order at %d", i)
			}
			prev = cur
		}
	}
	return nil
}
