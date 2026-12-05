package hashstore

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/exp/mmap"
)

// Store is an open, read-only store version. ntlm.bin is memory-mapped and
// index.bin (4 MiB in production) is held in memory.
type Store struct {
	m     Manifest
	bits  int
	index []uint32
	data  *mmap.ReaderAt
}

// Open opens the version that root/hashes/current points at. It checks the
// manifest against the file sizes and the index, so Contains cannot read out
// of bounds, but it does not hash the files: call Validate for that.
func Open(root string) (*Store, error) {
	hdir := filepath.Join(root, "hashes")
	version, err := readPointer(hdir)
	if err != nil {
		return nil, err
	}
	if version == "" {
		return nil, errors.New("hashstore: no current store")
	}
	m, err := ReadManifest(filepath.Join(hdir, version))
	if err != nil {
		return nil, err
	}
	if m.Version != version {
		return nil, fmt.Errorf("hashstore: manifest version %q does not match current %q", m.Version, version)
	}
	if err := checkCount(m, nil); err != nil {
		return nil, err
	}
	if !validBits(m.PrefixBits) {
		return nil, fmt.Errorf("hashstore: unsupported prefix bits %d", m.PrefixBits)
	}
	idx, err := readIndex(filepath.Join(m.Dir, indexFile), m.PrefixBits, m.Count)
	if err != nil {
		return nil, err
	}
	data, err := mmap.Open(filepath.Join(m.Dir, ntlmFile))
	if err != nil {
		return nil, err
	}
	if uint64(data.Len()) != m.Count*16 {
		data.Close()
		return nil, fmt.Errorf("hashstore: %s is %d bytes, want %d", ntlmFile, data.Len(), m.Count*16)
	}
	return &Store{m: m, bits: m.PrefixBits, index: idx, data: data}, nil
}

// Manifest returns the manifest of the open version, with Dir set.
func (s *Store) Manifest() Manifest { return s.m }

// Contains reports whether h is in the store. It does not allocate, and it
// zeroes its copy of the last entry it compared before returning.
func (s *Store) Contains(h *[16]byte) bool {
	p := binary.BigEndian.Uint32(h[:4]) >> (32 - s.bits)
	lo, hi := uint64(s.index[p]), bucketEnd(s.index, p, s.m.Count)
	var e [16]byte
	found := false
	for lo < hi {
		mid := lo + (hi-lo)/2
		if _, err := s.data.ReadAt(e[:], int64(mid)*16); err != nil {
			break
		}
		switch c := bytes.Compare(e[:], h[:]); {
		case c == 0:
			found = true
			lo = hi
		case c < 0:
			lo = mid + 1
		default:
			hi = mid
		}
	}
	clear(e[:])
	return found
}

// Close unmaps the store.
func (s *Store) Close() error { return s.data.Close() }

// Pointer files in root/hashes.
const (
	currentPointer  = "current"
	previousPointer = "previous"
)

// readPointer returns the version named in hdir/current, or "" if there is
// no current file. A name that is not a plain directory name is an error.
func readPointer(hdir string) (string, error) { return readPointerFile(hdir, currentPointer) }

// readPointerFile reads the pointer file hdir/name (current or previous).
func readPointerFile(hdir, name string) (string, error) {
	b, err := os.ReadFile(filepath.Join(hdir, name))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(b))
	if !validVersionName(v) {
		return "", fmt.Errorf("hashstore: %s names %q, not a version directory", name, v)
	}
	return v, nil
}

func validVersionName(v string) bool {
	return v != "" && v != "." && v != currentPointer && v != previousPointer && filepath.IsLocal(v) && !strings.ContainsAny(v, `/\:`)
}
