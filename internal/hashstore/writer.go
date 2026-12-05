// Package hashstore builds, validates and reads the local copy of the HIBP
// NTLM breached-password list (spec section 6.2).
//
// On disk a version is a directory holding:
//
//   - ntlm.bin: sorted, unique 16-byte NT hashes;
//   - index.bin: 2^bits little-endian uint32 entry offsets, where index[p] is
//     the entry number at which the hashes whose top bits equal p start (the
//     end of bucket p is index[p+1], or the entry count for the last bucket);
//   - manifest.json: count, per-file SHA-256, source, start and end time, and
//     the number of prefix bits.
//
// Production stores use 20 prefix bits, the HIBP range size: a range is
// fetched with a 5-hex-digit prefix and its body holds 27-hex-digit
// suffixes. Tests use fewer bits (a multiple of 4) to keep stores small; a
// range then has bits/4 prefix digits and 32-bits/4 suffix digits, so prefix
// and suffix always spell a full 32-digit hash and the bucket of a hash is
// always its top bits.
package hashstore

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"
)

// prodBits is the prefix width of a production store: 2^20 = 1,048,576 ranges.
const prodBits = 20

// defaultWindow caps how many prefixes at or after the next expected one may
// be buffered. A range body holds about 1-2k entries (16-32 KiB once parsed),
// so the worst case is about 4096 × 32 KiB = 128 MiB of buffered ranges.
const defaultWindow = 4096

// File names inside a version directory.
const (
	ntlmFile     = "ntlm.bin"
	indexFile    = "index.bin"
	manifestFile = "manifest.json"
)

var errWriterClosed = errors.New("hashstore: writer closed")

// Writer builds one store version. Ranges may arrive in any order and from
// several goroutines; they are written to ntlm.bin in prefix order.
type Writer struct {
	dir     string
	bits    int
	window  uint32
	started time.Time

	mu       sync.Mutex
	advanced chan struct{} // closed (and replaced) whenever next moves or the writer closes
	next     uint32        // next prefix to write
	pending  map[uint32][][16]byte
	index    []uint32
	count    uint64
	f        *os.File
	bw       *bufio.Writer
	sum      hash.Hash
	err      error // sticky write error
	closed   bool
}

// NewWriter creates dir and starts a production (20-bit) store in it.
func NewWriter(dir string) (*Writer, error) { return newWriterN(dir, prodBits) }

// newWriterN starts a store with 2^bits prefixes. bits must be a multiple of
// 4 between 4 and 20.
func newWriterN(dir string, bits int) (*Writer, error) {
	if !validBits(bits) {
		return nil, fmt.Errorf("hashstore: unsupported prefix bits %d", bits)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, ntlmFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	sum := sha256.New()
	return &Writer{
		dir:      dir,
		bits:     bits,
		window:   uint32(min(defaultWindow, 1<<bits)),
		started:  time.Now().UTC(),
		advanced: make(chan struct{}),
		pending:  map[uint32][][16]byte{},
		index:    make([]uint32, 1<<bits),
		f:        f,
		bw:       bufio.NewWriterSize(io.MultiWriter(f, sum), 1<<20),
		sum:      sum,
	}, nil
}

func validBits(bits int) bool { return bits >= 4 && bits <= prodBits && bits%4 == 0 }

// AddRange is AddRangeContext with a background context.
func (w *Writer) AddRange(prefix uint32, body io.Reader) error {
	return w.AddRangeContext(context.Background(), prefix, body)
}

// AddRangeContext parses one range body (SUFFIX:COUNT lines, LF or CRLF,
// any case), drops entries with count 0, and queues the range for writing.
//
// To bound memory, a range more than the window ahead of the next expected
// prefix blocks until the writer catches up, ctx is done, or the writer is
// closed. Callers running several workers must cancel ctx when they give up,
// or workers blocked here never return.
func (w *Writer) AddRangeContext(ctx context.Context, prefix uint32, body io.Reader) error {
	if prefix >= 1<<w.bits {
		return fmt.Errorf("hashstore: prefix %X out of range for %d bits", prefix, w.bits)
	}
	entries, err := parseRange(prefix, w.bits, body)
	if err != nil {
		return fmt.Errorf("hashstore: range %0*X: %w", w.bits/4, prefix, err)
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	for {
		if w.closed {
			return errWriterClosed
		}
		if w.err != nil {
			return w.err
		}
		if _, dup := w.pending[prefix]; dup || prefix < w.next {
			return fmt.Errorf("hashstore: range %0*X added twice", w.bits/4, prefix)
		}
		if prefix-w.next < w.window {
			break
		}
		ch := w.advanced
		w.mu.Unlock()
		select {
		case <-ctx.Done():
			w.mu.Lock()
			return ctx.Err()
		case <-ch:
		}
		w.mu.Lock()
	}

	w.pending[prefix] = entries
	moved := false
	for {
		e, ok := w.pending[w.next]
		if !ok {
			break
		}
		delete(w.pending, w.next)
		if err := w.writeRange(e); err != nil {
			w.err = err
			break
		}
		w.next++
		moved = true
	}
	if moved || w.err != nil {
		close(w.advanced)
		w.advanced = make(chan struct{})
	}
	return w.err
}

// writeRange appends the next bucket. Called with mu held.
func (w *Writer) writeRange(entries [][16]byte) error {
	w.index[w.next] = uint32(w.count)
	if w.count+uint64(len(entries)) > math.MaxUint32 {
		return errors.New("hashstore: more entries than a uint32 index can address")
	}
	for i := range entries {
		if _, err := w.bw.Write(entries[i][:]); err != nil {
			return err
		}
	}
	w.count += uint64(len(entries))
	return nil
}

// buffered reports how many ranges wait for an earlier prefix.
func (w *Writer) buffered() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.pending)
}

// parseRange turns a range body into sorted, unique hashes.
func parseRange(prefix uint32, bits int, body io.Reader) ([][16]byte, error) {
	pdigits := bits / 4
	sdigits := 32 - pdigits
	var out [][16]byte
	sc := bufio.NewScanner(body)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		suffix, cnt, ok := bytes.Cut(line, []byte{':'})
		if !ok {
			return nil, fmt.Errorf("line %d: no count", n)
		}
		c, err := strconv.ParseUint(string(cnt), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("line %d: bad count", n)
		}
		if len(suffix) != sdigits {
			return nil, fmt.Errorf("line %d: suffix is %d hex digits, want %d", n, len(suffix), sdigits)
		}
		if c == 0 {
			continue // HIBP padding entry
		}
		var h [16]byte
		for i := range 32 {
			var v byte
			if i < pdigits {
				v = byte(prefix >> (4 * (pdigits - 1 - i)) & 0xf)
			} else {
				var ok bool
				if v, ok = unhex(suffix[i-pdigits]); !ok {
					return nil, fmt.Errorf("line %d: suffix is not hex", n)
				}
			}
			h[i/2] |= v << (4 * (1 - i%2))
		}
		out = append(out, h)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) })
	return slices.Compact(out), nil
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// Finish writes index.bin and manifest.json, fsyncs everything and closes
// the writer. It fails unless every prefix was added.
func (w *Writer) Finish(src string) (Manifest, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return Manifest{}, errWriterClosed
	}
	if w.err != nil {
		return Manifest{}, w.err
	}
	if total := uint32(1) << w.bits; w.next != total {
		return Manifest{}, fmt.Errorf("hashstore: incomplete store: %d of %d ranges written (next expected %0*X, %d buffered)",
			w.next, total, w.bits/4, w.next, len(w.pending))
	}
	m, err := w.finish(src)
	w.closeLocked()
	return m, err
}

func (w *Writer) finish(src string) (Manifest, error) {
	if err := w.bw.Flush(); err != nil {
		return Manifest{}, err
	}
	if err := w.f.Sync(); err != nil {
		return Manifest{}, err
	}
	if err := w.f.Close(); err != nil {
		return Manifest{}, err
	}
	w.f = nil

	idx := make([]byte, 4*len(w.index))
	for i, v := range w.index {
		binary.LittleEndian.PutUint32(idx[4*i:], v)
	}
	if err := writeFileSync(filepath.Join(w.dir, indexFile), idx); err != nil {
		return Manifest{}, err
	}
	isum := sha256.Sum256(idx)

	m := Manifest{
		Version: filepath.Base(w.dir),
		Count:   w.count,
		SHA256: map[string]string{
			ntlmFile:  hex.EncodeToString(w.sum.Sum(nil)),
			indexFile: hex.EncodeToString(isum[:]),
		},
		Source:     src,
		Started:    w.started,
		Finished:   time.Now().UTC(),
		PrefixBits: w.bits,
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return Manifest{}, err
	}
	if err := writeFileSync(filepath.Join(w.dir, manifestFile), append(b, '\n')); err != nil {
		return Manifest{}, err
	}
	syncDir(w.dir)
	m.Dir = w.dir
	return m, nil
}

// Close abandons the writer: it closes ntlm.bin and wakes any AddRange
// blocked on the window. It does not delete the directory. Safe to call
// after Finish and more than once.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closeLocked()
	return nil
}

func (w *Writer) closeLocked() {
	if w.closed {
		return
	}
	w.closed = true
	if w.f != nil {
		w.f.Close()
		w.f = nil
	}
	w.pending = nil
	close(w.advanced)
}

// writeFileSync creates name (it must not exist), writes b and fsyncs it.
func writeFileSync(name string, b []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// syncDir flushes a directory's entries where the OS supports it (not on
// Windows, where opening a directory for sync fails); best effort.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

// NewWriterBits is NewWriter with a custom prefix width (a multiple of 4
// between 4 and 20). It exists so other packages' tests can build small
// stores; production code uses NewWriter.
func NewWriterBits(dir string, bits int) (*Writer, error) { return newWriterN(dir, bits) }
