package hashstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// FileIdentity identifies one store file cheaply: its size, last write time
// and the file system's own identity for it (volume serial number and file
// index on Windows; device and inode elsewhere). A rewrite, replacement or
// truncation changes at least one of them.
type FileIdentity struct {
	Size    int64
	ModTime int64 // Unix nanoseconds
	ID      string
}

// Verified records that one store version's files matched their manifest
// SHA-256 sums when they had the given identities. Only the audit stores it
// (in audit.db); a record the sync side could write is never trusted.
type Verified struct {
	Version  string
	NTLM     FileIdentity
	Index    FileIdentity
	NTLMSHA  string
	IndexSHA string
}

// ValidateOptions changes how ValidateWith checks the files.
type ValidateOptions struct {
	// Known is the audit's record of an earlier full verification. When it
	// names the same version, the same SHA-256 sums as the manifest and the
	// same file identities, the full hash is skipped.
	Known *Verified
	// Hasher computes a file's SHA-256 (hex). Nil: the real one. A seam
	// for tests.
	Hasher func(path string) (string, error)
	// Identify returns a file's identity. Nil: the real one.
	Identify func(path string) (FileIdentity, error)
}

// ValidateWith is Validate that hashes the 32 GB ntlm.bin (and index.bin)
// only once per store version (test-run fix item 6). Every other check
// runs each time: the count and shrink checks, prefix width, the version
// directory, file sizes, a monotonic index within the count and the sampled
// bucket order. It returns the record to keep for the next run.
func ValidateWith(cur Manifest, prev *Manifest, o ValidateOptions) (Verified, error) {
	hasher, identify := o.Hasher, o.Identify
	if hasher == nil {
		hasher = fileSHA256
	}
	if identify == nil {
		identify = fileIdentity
	}
	if err := checkCount(cur, prev); err != nil {
		return Verified{}, err
	}
	if !validBits(cur.PrefixBits) {
		return Verified{}, fmt.Errorf("hashstore: unsupported prefix bits %d", cur.PrefixBits)
	}
	if cur.Dir == "" || filepath.Base(cur.Dir) != cur.Version {
		return Verified{}, fmt.Errorf("hashstore: manifest version %q does not match directory %q", cur.Version, cur.Dir)
	}
	ntlm := filepath.Join(cur.Dir, ntlmFile)
	index := filepath.Join(cur.Dir, indexFile)
	if err := checkSize(ntlm, int64(cur.Count)*16); err != nil {
		return Verified{}, err
	}
	if err := checkSize(index, int64(4)<<cur.PrefixBits); err != nil {
		return Verified{}, err
	}
	if len(cur.SHA256) != 2 || cur.SHA256[ntlmFile] == "" || cur.SHA256[indexFile] == "" {
		return Verified{}, fmt.Errorf("hashstore: manifest lists %d file hashes, want %s and %s", len(cur.SHA256), ntlmFile, indexFile)
	}

	v := Verified{Version: cur.Version, NTLMSHA: cur.SHA256[ntlmFile], IndexSHA: cur.SHA256[indexFile]}
	var err error
	if v.NTLM, err = identify(ntlm); err != nil {
		return Verified{}, err
	}
	if v.Index, err = identify(index); err != nil {
		return Verified{}, err
	}
	if k := o.Known; k == nil || *k != v {
		for _, f := range []struct{ path, want string }{{ntlm, v.NTLMSHA}, {index, v.IndexSHA}} {
			got, err := hasher(f.path)
			if err != nil {
				return Verified{}, err
			}
			if got != f.want {
				return Verified{}, fmt.Errorf("hashstore: %s SHA-256 mismatch: manifest %s, file %s", filepath.Base(f.path), f.want, got)
			}
		}
		// The files must not have changed while they were hashed.
		n2, err1 := identify(ntlm)
		i2, err2 := identify(index)
		if err := errors.Join(err1, err2); err != nil {
			return Verified{}, err
		}
		if n2 != v.NTLM || i2 != v.Index {
			return Verified{}, errors.New("hashstore: store files changed while they were verified")
		}
	}

	idx, err := readIndex(index, cur.PrefixBits, cur.Count)
	if err != nil {
		return Verified{}, err
	}
	if err := checkOrder(ntlm, idx, cur.Count, cur.PrefixBits, false); err != nil {
		return Verified{}, err
	}
	return v, nil
}

// statIdentity fills the size and write time; the platform file adds ID.
func statIdentity(fi os.FileInfo) FileIdentity {
	return FileIdentity{Size: fi.Size(), ModTime: fi.ModTime().UnixNano()}
}
