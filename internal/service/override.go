package service

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// An override lets an administrator run the audit once outside audit.window
// (`adhibp run audit --outside-window -m reason`). The CLI writes
// state\audit\override.json, which only Administrators and the audit gMSA can
// write; the audit service reads it as untrusted input, honours it once and
// deletes it. Start arguments still play no part (design section 5.2).
const (
	// MaxOverrideBytes caps the file the audit service will read.
	MaxOverrideBytes = 4096
	// MaxOverrideLife is the longest an override stays valid.
	MaxOverrideLife = time.Hour
	// maxOverrideSkew is how far in the future Created may be.
	maxOverrideSkew = 5 * time.Minute
)

// Override is the content of override.json.
type Override struct {
	Reason  string    `json:"reason"`
	Caller  string    `json:"caller"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	Nonce   string    `json:"nonce"`
}

// NewOverride returns an override created now that expires in MaxOverrideLife.
func NewOverride(reason, caller string, now time.Time) (Override, error) {
	var n [8]byte
	if _, err := rand.Read(n[:]); err != nil {
		return Override{}, err
	}
	return Override{Reason: reason, Caller: caller, Created: now.UTC(), Expires: now.UTC().Add(MaxOverrideLife), Nonce: hex.EncodeToString(n[:])}, nil
}

// WriteOverride writes o to path atomically (temporary file, then rename).
func WriteOverride(path string, o Override) error {
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	if len(b) > MaxOverrideBytes {
		return fmt.Errorf("override is %d bytes; the limit is %d", len(b), MaxOverrideBytes)
	}
	f, err := os.CreateTemp(filepath.Dir(path), "override-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(b)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(tmp)
		return werr
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func (o Override) validate(now time.Time) error {
	switch {
	case o.Reason == "" || o.Caller == "":
		return errors.New("reason and caller are required")
	case len(o.Reason) > 512 || len(o.Caller) > 256 || len(o.Nonce) > 64:
		return errors.New("field too long")
	case o.Created.IsZero() || o.Expires.IsZero():
		return errors.New("created and expires are required")
	case o.Created.After(now.Add(maxOverrideSkew)):
		return errors.New("created is in the future")
	case !o.Expires.After(o.Created):
		return errors.New("expires is not after created")
	case o.Expires.Sub(o.Created) > MaxOverrideLife:
		return errors.New("lives longer than an hour")
	case !o.Expires.After(now):
		return errors.New("expired")
	}
	return nil
}

// takeOverride reads and deletes override.json. It returns the override if
// it is valid and unexpired, else nil; the reason it was refused is logged.
// The file is deleted whatever it held, so an override is used at most once.
func (a *AuditService) takeOverride(now time.Time) *Override {
	path := a.Paths.Override()
	f, err := os.Open(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			a.logf("audit: override: %v", err)
		}
		return nil
	}
	b, rerr := io.ReadAll(io.LimitReader(f, MaxOverrideBytes+1))
	f.Close()
	if err := os.Remove(path); err != nil {
		a.logf("audit: override: delete: %v", err)
	}
	if rerr != nil {
		a.logf("audit: override ignored: %v", rerr)
		return nil
	}
	if len(b) > MaxOverrideBytes {
		a.logf("audit: override ignored: larger than %d bytes", MaxOverrideBytes)
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var o Override
	if err := dec.Decode(&o); err != nil {
		a.logf("audit: override ignored: %v", err)
		return nil
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		a.logf("audit: override ignored: trailing data")
		return nil
	}
	if err := o.validate(now); err != nil {
		a.logf("audit: override ignored: %v", err)
		return nil
	}
	return &o
}
