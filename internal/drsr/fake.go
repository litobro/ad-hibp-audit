package drsr

import (
	"context"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

type fake struct{ m map[ad.GUID][16]byte }

// NewFake returns an in-memory Replicator for tests. GUIDs not in the map
// report hasPwd=false.
func NewFake(m map[ad.GUID][16]byte) Replicator { return &fake{m: m} }

func (f *fake) NTHash(_ context.Context, g ad.GUID, out *[16]byte) (bool, error) {
	h, ok := f.m[g]
	if !ok {
		return false, nil
	}
	*out = h
	return true, nil
}

func (f *fake) Close() error { return nil }
