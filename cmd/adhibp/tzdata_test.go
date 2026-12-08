package main

import (
	"testing"
	"time"
)

func TestEmbeddedTZDataLoadsWithoutSystemZoneinfo(t *testing.T) {
	t.Setenv("ZONEINFO", t.TempDir()) // empty directory: forces the embedded database
	loc, err := time.LoadLocation("America/Vancouver")
	if err != nil {
		t.Fatalf("LoadLocation: %v", err)
	}
	if loc.String() != "America/Vancouver" {
		t.Fatalf("loc = %q", loc)
	}
}
