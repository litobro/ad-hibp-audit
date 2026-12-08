//go:build integration

package drsr

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"testing"
	"unicode/utf16"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"golang.org/x/crypto/md4"
)

func ntOf(pw string) [16]byte {
	u := utf16.Encode([]rune(pw))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	var out [16]byte
	h := md4.New()
	h.Write(b)
	copy(out[:], h.Sum(nil))
	clear(b)
	return out
}

func TestReplicateTestAccount(t *testing.T) {
	var env [6]string
	for i, k := range []string{"ADHIBP_IT_SERVER", "ADHIBP_IT_REALM", "ADHIBP_IT_PRINCIPAL",
		"ADHIBP_IT_AES256_HEX", "ADHIBP_IT_USER_GUID", "ADHIBP_IT_KNOWN_PASSWORD"} {
		if env[i] = os.Getenv(k); env[i] == "" {
			t.Skipf("%s not set", k)
		}
	}
	kb, err := hex.DecodeString(env[3])
	if err != nil || len(kb) != 32 {
		t.Fatal("ADHIBP_IT_AES256_HEX must be 64 hex chars")
	}
	var key [32]byte
	copy(key[:], kb)
	defer clear(key[:])
	guid, err := parseGUID(env[4])
	if err != nil {
		t.Fatal(err)
	}
	r, err := Open(context.Background(), env[0], env[1], env[2], key)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var got [16]byte
	res, err := r.NTHash(context.Background(), guid, &got)
	if err != nil || !res.HasPwd || !res.HavePwdLastSet {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	want := ntOf(env[5])
	match := got == want
	clear(got[:])
	clear(want[:])
	fmt.Println("match:", match)
	if !match {
		t.Fail()
	}
}

// parseGUID reads the canonical string form into AD wire byte order.
func parseGUID(s string) (ad.GUID, error) {
	var g ad.GUID
	h := make([]byte, 0, 16)
	for _, c := range s {
		if c != '-' && c != '{' && c != '}' {
			h = append(h, byte(c))
		}
	}
	b, err := hex.DecodeString(string(h))
	if err != nil || len(b) != 16 {
		return g, fmt.Errorf("bad GUID")
	}
	g[0], g[1], g[2], g[3] = b[3], b[2], b[1], b[0]
	g[4], g[5], g[6], g[7] = b[5], b[4], b[7], b[6]
	copy(g[8:], b[8:])
	return g, nil
}
