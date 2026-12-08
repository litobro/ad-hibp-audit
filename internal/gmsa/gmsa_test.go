package gmsa

import (
	"encoding/binary"
	"encoding/hex"
	"testing"
	"unicode/utf16"
)

// buildBlob returns a synthetic MSDS-MANAGEDPASSWORD_BLOB holding pw (UTF-16LE)
// as the current password. The layout matches MS-ADTS 2.2.19.
func buildBlob(pw []byte) []byte {
	cur := 16
	query := cur + len(pw) + 2
	blob := make([]byte, query+16)
	binary.LittleEndian.PutUint16(blob[0:], 1)
	binary.LittleEndian.PutUint32(blob[4:], uint32(len(blob)))
	binary.LittleEndian.PutUint16(blob[8:], uint16(cur))
	binary.LittleEndian.PutUint16(blob[10:], 0)
	binary.LittleEndian.PutUint16(blob[12:], uint16(query))
	copy(blob[cur:], pw)
	return blob
}

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

func TestParseAndNT(t *testing.T) {
	got, err := ParseManagedPassword(buildBlob(utf16le("Password1")))
	if err != nil {
		t.Fatal(err)
	}
	k, err := DeriveKeys(got, "gmsa-test$", "corp.contoso.com")
	if err != nil {
		t.Fatal(err)
	}
	// Known MD4 of "Password1". The value is not printed on failure.
	if hex.EncodeToString(k.NT[:]) != "64f12cddaa88057e06a81b54e73b949b" {
		t.Fatal("NT hash mismatch")
	}
}

func TestParseRejects(t *testing.T) {
	valid := buildBlob(utf16le("Password1"))

	badVersion := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint16(badVersion[0:], 2)

	badLength := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint32(badLength[4:], uint32(len(valid)+1))

	badCur := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint16(badCur[8:], 4) // cur < 16

	badQuery := append([]byte(nil), valid...)
	binary.LittleEndian.PutUint16(badQuery[12:], uint16(len(valid)+10)) // end > len

	odd := buildBlob(append(utf16le("ab"), 0x41)) // 3 bytes of password

	cases := []struct {
		name string
		blob []byte
	}{
		{"short", valid[:15]},
		{"empty", nil},
		{"version", badVersion},
		{"length field", badLength},
		{"cur offset", badCur},
		{"query offset", badQuery},
		{"odd length", odd},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := ParseManagedPassword(c.blob); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestSaltFormat(t *testing.T) {
	got := salt("gmsa-test$", "corp.contoso.com")
	want := "CORP.CONTOSO.COMhostgmsa-test.corp.contoso.com"
	if got != want {
		t.Fatalf("salt = %q, want %q", got, want)
	}
}

func TestKeysZero(t *testing.T) {
	k := Keys{}
	for i := range k.NT {
		k.NT[i] = 0xAA
	}
	for i := range k.AES256 {
		k.AES256[i] = 0xAA
	}
	for i := range k.AES128 {
		k.AES128[i] = 0xAA
	}
	k.Zero()
	for _, b := range k.NT {
		if b != 0 {
			t.Fatal("NT not zeroed")
		}
	}
	for _, b := range k.AES256 {
		if b != 0 {
			t.Fatal("AES256 not zeroed")
		}
	}
	for _, b := range k.AES128 {
		if b != 0 {
			t.Fatal("AES128 not zeroed")
		}
	}
}
