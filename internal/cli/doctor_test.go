package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// synthBlob builds an MSDS-MANAGEDPASSWORD_BLOB holding pw as current password.
func synthBlob(pw string) []byte {
	u := utf16.Encode([]rune(pw))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	cur := 16
	query := cur + len(b) + 2
	blob := make([]byte, query+16)
	binary.LittleEndian.PutUint16(blob[0:], 1)
	binary.LittleEndian.PutUint32(blob[4:], uint32(len(blob)))
	binary.LittleEndian.PutUint16(blob[8:], uint16(cur))
	binary.LittleEndian.PutUint16(blob[12:], uint16(query))
	copy(blob[cur:], b)
	return blob
}

type deniedDir struct{ *ad.Fake }

func (deniedDir) ReadManagedPassword(context.Context, string) ([]byte, error) {
	return nil, ad.ErrAccessDenied
}

func opener(d ad.Directory) openFunc {
	return func(context.Context, string, string) (ad.Directory, error) { return d, nil }
}

var longHex = regexp.MustCompile(`(?i)[0-9a-f]{9,}`)

func TestDoctorGMSASelfOK(t *testing.T) {
	f := ad.NewFake()
	f.SetManagedPassword("gmsa-hibp-tst$", synthBlob("Password1"))
	file := filepath.Join(t.TempDir(), "result.txt")
	var out, errOut bytes.Buffer
	code := runDoctor([]string{"gmsa-self", "--gmsa", "gmsa-hibp-tst", "--realm", "corp.contoso.com", "--server", "dc1.corp.contoso.com", "--out", file}, &out, &errOut, opener(f))
	if code != 0 {
		t.Fatalf("code = %d, out=%q err=%q", code, out.String(), errOut.String())
	}
	const want = "self-read: ok, AES256 32 bytes"
	if got := strings.TrimSpace(out.String()); got != want {
		t.Fatalf("out = %q, want %q", got, want)
	}
	if longHex.MatchString(out.String()) {
		t.Fatal("output contains long hex")
	}
	b, err := os.ReadFile(file)
	if err != nil || strings.TrimSpace(string(b)) != want {
		t.Fatalf("out file = %q, %v", b, err)
	}
}

func TestDoctorGMSASelfDenied(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runDoctor([]string{"gmsa-self", "--gmsa", "gmsa-hibp-tst", "--realm", "corp.contoso.com", "--server", "dc1"}, &out, &errOut, opener(deniedDir{ad.NewFake()}))
	if code != 1 {
		t.Fatalf("code = %d", code)
	}
	if got := out.String(); !strings.HasPrefix(got, "self-read: FAILED: ") || !strings.Contains(got, "access denied") {
		t.Fatalf("out = %q", got)
	}
	if longHex.MatchString(out.String()) {
		t.Fatal("output contains long hex")
	}
}

func TestDoctorUsage(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := runDoctor([]string{"gmsa-self"}, &out, &errOut, opener(ad.NewFake())); code != 2 {
		t.Fatalf("code = %d", code)
	}
	if code := runDoctor(nil, &out, &errOut, opener(ad.NewFake())); code != 2 {
		t.Fatalf("code = %d", code)
	}
}

func TestDoctorAsServiceNonWindows(t *testing.T) {
	if _, _, err := runAsService(func() (string, int) { return "", 0 }); err == nil && os.PathSeparator == '/' {
		t.Fatal("expected error off Windows")
	}
}
