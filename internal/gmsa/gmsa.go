// Package gmsa parses a gMSA managed password blob and derives the NT hash and
// Kerberos AES keys that the audit uses to authenticate as the gMSA.
package gmsa

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"

	"github.com/oiweiwei/gokrb5.fork/v9/crypto"
	"golang.org/x/crypto/md4"
)

// Keys holds the derived credentials for one gMSA. Callers must call Zero
// when finished with them.
type Keys struct {
	NT     [16]byte
	AES256 [32]byte
	AES128 [16]byte
}

// Zero overwrites all key material.
func (k *Keys) Zero() {
	k.NT = [16]byte{}
	k.AES256 = [32]byte{}
	k.AES128 = [16]byte{}
}

// ParseManagedPassword returns the current password bytes (UTF-16LE, no NUL)
// from an msDS-ManagedPassword blob. Layout: MSDS-MANAGEDPASSWORD_BLOB (MS-ADTS 2.2.19).
func ParseManagedPassword(blob []byte) ([]byte, error) {
	if len(blob) < 16 {
		return nil, errors.New("blob too short")
	}
	ver := binary.LittleEndian.Uint16(blob[0:])
	if ver != 1 {
		return nil, fmt.Errorf("unexpected blob version %d", ver)
	}
	length := binary.LittleEndian.Uint32(blob[4:])
	cur := int(binary.LittleEndian.Uint16(blob[8:]))
	prev := int(binary.LittleEndian.Uint16(blob[10:]))
	query := int(binary.LittleEndian.Uint16(blob[12:]))
	if int(length) > len(blob) {
		return nil, errors.New("length field exceeds blob")
	}
	end := query
	if prev != 0 {
		end = prev
	}
	if cur < 16 || end > len(blob) || end-2 <= cur {
		return nil, errors.New("bad offsets")
	}
	pw := blob[cur : end-2] // strip the UTF-16 NUL terminator
	if len(pw)%2 != 0 {
		return nil, errors.New("odd password length")
	}
	return pw, nil
}

// DeriveKeys computes the NT hash and AES keys for a gMSA. sam is the account
// name with or without the trailing $; realm is the DNS domain.
func DeriveKeys(pw []byte, sam, realm string) (Keys, error) {
	var k Keys
	h := md4.New()
	h.Write(pw)
	copy(k.NT[:], h.Sum(nil))

	// Kerberos string-to-key needs the password as UTF-8. Windows converts the
	// random UTF-16 with replacement of unpaired surrogates.
	u16 := make([]uint16, len(pw)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(pw[2*i:])
	}
	secret := string(utf16.Decode(u16))
	salt := salt(sam, realm)

	for _, et := range []int32{18, 17} {
		e, err := crypto.GetEtype(et)
		if err != nil {
			return Keys{}, err
		}
		key, err := e.StringToKey(secret, salt, "00001000") // 4096 iterations, AD default
		if err != nil {
			return Keys{}, err
		}
		switch {
		case et == 18 && len(key) == len(k.AES256):
			copy(k.AES256[:], key)
		case et == 17 && len(key) == len(k.AES128):
			copy(k.AES128[:], key)
		default:
			k.Zero()
			return Keys{}, fmt.Errorf("etype %d: unexpected key length %d", et, len(key))
		}
	}
	return k, nil
}

// salt returns the Kerberos salt for a computer-style account:
// UPPER(realm) + "host" + lower(sam without $) + "." + lower(realm).
func salt(sam, realm string) string {
	name := strings.ToLower(strings.TrimSuffix(sam, "$"))
	return strings.ToUpper(realm) + "host" + name + "." + strings.ToLower(realm)
}
