package krl

import (
	"errors"
	"math"
	"math/big"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

// FuzzParseBinary fuzzes ParseBinary and Parse, which also reaches
// ParseKeyList, on the same input.
func FuzzParseBinary(f *testing.F) {
	paths, err := filepath.Glob(filepath.Join("testdata", "*.krl"))
	if err != nil {
		f.Fatal(err)
	}
	for _, p := range paths {
		f.Add(readTestdata(f, filepath.Base(p)))
	}
	for _, tc := range handBuilt(f) {
		f.Add(tc.krl)
	}
	wire, _ := scopeFixture(f)
	f.Add(wire)
	// Key lists, for the key-list path of Parse.
	pubs, err := filepath.Glob(filepath.Join("testdata", "*.pub"))
	if err != nil {
		f.Fatal(err)
	}
	var all []byte
	for _, p := range pubs {
		b := readTestdata(f, filepath.Base(p))
		f.Add(b)
		all = append(all, b...)
	}
	f.Add(all)
	f.Add([]byte(badTwoPadBits))
	f.Add([]byte(badFourPadBits))
	user := authorizedKey(readKey(f, "user.pub"))
	f.Add([]byte("# c\n\n  " + user + " c\r\n\t" + user[:30] + "\r\v\f" + user[30:] + "\n\x00x\n"))
	f.Add([]byte(certLine(f, certTemplate(readKey(f, "other.pub")), testSigner(f)) + "\n"))
	f.Add([]byte(keyLine("ssh-rsa", rsaBlobE(1024, []byte{4})) + "\n"))

	key, cert := readKey(f, "user.pub"), readKey(f, "user-cert.pub")
	check := func(t *testing.T, k *KRL, err error) {
		t.Helper()
		if err != nil {
			if k != nil {
				t.Fatalf("got a KRL with error %v", err)
			}
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrUnsupported) {
				t.Fatalf("error %v wraps neither ErrMalformed nor ErrUnsupported", err)
			}
			return
		}
		k.IsRevoked(key)
		k.IsRevoked(cert)
	}

	f.Fuzz(func(t *testing.T, b []byte) {
		k, err := ParseBinary(b)
		check(t, k, err)
		k, err = Parse(b)
		check(t, k, err)
	})
}

// FuzzSerialBitmap checks both acceptance and membership against unsigned
// integer arithmetic. The wire value can be negative, padded or out of range.
func FuzzSerialBitmap(f *testing.F) {
	f.Add(uint64(0), []byte{1, 2}, uint64(8))
	f.Add(uint64(0), []byte{1}, uint64(0))
	f.Add(uint64(math.MaxUint64-1), []byte{2}, uint64(math.MaxUint64))
	f.Add(uint64(math.MaxUint64), []byte{2}, uint64(0))
	f.Add(uint64(1), []byte{0, 0x80}, uint64(8))
	f.Add(uint64(0), make([]byte, 2050), uint64(0))
	template := readKey(f, "user-cert.pub").(*ssh.Certificate)
	f.Fuzz(func(t *testing.T, offset uint64, mp []byte, serial uint64) {
		// Values beyond this wire length all exercise the same size check.
		if len(mp) > 2050 {
			mp = mp[:2050]
		}
		k, err := ParseBinary(cat(hdr, certSec(nil, sec(0x22, u64(offset), str(mp)))))
		n := new(big.Int).SetBytes(mp)
		width := n.BitLen()
		invalid := len(mp) > 2049 || width > 16384 || (len(mp) > 0 && mp[0]&0x80 != 0) ||
			(offset == 0 && n.Bit(0) == 1) || (width > 0 && uint64(width-1) > math.MaxUint64-offset)
		if invalid {
			if k != nil || !errors.Is(err, ErrMalformed) {
				t.Fatalf("invalid bitmap returned KRL %v, error %v", k != nil, err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		want := serial >= offset && serial-offset < uint64(width) && n.Bit(int(serial-offset)) == 1
		cert := *template
		cert.Serial = serial
		if got := k.IsRevoked(&cert); got != want {
			t.Fatalf("serial %d, offset %d: revoked %v, want %v", serial, offset, got, want)
		}
	})
}
