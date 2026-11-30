package krl

import (
	"errors"
	"path/filepath"
	"testing"
)

// FuzzParseBinary fuzzes ParseBinary.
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
	})
}
