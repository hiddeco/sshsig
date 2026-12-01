package sshsig

import (
	"crypto"
	"errors"
	"fmt"
	"hash"
	"maps"
	"slices"
)

// supportedHashAlgorithms is a map of supported hash algorithms, as defined in
// the protocol.
// xref: https://github.com/openssh/openssh-portable/blob/V_9_2_P1/PROTOCOL.sshsig#L66-L67
var supportedHashAlgorithms = map[HashAlgorithm]crypto.Hash{
	HashSHA256: crypto.SHA256,
	HashSHA512: crypto.SHA512,
}

var (
	// ErrUnsupportedHashAlgorithm is returned when the hash algorithm is not
	// supported by the protocol.
	ErrUnsupportedHashAlgorithm = errors.New("unsupported hash algorithm")
	// ErrUnavailableHashAlgorithm is returned when the hash algorithm is
	// supported, but its implementation is not linked into the binary.
	ErrUnavailableHashAlgorithm = errors.New("unavailable hash algorithm")
)

const (
	// HashSHA256 is the SHA-256 hash algorithm.
	HashSHA256 HashAlgorithm = "sha256"
	// HashSHA512 is the SHA-512 hash algorithm.
	HashSHA512 HashAlgorithm = "sha512"
)

// HashAlgorithm represents an algorithm used to compute a hash of a
// message.
type HashAlgorithm string

// Supported returns an error wrapping [ErrUnsupportedHashAlgorithm] if the
// hash algorithm is not supported, and nil otherwise. Use
// [HashAlgorithm.Available] to also check that the hash algorithm can be
// used.
func (h HashAlgorithm) Supported() error {
	if _, ok := supportedHashAlgorithms[h]; !ok {
		return fmt.Errorf("%w %q: must be one of %q", ErrUnsupportedHashAlgorithm, h.String(), SupportedHashAlgorithms())
	}
	return nil
}

// Available returns an error wrapping [ErrUnsupportedHashAlgorithm] if the
// hash algorithm is not supported, one wrapping
// [ErrUnavailableHashAlgorithm] if its implementation is not linked into
// the binary, and nil otherwise.
func (h HashAlgorithm) Available() error {
	if err := h.Supported(); err != nil {
		return err
	}
	if !supportedHashAlgorithms[h].Available() {
		return fmt.Errorf("%w %q", ErrUnavailableHashAlgorithm, h.String())
	}
	return nil
}

// New returns a new [hash.Hash] computing the hash algorithm. It returns
// the error from [HashAlgorithm.Available] if the hash algorithm cannot be
// used.
func (h HashAlgorithm) New() (hash.Hash, error) {
	if err := h.Available(); err != nil {
		return nil, err
	}
	return supportedHashAlgorithms[h].New(), nil
}

// Hash returns a new [hash.Hash] computing the hash algorithm. It panics if
// the hash algorithm cannot be used.
//
// Deprecated: Use [HashAlgorithm.New], which returns an error instead of
// panicking.
func (h HashAlgorithm) Hash() hash.Hash {
	hf, err := h.New()
	if err != nil {
		panic("sshsig: " + err.Error())
	}
	return hf
}

// String returns the string representation of the hash algorithm.
func (h HashAlgorithm) String() string {
	return string(h)
}

// SupportedHashAlgorithms returns a sorted list of supported hash algorithms.
func SupportedHashAlgorithms() []HashAlgorithm {
	return slices.Sorted(maps.Keys(supportedHashAlgorithms))
}
