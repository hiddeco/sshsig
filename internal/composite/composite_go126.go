//go:build !go1.27

package composite

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// Supported reports whether composite keys are supported: they need
// crypto/mldsa, from Go 1.27, outside the FIPS 140-3 Go Cryptographic
// Module v1.0.0.
func Supported() bool { return false }

// ParsePublicKey returns an error wrapping [errors.ErrUnsupported]: this
// build has no ML-DSA.
func ParsePublicKey([]byte) (ssh.PublicKey, error) {
	return nil, fmt.Errorf("%w: %q keys need Go 1.27 or later", errors.ErrUnsupported, KeyAlgoMLDSA44Ed25519)
}
