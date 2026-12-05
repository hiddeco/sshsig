// Package keyalgo holds the public key types and RSA modulus sizes that
// ssh-keygen accepts, shared by the signature, allowed signers and
// revocation checks.
package keyalgo

import (
	"crypto/rsa"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// RSA modulus sizes, in bits, that ssh-keygen accepts for a signing key
// and for the CA key of a certificate.
const (
	RSAMinBits = 1024
	RSAMaxBits = 16384
)

// allowed maps the plain public key types ssh-keygen accepts to their
// certificate types. DSA, which ssh-keygen no longer supports, and plain
// ML-DSA, which it does not support, are left out. Hybrid ML-DSA-44 and
// Ed25519 is in: where [golang.org/x/crypto/ssh] cannot parse it, parsing
// fails with an error wrapping [errors.ErrUnsupported].
var allowed = map[string]string{
	ssh.KeyAlgoRSA:            ssh.CertAlgoRSAv01,
	ssh.KeyAlgoECDSA256:       ssh.CertAlgoECDSA256v01,
	ssh.KeyAlgoECDSA384:       ssh.CertAlgoECDSA384v01,
	ssh.KeyAlgoECDSA521:       ssh.CertAlgoECDSA521v01,
	ssh.KeyAlgoSKECDSA256:     ssh.CertAlgoSKECDSA256v01,
	ssh.KeyAlgoED25519:        ssh.CertAlgoED25519v01,
	ssh.KeyAlgoSKED25519:      ssh.CertAlgoSKED25519v01,
	ssh.KeyAlgoMLDSA44Ed25519: ssh.CertAlgoMLDSA44Ed25519,
}

// allowedCerts are the certificate types of the types in allowed.
var allowedCerts = func() map[string]bool {
	m := make(map[string]bool, len(allowed))
	for _, c := range allowed {
		m[c] = true
	}
	return m
}()

// Allowed reports whether name is a plain public key type ssh-keygen
// accepts. A certificate type is not.
func Allowed(name string) bool {
	_, ok := allowed[name]
	return ok
}

// AllowedCert reports whether name is the certificate type of a type
// [Allowed] accepts.
func AllowedCert(name string) bool {
	return allowedCerts[name]
}

// ErrMalformed is returned by [CheckKey] for a key ssh-keygen refuses as
// malformed rather than for its type or size: an RSA key whose modulus is
// negative.
var ErrMalformed = errors.New("RSA modulus is negative")

// CheckKey returns an error if k, a parsed plain key, is not of a type
// [Allowed] accepts, or is an RSA key whose modulus is negative
// ([ErrMalformed]), under minRSABits or over [RSAMaxBits]. The error names
// the problem only; callers wrap it with the role of the key.
func CheckKey(k ssh.PublicKey, minRSABits int) error {
	if !Allowed(k.Type()) {
		return fmt.Errorf("key type %q", k.Type())
	}
	ck, ok := k.(ssh.CryptoPublicKey)
	if !ok {
		return nil
	}
	rk, ok := ck.CryptoPublicKey().(*rsa.PublicKey)
	if !ok {
		return nil
	}
	// x/crypto parses an mpint with its high bit set as a negative
	// modulus, whose BitLen is that of its absolute value. A zero modulus
	// is left to the size check, as ssh-keygen treats it as a key of 0
	// bits.
	if rk.N.Sign() < 0 {
		return ErrMalformed
	}
	if n := rk.N.BitLen(); n < minRSABits || n > RSAMaxBits {
		return fmt.Errorf("RSA modulus of %d bits", n)
	}
	return nil
}
