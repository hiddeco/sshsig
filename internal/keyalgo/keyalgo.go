// Package keyalgo holds the public key types and RSA modulus sizes that
// ssh-keygen accepts, shared by the signature, allowed signers and
// revocation checks.
package keyalgo

import (
	"crypto/rsa"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/composite"
)

// RSA modulus sizes, in bits, that ssh-keygen accepts for a signing key
// and for the CA key of a certificate.
const (
	RSAMinBits = 1024
	RSAMaxBits = 16384
)

// allowed maps the plain public key types ssh-keygen accepts to their
// certificate types. DSA, which ssh-keygen no longer supports, and
// ML-DSA, which it does not support, are left out. So is
// [composite.KeyAlgoMLDSA44Ed25519], which [Allowed] handles, as its
// certificates are not supported.
var allowed = map[string]string{
	ssh.KeyAlgoRSA:        ssh.CertAlgoRSAv01,
	ssh.KeyAlgoECDSA256:   ssh.CertAlgoECDSA256v01,
	ssh.KeyAlgoECDSA384:   ssh.CertAlgoECDSA384v01,
	ssh.KeyAlgoECDSA521:   ssh.CertAlgoECDSA521v01,
	ssh.KeyAlgoSKECDSA256: ssh.CertAlgoSKECDSA256v01,
	ssh.KeyAlgoED25519:    ssh.CertAlgoED25519v01,
	ssh.KeyAlgoSKED25519:  ssh.CertAlgoSKED25519v01,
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
// accepts. A certificate type is not. [composite.KeyAlgoMLDSA44Ed25519]
// is allowed if [composite.Supported] reports true.
func Allowed(name string) bool {
	if name == composite.KeyAlgoMLDSA44Ed25519 {
		return composite.Supported()
	}
	_, ok := allowed[name]
	return ok
}

// AllowedCert reports whether name is the certificate type of a type
// [Allowed] accepts.
func AllowedCert(name string) bool { return allowedCerts[name] }

// ParsePublicKey parses a public key in SSH wire format like
// [ssh.ParsePublicKey], but parses a [composite.KeyAlgoMLDSA44Ed25519] key
// with [composite.ParsePublicKey] if [composite.Supported] reports true.
func ParsePublicKey(b []byte) (ssh.PublicKey, error) {
	if composite.Supported() && wireName(b) == composite.KeyAlgoMLDSA44Ed25519 {
		return composite.ParsePublicKey(b)
	}
	return ssh.ParsePublicKey(b)
}

// IsComposite reports whether k is a [composite.KeyAlgoMLDSA44Ed25519]
// key, by its type or by the name in its encoding, which a key reporting
// another type may hold. A certificate is one if its key or CA key is.
func IsComposite(k ssh.PublicKey) bool {
	if cert, ok := k.(*ssh.Certificate); ok {
		// Its Marshal panics for a certificate of a composite key.
		return cert.Key != nil && IsComposite(cert.Key) ||
			cert.SignatureKey != nil && IsComposite(cert.SignatureKey)
	}
	return k.Type() == composite.KeyAlgoMLDSA44Ed25519 ||
		wireName(k.Marshal()) == composite.KeyAlgoMLDSA44Ed25519
}

// wireName returns the name at the start of b, a public key in SSH wire
// format, or "" if b does not start with one.
func wireName(b []byte) string {
	var key struct {
		Name string
		Rest []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(b, &key) != nil {
		return ""
	}
	return key.Name
}

// CheckCertificate returns an error if cert certifies, or is signed by, a
// [composite.KeyAlgoMLDSA44Ed25519] key, as [IsComposite] reports it.
// Such certificates are refused with any Go version, even if
// golang.org/x/crypto/ssh comes to parse them. It checks the key types
// only: callers check the keys with [CheckKey].
//
// Every function that checks a certificate must call it before anything
// marshals the certificate: [ssh.Certificate.Marshal] panics for a
// certificate of such a key.
func CheckCertificate(cert *ssh.Certificate) error {
	if cert.Key != nil && IsComposite(cert.Key) {
		return fmt.Errorf("certificate of a %q key", composite.KeyAlgoMLDSA44Ed25519)
	}
	if cert.SignatureKey != nil && IsComposite(cert.SignatureKey) {
		return fmt.Errorf("certificate from a %q certificate authority", composite.KeyAlgoMLDSA44Ed25519)
	}
	return nil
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
