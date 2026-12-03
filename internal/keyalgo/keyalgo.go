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
	"github.com/hiddeco/sshsig/internal/sshcert"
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
// [composite.KeyAlgoMLDSA44Ed25519], which [Allowed] and [AllowedCert]
// handle, as it is supported only where [composite.Supported] reports
// true.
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
func AllowedCert(name string) bool {
	if name == composite.CertAlgoMLDSA44Ed25519 {
		return composite.Supported()
	}
	return allowedCerts[name]
}

// ParsePublicKey parses a public key in SSH wire format like
// [ssh.ParsePublicKey], but, where [composite.Supported] reports true,
// parses a [composite.KeyAlgoMLDSA44Ed25519] key with
// [composite.ParsePublicKey], and a certificate of or from one with
// [sshcert.ParseHybrid]. Use [sshcert.Of] for the fields of a
// certificate: one of a hybrid key is not an [*ssh.Certificate].
func ParsePublicKey(b []byte) (ssh.PublicKey, error) {
	if composite.Supported() {
		if wireName(b) == composite.KeyAlgoMLDSA44Ed25519 {
			return composite.ParsePublicKey(b)
		}
		if sshcert.IsHybrid(b) {
			return sshcert.ParseHybrid(b)
		}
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

// CheckCertificate returns an error if cert, which a caller may have
// built, certifies or is signed by a [composite.KeyAlgoMLDSA44Ed25519]
// key, as [IsComposite] reports it, where [composite.Supported] reports
// false. It checks the key types only: callers check the keys with
// [CheckKey].
//
// Every function that takes a certificate a caller built must call it,
// and encode the certificate with [sshcert.Marshal], not
// [ssh.Certificate.Marshal], which panics for a certificate of a hybrid
// key.
func CheckCertificate(cert *ssh.Certificate) error {
	if composite.Supported() {
		return nil
	}
	if cert.Key != nil && IsComposite(cert.Key) {
		return fmt.Errorf("certificate of a %q key: %w", composite.KeyAlgoMLDSA44Ed25519, errHybridUnsupported)
	}
	if cert.SignatureKey != nil && IsComposite(cert.SignatureKey) {
		return fmt.Errorf("certificate from a %q certificate authority: %w", composite.KeyAlgoMLDSA44Ed25519, errHybridUnsupported)
	}
	return nil
}

// errHybridUnsupported says why hybrid keys are refused where
// [composite.Supported] reports false.
var errHybridUnsupported = fmt.Errorf("%w: hybrid ML-DSA keys need Go 1.27 or later, outside the FIPS 140-3 Go Cryptographic Module v1.0.0", errors.ErrUnsupported)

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
