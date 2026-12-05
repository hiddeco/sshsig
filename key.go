package sshsig

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/keyalgo"
	"github.com/hiddeco/sshsig/internal/sshcert"
)

// skFieldsLen is the length of the flags (1 byte) and counter (4 bytes) of
// the authenticator in the signature of a security key.
const skFieldsLen = 5

var (
	// ErrUnsupportedKeyType is returned for a key of a type or size that
	// ssh-keygen does not accept for signatures or this package does not
	// support, and for a certificate of such a key or from such a
	// certificate authority. ssh-keygen accepts Ed25519, ECDSA (P-256,
	// P-384, P-521) and RSA keys of 1024 bits or more, their security key
	// types and their certificates; it refuses DSA, which is limited to
	// SHA-1, and ML-DSA. For hybrid ML-DSA-44 and Ed25519 keys, see the
	// package documentation. A key that [golang.org/x/crypto/ssh] does not
	// parse is reported as [ErrMalformedSignature] instead: an RSA key over
	// 16384 bits, a certificate from a DSA certificate authority, one from
	// an ML-DSA certificate authority before Go 1.27, and one from a
	// hybrid certificate authority where hybrid keys are not supported.
	ErrUnsupportedKeyType = errors.New("unsupported key type")

	// ErrUnsupportedSignatureFormat is returned when the signature algorithm
	// is not allowed for the public key, e.g. "ssh-rsa" (SHA-1) for an RSA
	// key, or does not match the key type. [Verify] also returns it for a
	// certificate whose RSA certificate authority signed with "ssh-rsa" in
	// FIPS 140-3 mode.
	ErrUnsupportedSignatureFormat = errors.New("unsupported signature format")
)

// checkSignature returns an error if the type of pub is not supported, or sig
// does not meet the requirements of the protocol for it.
func checkSignature(pub ssh.PublicKey, sig *ssh.Signature) error {
	keyType, err := plainKeyType(pub)
	if err != nil {
		return err
	}
	return checkSignatureForType(keyType, sig)
}

// checkSignatureForType is like checkSignature, for a public key of which
// the plain key type is already known.
func checkSignatureForType(keyType string, sig *ssh.Signature) error {
	switch keyType {
	case ssh.KeyAlgoRSA:
		// For RSA keys, the signature algorithm must be "rsa-sha2-512" or
		// "rsa-sha2-256".
		// xref: https://github.com/openssh/openssh-portable/blob/V_9_2_P1/PROTOCOL.sshsig#L69-L72
		if sig.Format != ssh.KeyAlgoRSASHA256 && sig.Format != ssh.KeyAlgoRSASHA512 {
			return fmt.Errorf("%w %q for %q key: expected %q or %q", ErrUnsupportedSignatureFormat, sig.Format, keyType, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512)
		}
	default:
		// For any other key, the signature algorithm is the key type.
		if sig.Format != keyType {
			return fmt.Errorf("%w %q for %q key: expected %q", ErrUnsupportedSignatureFormat, sig.Format, keyType, keyType)
		}
	}

	switch keyType {
	case ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:
		// Security keys carry the flags and counter of the authenticator
		// after the signature, which the public key verifies.
		if len(sig.Rest) != skFieldsLen {
			return fmt.Errorf("%w: %d bytes of security key data for %q key: expected %d", ErrMalformedSignature, len(sig.Rest), keyType, skFieldsLen)
		}
	default:
		if len(sig.Rest) > 0 {
			return fmt.Errorf("%w: %d trailing bytes for %q key", ErrMalformedSignature, len(sig.Rest), keyType)
		}
	}
	return nil
}

// checkKeyType returns an error wrapping [ErrUnsupportedKeyType] if b, a
// public key in wire format, is of a type this package does not support. It
// looks at the name of the type only, as [golang.org/x/crypto/ssh] does not
// parse such keys, or, for ML-DSA, only from Go 1.27.
func checkKeyType(b []byte) error {
	var key struct {
		Name string
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(b, &key); err != nil {
		// Left to parsing the key.
		return nil
	}
	if !keyalgo.Allowed(key.Name) && !keyalgo.AllowedCert(key.Name) {
		return fmt.Errorf("%w %q", ErrUnsupportedKeyType, key.Name)
	}
	return nil
}

// checkKey returns an error if k, the parsed plain key or CA key of a
// signature as named by role, is of a type or size ssh-keygen does not
// accept, wrapping [ErrUnsupportedKeyType], or is an RSA key with a negative
// modulus, which ssh-keygen refuses as malformed, wrapping
// [ErrMalformedSignature].
func checkKey(k ssh.PublicKey, role string) error {
	err := keyalgo.CheckKey(k, keyalgo.RSAMinBits)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, keyalgo.ErrMalformed):
		return fmt.Errorf("%w: %s: %w", ErrMalformedSignature, role, err)
	case !keyalgo.Allowed(k.Type()):
		return fmt.Errorf("%w %q for %s", ErrUnsupportedKeyType, k.Type(), role)
	default:
		return fmt.Errorf("%w: %s: %w", ErrUnsupportedKeyType, role, err)
	}
}

// plainKey is a public key checked by [parsePlainKey].
type plainKey struct {
	// keyType is the type of the key, or of the certified key of a
	// certificate.
	keyType string
	// parsed is the key as parsed from its wire format: the certificate for
	// a certificate.
	parsed ssh.PublicKey
	// wire is the wire encoding parsed was parsed from.
	wire []byte
}

// parsePlainKey checks pub and returns it parsed with its plain key type,
// the type of the certified key if pub is a certificate. Like OpenSSH, the
// requirements for a key type apply to certificates of that type.
//
// pub is parsed from its wire format first, as it may hold a certificate
// without being an [*ssh.Certificate] (e.g. a key of an SSH agent), or
// report a type that does not match its contents. parsePlainKey returns an
// error wrapping [ErrMalformedSignature] if it cannot be encoded or parsed,
// or one wrapping [ErrUnsupportedKeyType] if it is of a type or size this
// package does not support.
func parsePlainKey(pub ssh.PublicKey) (plainKey, error) {
	if pub == nil {
		return plainKey{}, fmt.Errorf("%w: no public key", ErrMalformedSignature)
	}
	if cert, ok := pub.(*ssh.Certificate); ok {
		if cert == nil || cert.Key == nil || cert.SignatureKey == nil {
			return plainKey{}, fmt.Errorf("%w: incomplete certificate: missing key or signature key", ErrMalformedSignature)
		}
		if err := keyalgo.CheckCertificate(cert); err != nil {
			return plainKey{}, fmt.Errorf("%w: %w", ErrUnsupportedKeyType, err)
		}
	}
	b, err := sshcert.MarshalKey(pub)
	if err != nil {
		return plainKey{}, fmt.Errorf("%w: %w", ErrMalformedSignature, err)
	}
	if err := checkKeyType(b); err != nil {
		return plainKey{}, err
	}
	p, err := keyalgo.ParsePublicKey(b)
	if err != nil {
		return plainKey{}, fmt.Errorf("%w: parse %q public key: %w", ErrMalformedSignature, pub.Type(), err)
	}
	top := p
	if cert, ok := sshcert.Of(p); ok {
		if err := checkKey(cert.SignatureKey, "certificate authority"); err != nil {
			return plainKey{}, err
		}
		p = cert.Key
	}
	if err := checkKey(p, "key"); err != nil {
		return plainKey{}, err
	}
	return plainKey{keyType: p.Type(), parsed: top, wire: b}, nil
}

// plainKeyType returns the type of pub, as [parsePlainKey].
func plainKeyType(pub ssh.PublicKey) (string, error) {
	k, err := parsePlainKey(pub)
	return k.keyType, err
}

// CertificateOf returns the certificate pub is, and reports whether it is
// one. It is a type assertion to [*ssh.Certificate], except for two kinds
// of key:
//
//   - A certificate of a hybrid ML-DSA-44 and Ed25519 key
//     ("ssh-mldsa44-ed25519-cert"), such as the public key of a [Signature]
//     or an allowed signers entry, which [golang.org/x/crypto/ssh] cannot
//     represent as an *ssh.Certificate. CertificateOf returns a copy of its
//     fields, whose Key is the hybrid key. Read its fields only: its
//     Type, Marshal and SignCert methods panic, as golang.org/x/crypto/ssh
//     has no certificate type for the key.
//   - A key in another type that holds a certificate in its wire encoding,
//     such as a key from an SSH agent. CertificateOf parses it.
//
// It reports false for a key that is not a certificate, and for one it
// cannot parse, such as a certificate of or from a hybrid key where these
// keys are not supported (see the package documentation).
//
// The result may share fields with pub: do not modify it.
//
// Code that looks into certificates, such as a [VerifyOptions.IsRevoked]
// function that revokes by serial or key ID, should use CertificateOf
// rather than a type assertion.
func CertificateOf(pub ssh.PublicKey) (*ssh.Certificate, bool) {
	if pub == nil {
		return nil, false
	}
	if cert, ok := sshcert.Of(pub); ok {
		return cert, cert != nil
	}
	p, err := keyalgo.ParsePublicKey(pub.Marshal())
	if err != nil {
		return nil, false
	}
	return sshcert.Of(p)
}
