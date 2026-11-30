package sshsig

import (
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// skFieldsLen is the length of the flags (1 byte) and counter (4 bytes) of
// the authenticator in the signature of a security key.
const skFieldsLen = 5

var (
	// ErrUnsupportedKeyType is returned for DSA keys and certificates. DSA is
	// limited to SHA-1, and OpenSSH no longer supports it.
	ErrUnsupportedKeyType = errors.New("unsupported key type")

	// ErrUnsupportedSignatureFormat is returned when the signature algorithm
	// is not allowed for the public key, e.g. "ssh-rsa" (SHA-1) for an RSA
	// key, or does not match the key type.
	ErrUnsupportedSignatureFormat = errors.New("unsupported signature format")
)

// checkSignature returns an error if the type of pub is not supported, or sig
// does not meet the requirements of the protocol for it.
func checkSignature(pub ssh.PublicKey, sig *ssh.Signature) error {
	keyType, err := plainKeyType(pub)
	if err != nil {
		if errors.Is(err, ErrUnsupportedKeyType) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrMalformedSignature, err)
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

// checkKeyType returns an error wrapping ErrUnsupportedKeyType if b, a
// public key in wire format, is of a type this package does not support. It
// looks at the name of the type only, as golang.org/x/crypto/ssh cannot
// parse such keys.
func checkKeyType(b []byte) error {
	var key struct {
		Name string
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(b, &key); err != nil {
		// Left to parsing the key.
		return nil
	}
	switch key.Name {
	case ssh.InsecureKeyAlgoDSA, ssh.InsecureCertAlgoDSAv01:
		return fmt.Errorf("%w %q", ErrUnsupportedKeyType, key.Name)
	}
	return nil
}

// plainKeyType returns the type of pub, or the type of the certified key if
// pub is a certificate. Like OpenSSH, the requirements for a key type apply
// to certificates of that type.
//
// pub is parsed from its wire format first, as it may hold a certificate
// without being an *ssh.Certificate (e.g. a key of an SSH agent), or report
// a type that does not match its contents. plainKeyType returns an error if
// it cannot be parsed, or an error wrapping ErrUnsupportedKeyType if it is of
// a type this package does not support.
func plainKeyType(pub ssh.PublicKey) (string, error) {
	if cert, ok := pub.(*ssh.Certificate); ok && (cert.Key == nil || cert.SignatureKey == nil) {
		return "", errors.New("incomplete certificate: missing key or signature key")
	}
	b := pub.Marshal()
	if err := checkKeyType(b); err != nil {
		return "", err
	}
	p, err := ssh.ParsePublicKey(b)
	if err != nil {
		return "", fmt.Errorf("parse %q public key: %w", pub.Type(), err)
	}
	if cert, ok := p.(*ssh.Certificate); ok {
		return cert.Key.Type(), nil
	}
	return p.Type(), nil
}
