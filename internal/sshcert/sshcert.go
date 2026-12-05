// Package sshcert checks and encodes OpenSSH certificates where
// [ssh.ParsePublicKey] and [ssh.Certificate.Marshal] fall short: it
// verifies CA signatures over the encoding the CA signed, and encodes
// certificates without panicking.
package sshcert

import (
	"bytes"
	"crypto/fips140"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// ErrFIPSAlgorithm is wrapped by the error of [VerifySignature] for an
// "ssh-rsa" (SHA-1) signature by an RSA CA that does not verify in FIPS
// 140-3 mode ([fips140.Enabled]), where [ssh] refuses to verify such
// signatures. It says nothing about whether the certificate is authentic:
// the signature cannot be checked.
var ErrFIPSAlgorithm = errors.New(`sshcert: "ssh-rsa" (SHA-1) CA signature unsupported in FIPS 140-3 mode`)

// VerifySignature verifies cert's CA signature over its original wire
// encoding. The caller must pass the same blob used to parse cert with
// [ssh.ParsePublicKey].
//
// The CA signs the bytes preceding the signature field. Verification uses
// blob because [ssh.Certificate.Marshal] can encode those bytes differently.
//
// In FIPS 140-3 mode, the error for an "ssh-rsa" signature by an RSA CA
// that does not verify wraps [ErrFIPSAlgorithm], and holds the text but
// not the value of the error of [ssh.PublicKey.Verify].
func VerifySignature(cert *ssh.Certificate, blob []byte) error {
	if cert.SignatureKey == nil || cert.Signature == nil {
		return errors.New("sshcert: certificate is not signed")
	}
	sig := ssh.Marshal(cert.Signature)
	n := 4 + len(sig)
	if n > len(blob) {
		return errors.New("sshcert: certificate blob is too short")
	}
	tail := blob[len(blob)-n:]
	if binary.BigEndian.Uint32(tail) != uint32(len(sig)) || !bytes.Equal(tail[4:], sig) {
		return errors.New("sshcert: certificate blob does not end in its signature")
	}
	if err := cert.SignatureKey.Verify(blob[:len(blob)-n], cert.Signature); err != nil {
		if fips140.Enabled() && cert.SignatureKey.Type() == ssh.KeyAlgoRSA && cert.Signature.Format == ssh.KeyAlgoRSA {
			return fmt.Errorf("%w: %v", ErrFIPSAlgorithm, err)
		}
		return fmt.Errorf("sshcert: CA signature: %w", err)
	}
	return nil
}

// Marshal returns the wire encoding of cert, like Certificate.Marshal.
// Instead of panicking, it returns an error for a nil cert, one without a
// key or CA key, one whose key x/crypto has no certificate type for or cannot
// encode, and one whose key reports a type other than the one its encoding
// names: Certificate.Marshal would write the certificate under the type of
// the key but the encoding of its fields, which ssh-keygen refuses.
func Marshal(cert *ssh.Certificate) (b []byte, err error) {
	if cert == nil || cert.Key == nil || cert.SignatureKey == nil {
		return nil, errors.New("sshcert: incomplete certificate")
	}
	defer func() {
		if r := recover(); r != nil {
			b, err = nil, fmt.Errorf("sshcert: cannot encode certificate: %v", r)
		}
	}()
	var name struct {
		Name string
		Rest []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(cert.Key.Marshal(), &name) != nil || name.Name != cert.Key.Type() {
		return nil, fmt.Errorf("sshcert: %q key does not encode its type", cert.Key.Type())
	}
	return cert.Marshal(), nil
}

// MarshalKey returns the wire encoding of pub: pub.Marshal(), or
// [Marshal] if pub is an [*ssh.Certificate].
func MarshalKey(pub ssh.PublicKey) ([]byte, error) {
	if cert, ok := pub.(*ssh.Certificate); ok {
		return Marshal(cert)
	}
	return pub.Marshal(), nil
}

// Canonical returns the encoding of the public key b encodes as
// [golang.org/x/crypto/ssh] writes it: b parsed and marshalled again. A key
// or certificate that is not canonically encoded, as an SSH agent keeps
// it, then equals the same key encoded canonically. It returns b if
// x/crypto cannot parse it, as it cannot parse a hybrid key where these
// are not supported: callers refuse such a key when they parse it.
func Canonical(b []byte) []byte {
	if p, err := ssh.ParsePublicKey(b); err == nil {
		return p.Marshal()
	}
	return b
}

// Parse returns pub as [ssh.ParsePublicKey] parses its wire encoding, so a
// key that only holds a wire encoding, such as an SSH agent's, is the
// certificate or key it encodes. It returns pub if it is an
// [*ssh.Certificate], or cannot be encoded or parsed.
func Parse(pub ssh.PublicKey) ssh.PublicKey {
	if _, ok := pub.(*ssh.Certificate); ok {
		return pub
	}
	b, err := MarshalKey(pub)
	if err != nil {
		return pub
	}
	p, err := ssh.ParsePublicKey(b)
	if err != nil {
		return pub
	}
	return p
}
