package sshcert

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/composite"
)

// golang.org/x/crypto/ssh parses neither a certificate of a hybrid
// ML-DSA-44 and Ed25519 key ([composite.CertAlgoMLDSA44Ed25519]) nor one
// signed by such a key, and panics when it marshals a certificate of one.
// ParseHybrid and Marshal handle both by substitution: they put a
// placeholder Ed25519 key where the hybrid key is, let x/crypto parse or
// encode the rest, and swap the hybrid key back in. Every field but the
// hybrid key is thus checked and encoded by x/crypto alone.
//
// TODO: drop this file once golang.org/x/crypto/ssh supports the type
// (golang/go#82315).

// placeholderKey is an Ed25519 key, in wire format, that stands in for a
// hybrid key. x/crypto parses it as any 32 bytes, and never verifies
// with it.
var placeholderKey = ssh.Marshal(struct {
	Name string
	Key  []byte
}{ssh.KeyAlgoED25519, make([]byte, 32)})

// keyFields is the number of length-prefixed fields of the key in each
// certificate type [ParseHybrid] accepts: those of the types ssh-keygen
// accepts (PROTOCOL.certkeys).
var keyFields = map[string]int{
	ssh.CertAlgoRSAv01:               2, // e, n
	ssh.CertAlgoECDSA256v01:          2, // curve, public key
	ssh.CertAlgoECDSA384v01:          2,
	ssh.CertAlgoECDSA521v01:          2,
	ssh.CertAlgoSKECDSA256v01:        3, // curve, public key, application
	ssh.CertAlgoED25519v01:           1, // public key
	ssh.CertAlgoSKED25519v01:         2, // public key, application
	composite.CertAlgoMLDSA44Ed25519: 1, // public key
}

// layout holds where the fields [ParseHybrid] replaces lie in a
// certificate: b[keyStart:keyEnd] is the public key of a hybrid key
// certificate, with its length, and b[caStart:caEnd] the CA key, with its
// length.
type layout struct {
	name             string
	keyStart, keyEnd int
	caStart, caEnd   int
}

// locate returns the layout of the certificate b, and false if b is not
// a certificate of a type in keyFields that holds all its fields. It
// does not look past the CA key.
func locate(b []byte) (layout, bool) {
	var l layout
	name, rest, ok := cutString(b)
	if !ok {
		return l, false
	}
	// field moves rest past a length-prefixed field, fixed past n bytes.
	field := func() bool {
		_, r, ok := cutString(rest)
		if ok {
			rest = r
		}
		return ok
	}
	fixed := func(n int) bool {
		if len(rest) < n {
			return false
		}
		rest = rest[n:]
		return true
	}
	at := func() int { return len(b) - len(rest) }

	l.name = string(name)
	fields, ok := keyFields[l.name]
	if !ok || !field() { // nonce
		return l, false
	}
	l.keyStart = at()
	for range fields {
		if !field() {
			return l, false
		}
	}
	l.keyEnd = at()
	// serial and type, key ID, principals, validity, critical options,
	// extensions, reserved
	if !fixed(8+4) || !field() || !field() || !fixed(16) || !field() || !field() || !field() {
		return l, false
	}
	l.caStart = at()
	if !field() {
		return l, false
	}
	l.caEnd = at()
	return l, true
}

// typeName returns the type name that starts b, a key in wire format, or
// "" if b does not start with a string.
func typeName(b []byte) string {
	name, _, _ := cutString(b)
	return string(name)
}

// isHybridKey reports whether b, a public key in wire format, is of type
// [composite.KeyAlgoMLDSA44Ed25519].
func isHybridKey(b []byte) bool { return typeName(b) == composite.KeyAlgoMLDSA44Ed25519 }

// IsHybrid reports whether b is a certificate of a hybrid key or one
// signed by a hybrid key, to be parsed by [ParseHybrid]. It reports
// true for a certificate of type [composite.CertAlgoMLDSA44Ed25519]
// even if it is malformed, which ParseHybrid then rejects.
func IsHybrid(b []byte) bool {
	l, ok := locate(b)
	if !ok {
		return typeName(b) == composite.CertAlgoMLDSA44Ed25519
	}
	return l.name == composite.CertAlgoMLDSA44Ed25519 || isHybridKey(b[l.caStart+4:l.caEnd])
}

// ParseHybrid parses b, a certificate for which [IsHybrid] reports true,
// with [composite.ParsePublicKey] for the hybrid keys and
// [ssh.ParsePublicKey] for everything else. A certificate from a hybrid
// CA of a key x/crypto supports is returned as an [*ssh.Certificate]. A
// certificate of a hybrid key is returned as a value whose Type is
// [composite.CertAlgoMLDSA44Ed25519]; use [Of] for its fields.
//
// Like ssh.ParsePublicKey, ParseHybrid does not verify the CA
// signature: use [VerifySignature].
func ParseHybrid(b []byte) (ssh.PublicKey, error) {
	l, ok := locate(b)
	if !ok {
		return nil, errors.New("sshcert: malformed certificate")
	}
	var key, ca ssh.PublicKey
	var parts [][]byte
	if l.name == composite.CertAlgoMLDSA44Ed25519 {
		var err error
		if key, err = composite.ParsePublicKey(append(ssh.Marshal(struct{ Name string }{composite.KeyAlgoMLDSA44Ed25519}), b[l.keyStart:l.keyEnd]...)); err != nil {
			return nil, fmt.Errorf("sshcert: certified key: %w", err)
		}
		_, placeholderField, _ := cutString(placeholderKey)
		parts = append(parts, ssh.Marshal(struct{ Name string }{ssh.CertAlgoED25519v01}), b[len(l.name)+4:l.keyStart], placeholderField)
	} else {
		parts = append(parts, b[:l.keyEnd])
	}
	parts = append(parts, b[l.keyEnd:l.caStart])
	if caKey := b[l.caStart+4 : l.caEnd]; isHybridKey(caKey) {
		var err error
		if ca, err = composite.ParsePublicKey(caKey); err != nil {
			return nil, fmt.Errorf("sshcert: CA key: %w", err)
		}
		parts = append(parts, ssh.Marshal(struct{ Key []byte }{placeholderKey}))
	} else {
		parts = append(parts, b[l.caStart:l.caEnd])
	}
	parts = append(parts, b[l.caEnd:])

	p, err := ssh.ParsePublicKey(bytes.Join(parts, nil))
	if err != nil {
		return nil, fmt.Errorf("sshcert: %w", err)
	}
	cert := p.(*ssh.Certificate)
	if ca != nil {
		cert.SignatureKey = ca
	}
	if key == nil {
		return cert, nil
	}
	cert.Key = key
	blob, err := Marshal(cert)
	if err != nil {
		return nil, err
	}
	return &hybridCert{cert: *cert, blob: blob}, nil
}

// cutString splits b after its first length-prefixed string, and
// returns that string.
func cutString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 || uint64(binary.BigEndian.Uint32(b)) > uint64(len(b)-4) {
		return nil, nil, false
	}
	n := 4 + int(binary.BigEndian.Uint32(b))
	return b[4:n], b[n:], true
}

// hybridCert is a certificate of a hybrid key. It implements
// [ssh.PublicKey] like an [*ssh.Certificate], which cannot hold it:
// Certificate.Type and Certificate.Marshal panic for a key x/crypto has
// no certificate type for.
type hybridCert struct {
	// cert holds the fields. Its Key is the hybrid key: never call its
	// Type or Marshal methods.
	cert ssh.Certificate
	// blob is the canonical wire encoding of cert.
	blob []byte
}

func (c *hybridCert) Type() string { return composite.CertAlgoMLDSA44Ed25519 }

// Marshal returns the canonical encoding of the certificate, as
// [ssh.Certificate.Marshal] does: not necessarily the one it was parsed
// from.
func (c *hybridCert) Marshal() []byte { return bytes.Clone(c.blob) }

// Verify verifies a signature by the certified key, as
// Certificate.Verify does.
func (c *hybridCert) Verify(data []byte, sig *ssh.Signature) error {
	return c.cert.Key.Verify(data, sig)
}

// Of returns the certificate pub is, and whether it is one: pub itself
// if it is an [*ssh.Certificate], which may be nil, or a copy of the
// fields of a certificate of a hybrid key returned by [ParseHybrid]. The
// Key of the latter is a hybrid key, for which x/crypto has no
// certificate type: pass the certificate to [Marshal], and never call its
// Type, Marshal or SignCert methods.
func Of(pub ssh.PublicKey) (*ssh.Certificate, bool) {
	switch c := pub.(type) {
	case *ssh.Certificate:
		return c, true
	case *hybridCert:
		cert := c.cert
		return &cert, true
	}
	return nil, false
}

// Marshal returns the wire encoding of cert, like Certificate.Marshal,
// also if cert certifies a hybrid key. Instead of panicking, it returns
// an error for a nil cert, one without a key or CA key, one whose key
// x/crypto has no certificate type for or that it cannot encode, and one
// whose key reports a type other than the one its encoding names.
func Marshal(cert *ssh.Certificate) (b []byte, err error) {
	if cert == nil || cert.Key == nil || cert.SignatureKey == nil {
		return nil, errors.New("sshcert: incomplete certificate")
	}
	defer func() {
		if r := recover(); r != nil {
			b, err = nil, fmt.Errorf("sshcert: cannot encode certificate: %v", r)
		}
	}()
	// Certificate.Marshal names the certificate type after Type and
	// encodes the fields of Marshal: a key whose two disagree, such as a
	// hybrid key reporting another type, would come out as a certificate
	// ssh-keygen refuses.
	name, key, ok := cutString(cert.Key.Marshal())
	if !ok || string(name) != cert.Key.Type() {
		return nil, fmt.Errorf("sshcert: %q key does not encode its type", cert.Key.Type())
	}
	if string(name) != composite.KeyAlgoMLDSA44Ed25519 {
		return cert.Marshal(), nil
	}
	c := *cert
	c.Key, err = ssh.ParsePublicKey(placeholderKey)
	if err != nil {
		return nil, err
	}
	b = c.Marshal()
	l, ok := locate(b)
	if !ok {
		return nil, errors.New("sshcert: cannot encode certificate")
	}
	return bytes.Join([][]byte{
		ssh.Marshal(struct{ Name string }{composite.CertAlgoMLDSA44Ed25519}),
		b[len(l.name)+4 : l.keyStart],
		key,
		b[l.keyEnd:],
	}, nil), nil
}

// MarshalKey returns the wire encoding of pub: pub.Marshal(), or
// [Marshal] if pub is an [*ssh.Certificate].
func MarshalKey(pub ssh.PublicKey) ([]byte, error) {
	if cert, ok := pub.(*ssh.Certificate); ok {
		return Marshal(cert)
	}
	return pub.Marshal(), nil
}
