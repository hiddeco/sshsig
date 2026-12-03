package krl

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/keyalgo"
	"github.com/hiddeco/sshsig/internal/sshcert"
)

var (
	// ErrMalformed is returned for revocation input that does not follow
	// its format.
	ErrMalformed = errors.New("krl: malformed")
	// ErrUnsupported is returned for well-formed revocation input that
	// uses a feature this package does not implement, such as an unknown
	// section type, a critical extension or a signature.
	ErrUnsupported = errors.New("krl: unsupported")
)

// KRL is a parsed key revocation list, safe for concurrent lookups. Its
// zero value revokes no valid keys.
type KRL struct {
	// keys holds the wire blobs of explicitly revoked keys.
	keys   map[string]struct{}
	sha1   map[[sha1.Size]byte]struct{}
	sha256 map[[sha256.Size]byte]struct{}
	// certs is keyed by the canonical CA blob, or "" for any CA.
	certs map[string]*certScope
}

// certScope holds the certificate revocations for one issuing CA or for any CA.
type certScope struct {
	serials map[uint64]struct{}
	ranges  []serialRange
	bitmaps []serialBitmap
	keyIDs  map[string]struct{}
}

// serialRange revokes the serials min through max, inclusive.
type serialRange struct{ min, max uint64 }

// serialBitmap revokes serial offset+N for each bit N set in bits, a
// big-endian integer without leading zero bytes.
type serialBitmap struct {
	offset uint64
	bits   []byte
}

// IsRevoked reports whether key is revoked. For a verified signature, pass
// the public key embedded in that signature.
//
// A certificate is revoked if its key or CA key is revoked, or if a section
// for its CA or for any CA lists its serial number or key ID.
//
// IsRevoked interprets the SSH wire encoding of key, including keys supplied
// by an agent. It treats as revoked an unparseable key, a malformed
// certificate ID, and, where hybrid ML-DSA-44 and Ed25519 keys are not
// supported, a certificate of or from one. Callers must authenticate
// certificates separately.
// IsRevoked panics if k or key is nil.
func (k *KRL) IsRevoked(key ssh.PublicKey) bool {
	if k == nil || key == nil {
		panic("krl: nil KRL or key")
	}
	if cert, ok := key.(*ssh.Certificate); ok && (cert == nil || cert.Signature == nil || keyalgo.CheckCertificate(cert) != nil) {
		return true
	}
	blob, err := sshcert.MarshalKey(key)
	if err != nil {
		return true
	}
	parsed, err := keyalgo.ParsePublicKey(blob)
	if err != nil {
		return true
	}
	cert, ok := sshcert.Of(parsed)
	if !ok {
		return k.keyRevoked(parsed.Marshal())
	}
	keyID, valid := normalizeCertificateText(cert.KeyId)
	if !valid || k.keyRevoked(cert.Key.Marshal()) {
		return true
	}
	ca := cert.SignatureKey.Marshal()
	if k.keyRevoked(ca) {
		return true
	}
	if s := k.certs[string(ca)]; s != nil && s.revokes(cert.Serial, keyID) {
		return true
	}
	s := k.certs[""]
	return s != nil && s.revokes(cert.Serial, keyID)
}

// keyRevoked reports whether the plain key is revoked by an explicit key or
// fingerprint section.
func (k *KRL) keyRevoked(blob []byte) bool {
	if _, ok := k.keys[string(blob)]; ok {
		return true
	}
	if len(k.sha1) > 0 {
		if _, ok := k.sha1[sha1.Sum(blob)]; ok {
			return true
		}
	}
	if len(k.sha256) > 0 {
		if _, ok := k.sha256[sha256.Sum256(blob)]; ok {
			return true
		}
	}
	return false
}

func (s *certScope) revokes(serial uint64, keyID string) bool {
	if _, ok := s.keyIDs[keyID]; ok {
		return true
	}
	if _, ok := s.serials[serial]; ok {
		return true
	}
	for _, r := range s.ranges {
		if r.min <= serial && serial <= r.max {
			return true
		}
	}
	for _, b := range s.bitmaps {
		if b.has(serial) {
			return true
		}
	}
	return false
}

func (b serialBitmap) has(serial uint64) bool {
	if serial < b.offset {
		return false
	}
	n := serial - b.offset
	if n/8 >= uint64(len(b.bits)) {
		return false
	}
	return b.bits[uint64(len(b.bits))-1-n/8]&(1<<(n%8)) != 0
}

func (k *KRL) addKey(blob []byte) {
	if k.keys == nil {
		k.keys = make(map[string]struct{})
	}
	k.keys[string(blob)] = struct{}{}
}

// Parse parses an OpenSSH revocation file. If b begins with the binary
// KRL magic, Parse calls [ParseBinary]. Otherwise it calls [ParseKeyList].
func Parse(b []byte) (*KRL, error) {
	if len(b) >= 8 && binary.BigEndian.Uint64(b) == krlMagic {
		return ParseBinary(b)
	}
	return ParseKeyList(b)
}
