package krl

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"

	"golang.org/x/crypto/ssh"
)

const (
	krlMagic         = 0x5353484b524c0a00 // "SSHKRL\n\0"
	krlFormatVersion = 1
)

// Section types of PROTOCOL.krl.
const (
	sectionCertificates      = 1
	sectionExplicitKey       = 2
	sectionFingerprintSHA1   = 3
	sectionSignature         = 4
	sectionFingerprintSHA256 = 5
	sectionExtension         = 255
)

// Certificate subsection types of PROTOCOL.krl.
const (
	certSerialList   = 0x20
	certSerialRange  = 0x21
	certSerialBitmap = 0x22
	certKeyID        = 0x23
	certExtension    = 0x39
)

// RSA modulus sizes, in bits, accepted for a CA key.
const (
	rsaMinBits = 1024
	rsaMaxBits = 16384
)

// keyAlgos are the plain key types accepted for the CA of a certificate
// section.
var keyAlgos = map[string]bool{
	ssh.KeyAlgoRSA:        true,
	ssh.KeyAlgoECDSA256:   true,
	ssh.KeyAlgoECDSA384:   true,
	ssh.KeyAlgoECDSA521:   true,
	ssh.KeyAlgoSKECDSA256: true,
	ssh.KeyAlgoED25519:    true,
	ssh.KeyAlgoSKED25519:  true,
}

// ParseBinary parses the binary format of PROTOCOL.krl. It returns an error,
// and no KRL, if any part of b is malformed or unsupported.
//
// Errors wrap ErrMalformed or ErrUnsupported. Signature sections are
// unsupported, as are unknown section types, unknown certificate
// subsection types and critical extensions.
func ParseBinary(b []byte) (*KRL, error) {
	r := reader{b: b}
	magic, ok := r.uint64()
	if !ok {
		return nil, fmt.Errorf("%w: truncated header", ErrMalformed)
	}
	if magic != krlMagic {
		return nil, fmt.Errorf("%w: bad magic %#016x", ErrMalformed, magic)
	}
	version, ok := r.uint32()
	if !ok {
		return nil, fmt.Errorf("%w: truncated header", ErrMalformed)
	}
	if version != krlFormatVersion {
		return nil, fmt.Errorf("%w: format version %d", ErrUnsupported, version)
	}
	// krl_version, generated_date, flags, reserved and comment carry
	// nothing that affects revocation.
	for i := 0; i < 3; i++ {
		if _, ok := r.uint64(); !ok {
			return nil, fmt.Errorf("%w: truncated header", ErrMalformed)
		}
	}
	if _, err := r.string("reserved"); err != nil {
		return nil, fmt.Errorf("%w: header %w", ErrMalformed, err)
	}
	if _, err := r.cstring("comment"); err != nil {
		return nil, fmt.Errorf("%w: header %w", ErrMalformed, err)
	}

	k := &KRL{}
	for r.len() > 0 {
		typ, _ := r.byte()
		if typ == sectionSignature {
			return nil, fmt.Errorf("%w: signature section", ErrUnsupported)
		}
		data, err := r.string("section")
		if err != nil {
			return nil, fmt.Errorf("%w: section %d: %w", ErrMalformed, typ, err)
		}
		switch typ {
		case sectionCertificates:
			err = k.parseCertificates(data)
		case sectionExplicitKey:
			err = k.parseExplicitKeys(data)
		case sectionFingerprintSHA1:
			err = parseHashes(data, sha1.Size, k.addSHA1)
		case sectionFingerprintSHA256:
			err = parseHashes(data, sha256.Size, k.addSHA256)
		case sectionExtension:
			err = parseExtension(data)
		default:
			err = fmt.Errorf("%w: section type %d", ErrUnsupported, typ)
		}
		if err != nil {
			return nil, err
		}
	}
	return k, nil
}

func (k *KRL) parseExplicitKeys(data []byte) error {
	r := reader{b: data}
	for r.len() > 0 {
		// ssh-keygen stores the blob without parsing it, so neither does
		// this; a blob that is not a plain key never matches.
		blob, err := r.string("public key")
		if err != nil {
			return fmt.Errorf("%w: explicit key section: %w", ErrMalformed, err)
		}
		if k.keys == nil {
			k.keys = make(map[string]struct{})
		}
		k.keys[string(blob)] = struct{}{}
	}
	return nil
}

// parseHashes parses a fingerprint section of hashes of the given size,
// passing each to add. Hashes may appear in any order and more than once.
func parseHashes(data []byte, size int, add func([]byte)) error {
	r := reader{b: data}
	for r.len() > 0 {
		h, err := r.string("hash")
		if err != nil {
			return fmt.Errorf("%w: fingerprint section: %w", ErrMalformed, err)
		}
		if len(h) != size {
			return fmt.Errorf("%w: fingerprint section: hash length %d, want %d", ErrMalformed, len(h), size)
		}
		add(h)
	}
	return nil
}

// parseExtension parses an extension section or subsection and returns
// ErrUnsupported if it is critical. Any non-zero is_critical byte counts as
// true, as ssh-keygen treats it.
func parseExtension(data []byte) error {
	r := reader{b: data}
	name, err := r.cstring("extension name")
	if err != nil {
		return fmt.Errorf("%w: extension: %w", ErrMalformed, err)
	}
	critical, ok := r.byte()
	if !ok {
		return fmt.Errorf("%w: extension %q: truncated", ErrMalformed, name)
	}
	if _, err := r.string("extension contents"); err != nil {
		return fmt.Errorf("%w: extension %q: %w", ErrMalformed, name, err)
	}
	if r.len() > 0 {
		return fmt.Errorf("%w: extension %q: %d bytes of trailing data", ErrMalformed, name, r.len())
	}
	if critical != 0 {
		return fmt.Errorf("%w: critical extension %q", ErrUnsupported, name)
	}
	return nil
}

func (k *KRL) addSHA1(h []byte) {
	if k.sha1 == nil {
		k.sha1 = make(map[[sha1.Size]byte]struct{})
	}
	k.sha1[[sha1.Size]byte(h)] = struct{}{}
}

func (k *KRL) addSHA256(h []byte) {
	if k.sha256 == nil {
		k.sha256 = make(map[[sha256.Size]byte]struct{})
	}
	k.sha256[[sha256.Size]byte(h)] = struct{}{}
}

func (k *KRL) parseCertificates(data []byte) error {
	r := reader{b: data}
	ca, err := r.string("CA key")
	if err != nil {
		return fmt.Errorf("%w: certificate section: %w", ErrMalformed, err)
	}
	if _, err := r.string("reserved"); err != nil {
		return fmt.Errorf("%w: certificate section: %w", ErrMalformed, err)
	}
	var issuer string
	if len(ca) > 0 {
		pub, err := parseCAKey(ca)
		if err != nil {
			return err
		}
		// Store the canonical encoding: the blob may encode the same key
		// differently, for example with non-minimal mpints.
		issuer = string(pub.Marshal())
	}

	if k.certs == nil {
		k.certs = make(map[string]*certScope)
	}
	s := k.certs[issuer]
	if s == nil {
		s = &certScope{}
		k.certs[issuer] = s
	}

	for r.len() > 0 {
		typ, _ := r.byte()
		sub, err := r.string("subsection")
		if err != nil {
			return fmt.Errorf("%w: certificate subsection %#x: %w", ErrMalformed, typ, err)
		}
		switch typ {
		case certSerialList:
			err = s.parseSerialList(sub)
		case certSerialRange:
			err = s.parseSerialRange(sub)
		case certSerialBitmap:
			err = s.parseSerialBitmap(sub)
		case certKeyID:
			err = s.parseKeyIDs(sub)
		case certExtension:
			err = parseExtension(sub)
		default:
			err = fmt.Errorf("%w: certificate subsection type %#x", ErrUnsupported, typ)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// parseCAKey parses the CA key of a certificate section. It rejects a key
// that ssh-keygen would refuse, and a certificate used as a CA key.
func parseCAKey(blob []byte) (ssh.PublicKey, error) {
	r := reader{b: blob}
	algo, err := r.string("key type")
	if err != nil {
		return nil, fmt.Errorf("%w: CA key: %w", ErrMalformed, err)
	}
	if !keyAlgos[string(algo)] {
		return nil, fmt.Errorf("%w: CA key type %q", ErrUnsupported, algo)
	}
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil, fmt.Errorf("%w: CA key: %w", ErrMalformed, err)
	}
	if err := checkKey(pub, rsaMinBits); err != nil {
		if err == errNegativeRSAModulus {
			return nil, fmt.Errorf("%w: CA %w", ErrMalformed, err)
		}
		return nil, fmt.Errorf("%w: CA %w", ErrUnsupported, err)
	}
	return pub, nil
}

var errNegativeRSAModulus = errors.New("key: negative RSA modulus")

// checkKey rejects a plain key of a type ssh-keygen does not load, and an
// RSA key with a negative modulus or a size outside the given bounds.
func checkKey(key ssh.PublicKey, minRSABits int) error {
	if !keyAlgos[key.Type()] {
		return fmt.Errorf("key type %q", key.Type())
	}
	if key.Type() == ssh.KeyAlgoRSA {
		modulus := key.(ssh.CryptoPublicKey).CryptoPublicKey().(*rsa.PublicKey).N
		// BitLen measures the absolute value. OpenSSH rejects a negative
		// mpint even when its magnitude would pass the size check.
		if modulus.Sign() < 0 {
			return errNegativeRSAModulus
		}
		n := modulus.BitLen()
		if n < minRSABits || n > rsaMaxBits {
			return fmt.Errorf("key: RSA modulus of %d bits", n)
		}
	}
	return nil
}

func (s *certScope) parseSerialList(data []byte) error {
	if len(data)%8 != 0 {
		return fmt.Errorf("%w: serial list length %d is not a multiple of 8", ErrMalformed, len(data))
	}
	for i := 0; i < len(data); i += 8 {
		serial := binary.BigEndian.Uint64(data[i:])
		if serial == 0 {
			return fmt.Errorf("%w: serial list holds serial 0", ErrMalformed)
		}
		if s.serials == nil {
			s.serials = make(map[uint64]struct{})
		}
		s.serials[serial] = struct{}{}
	}
	return nil
}

func (s *certScope) parseSerialRange(data []byte) error {
	if len(data) != 16 {
		return fmt.Errorf("%w: serial range length %d, want 16", ErrMalformed, len(data))
	}
	lo, hi := binary.BigEndian.Uint64(data), binary.BigEndian.Uint64(data[8:])
	if lo == 0 || lo > hi {
		return fmt.Errorf("%w: serial range %d-%d", ErrMalformed, lo, hi)
	}
	s.ranges = append(s.ranges, serialRange{min: lo, max: hi})
	return nil
}

func (s *certScope) parseSerialBitmap(data []byte) error {
	r := reader{b: data}
	offset, ok := r.uint64()
	if !ok {
		return fmt.Errorf("%w: serial bitmap: truncated", ErrMalformed)
	}
	mp, err := r.string("bitmap")
	if err != nil {
		return fmt.Errorf("%w: serial bitmap: %w", ErrMalformed, err)
	}
	if r.len() > 0 {
		return fmt.Errorf("%w: serial bitmap: %d bytes of trailing data", ErrMalformed, r.len())
	}
	if len(mp) > 0 && mp[0]&0x80 != 0 {
		return fmt.Errorf("%w: serial bitmap is negative", ErrMalformed)
	}
	// OpenSSH accepts a 16384-bit magnitude and one extra leading zero
	// on the wire. Excess padding is rejected even when the value is zero.
	const maxMagnitude = 16384 / 8
	if len(mp) > maxMagnitude+1 || (len(mp) == maxMagnitude+1 && mp[0] != 0) {
		return fmt.Errorf("%w: serial bitmap is too large", ErrMalformed)
	}
	for len(mp) > 0 && mp[0] == 0 {
		mp = mp[1:]
	}
	if len(mp) == 0 {
		return nil
	}
	if offset == 0 && mp[len(mp)-1]&1 != 0 {
		return fmt.Errorf("%w: serial bitmap revokes serial 0", ErrMalformed)
	}
	// The highest set bit must name a serial that fits in 64 bits.
	high := uint64(len(mp)-1)*8 + uint64(bits.Len8(mp[0])) - 1
	if offset > ^uint64(0)-high {
		return fmt.Errorf("%w: serial bitmap at offset %d wraps", ErrMalformed, offset)
	}
	s.bitmaps = append(s.bitmaps, serialBitmap{offset: offset, bits: append([]byte(nil), mp...)})
	return nil
}

func (s *certScope) parseKeyIDs(data []byte) error {
	r := reader{b: data}
	for r.len() > 0 {
		id, err := r.cstring("key ID")
		if err != nil {
			return fmt.Errorf("%w: key ID subsection: %w", ErrMalformed, err)
		}
		if s.keyIDs == nil {
			s.keyIDs = make(map[string]struct{})
		}
		s.keyIDs[string(id)] = struct{}{}
	}
	return nil
}

// reader reads SSH wire types from b. Every read checks the length
// against what remains before slicing.
type reader struct{ b []byte }

func (r *reader) len() int { return len(r.b) }

func (r *reader) byte() (byte, bool) {
	if len(r.b) < 1 {
		return 0, false
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v, true
}

func (r *reader) uint32() (uint32, bool) {
	if len(r.b) < 4 {
		return 0, false
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v, true
}

func (r *reader) uint64() (uint64, bool) {
	if len(r.b) < 8 {
		return 0, false
	}
	v := binary.BigEndian.Uint64(r.b)
	r.b = r.b[8:]
	return v, true
}

// string reads a length-prefixed string. The result aliases r's buffer.
func (r *reader) string(what string) ([]byte, error) {
	n, ok := r.uint32()
	if !ok {
		return nil, fmt.Errorf("%s length truncated", what)
	}
	if uint64(n) > uint64(len(r.b)) {
		return nil, fmt.Errorf("%s length %d exceeds remaining %d", what, n, len(r.b))
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v, nil
}

// cstring reads an SSH string used as a C string by OpenSSH. A single
// trailing NUL terminates the value; any earlier NUL is malformed.
func (r *reader) cstring(what string) ([]byte, error) {
	b, err := r.string(what)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimSuffix(b, []byte{0})
	if bytes.IndexByte(b, 0) >= 0 {
		return nil, fmt.Errorf("%s contains NUL", what)
	}
	return b, nil
}
