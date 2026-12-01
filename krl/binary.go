package krl

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
	"math/bits"

	"golang.org/x/crypto/cryptobyte"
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

// RSA modulus size limits in bits. The minimum applies only to CA keys.
const (
	rsaMinBits = 1024
	rsaMaxBits = 16384
)

// keyAlgos is the set of supported plain key types, including CA keys
// and the keys embedded in certificates.
var keyAlgos = map[string]struct{}{
	ssh.KeyAlgoRSA:        {},
	ssh.KeyAlgoECDSA256:   {},
	ssh.KeyAlgoECDSA384:   {},
	ssh.KeyAlgoECDSA521:   {},
	ssh.KeyAlgoSKECDSA256: {},
	ssh.KeyAlgoED25519:    {},
	ssh.KeyAlgoSKED25519:  {},
}

// ParseBinary parses a binary OpenSSH key revocation list.
// Errors wrap [ErrMalformed] or [ErrUnsupported].
//
// Unknown section types, unknown certificate subsection types, critical
// extensions, and signature sections are unsupported.
//
// A certificate section whose CA key is an RSA key with an exponent
// golang.org/x/crypto/ssh cannot parse (under 3, even, or over 24 bits) is
// checked like any other but has no effect, as [KRL.IsRevoked] reports
// every certificate from such a CA as revoked. ssh-keygen loads such a
// section.
func ParseBinary(b []byte) (*KRL, error) {
	r := cryptobyte.String(b)
	var magic uint64
	if !r.ReadUint64(&magic) {
		return nil, fmt.Errorf("%w: truncated header", ErrMalformed)
	}
	if magic != krlMagic {
		return nil, fmt.Errorf("%w: bad magic %#016x", ErrMalformed, magic)
	}
	var version uint32
	if !r.ReadUint32(&version) {
		return nil, fmt.Errorf("%w: truncated header", ErrMalformed)
	}
	if version != krlFormatVersion {
		return nil, fmt.Errorf("%w: format version %d", ErrUnsupported, version)
	}
	// krl_version, generated_date, flags, reserved and comment carry
	// nothing that affects revocation.
	if !r.Skip(3 * 8) {
		return nil, fmt.Errorf("%w: truncated header", ErrMalformed)
	}
	if _, err := readString(&r, "reserved"); err != nil {
		return nil, fmt.Errorf("%w: header %w", ErrMalformed, err)
	}
	if _, err := readCString(&r, "comment"); err != nil {
		return nil, fmt.Errorf("%w: header %w", ErrMalformed, err)
	}

	k := &KRL{}
	for !r.Empty() {
		var typ byte
		r.ReadUint8(&typ)
		if typ == sectionSignature {
			return nil, fmt.Errorf("%w: signature section", ErrUnsupported)
		}
		data, err := readString(&r, "section")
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
	r := cryptobyte.String(data)
	for !r.Empty() {
		// ssh-keygen stores the blob without parsing it, so neither does
		// this; a blob that is not a plain key never matches.
		blob, err := readString(&r, "public key")
		if err != nil {
			return fmt.Errorf("%w: explicit key section: %w", ErrMalformed, err)
		}
		k.addKey(blob)
	}
	return nil
}

// parseHashes parses a fingerprint section of hashes of the given size,
// passing each to add. Hashes may appear in any order and more than once.
func parseHashes(data []byte, size int, add func([]byte)) error {
	r := cryptobyte.String(data)
	for !r.Empty() {
		h, err := readString(&r, "hash")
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
	r := cryptobyte.String(data)
	name, err := readCString(&r, "extension name")
	if err != nil {
		return fmt.Errorf("%w: extension: %w", ErrMalformed, err)
	}
	var critical byte
	if !r.ReadUint8(&critical) {
		return fmt.Errorf("%w: extension %q: truncated", ErrMalformed, name)
	}
	if _, err := readString(&r, "extension contents"); err != nil {
		return fmt.Errorf("%w: extension %q: %w", ErrMalformed, name, err)
	}
	if !r.Empty() {
		return fmt.Errorf("%w: extension %q: %d bytes of trailing data", ErrMalformed, name, len(r))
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
	r := cryptobyte.String(data)
	ca, err := readString(&r, "CA key")
	if err != nil {
		return fmt.Errorf("%w: certificate section: %w", ErrMalformed, err)
	}
	if _, err := readString(&r, "reserved"); err != nil {
		return fmt.Errorf("%w: certificate section: %w", ErrMalformed, err)
	}
	var s *certScope
	switch pub, err := parseCAKey(ca); {
	case err != nil:
		return err
	case pub == nil && len(ca) > 0:
		// A CA key x/crypto cannot parse: check the subsections, but
		// keep none, as IsRevoked revokes every certificate from it.
		s = &certScope{}
	default:
		// Store the canonical encoding: the blob may encode the same key
		// differently, for example with non-minimal mpints. An empty CA
		// key applies to any CA.
		var issuer string
		if pub != nil {
			issuer = string(pub.Marshal())
		}
		if k.certs == nil {
			k.certs = make(map[string]*certScope)
		}
		if s = k.certs[issuer]; s == nil {
			s = &certScope{}
			k.certs[issuer] = s
		}
	}

	for !r.Empty() {
		var typ byte
		r.ReadUint8(&typ)
		sub, err := readString(&r, "subsection")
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
// that ssh-keygen would refuse, and a certificate used as a CA key. It
// returns a nil key and no error for an empty blob, which stands for any
// CA, and for an RSA key ssh-keygen loads but x/crypto cannot parse.
func parseCAKey(blob []byte) (ssh.PublicKey, error) {
	if len(blob) == 0 {
		return nil, nil
	}
	r := cryptobyte.String(blob)
	algo, err := readString(&r, "key type")
	if err != nil {
		return nil, fmt.Errorf("%w: CA key: %w", ErrMalformed, err)
	}
	if _, ok := keyAlgos[string(algo)]; !ok {
		return nil, fmt.Errorf("%w: CA key type %q", ErrUnsupported, algo)
	}
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		if modulus, ok := unparsedRSA(blob); ok {
			return nil, checkRSAModulus(modulus, rsaMinBits, "CA key")
		}
		return nil, fmt.Errorf("%w: CA key: %w", ErrMalformed, err)
	}
	if err := checkKey(pub, rsaMinBits, "CA key"); err != nil {
		return nil, err
	}
	return pub, nil
}

// checkKey rejects a plain key of a type ssh-keygen does not load, and an
// RSA key with a negative modulus or a size outside the given bounds.
func checkKey(key ssh.PublicKey, minRSABits int, role string) error {
	if _, ok := keyAlgos[key.Type()]; !ok {
		return fmt.Errorf("%w: %s type %q", ErrUnsupported, role, key.Type())
	}
	if key.Type() == ssh.KeyAlgoRSA {
		modulus := key.(ssh.CryptoPublicKey).CryptoPublicKey().(*rsa.PublicKey).N
		return checkRSAModulus(modulus, minRSABits, role)
	}
	return nil
}

// checkRSAModulus rejects a negative RSA modulus, and one with a size
// outside the given bounds.
func checkRSAModulus(modulus *big.Int, minBits int, role string) error {
	// BitLen measures the absolute value. OpenSSH rejects a negative
	// mpint even when its magnitude would pass the size check.
	if modulus.Sign() < 0 {
		return fmt.Errorf("%w: %s: negative RSA modulus", ErrMalformed, role)
	}
	if n := modulus.BitLen(); n < minBits || n > rsaMaxBits {
		return fmt.Errorf("%w: %s: RSA modulus of %d bits", ErrUnsupported, role, n)
	}
	return nil
}

// unparsedRSA reports whether blob is an RSA public key that ssh-keygen
// loads but golang.org/x/crypto/ssh does not parse, because its exponent
// is under 3, even, or over 24 bits. ssh-keygen loads any exponent that
// is not negative. unparsedRSA returns the modulus, which the caller
// checks as for any RSA key.
//
// Nothing is lost by skipping such a key: [KRL.IsRevoked] reports every
// key it cannot parse as revoked, and so every certificate of or from
// such a key.
func unparsedRSA(blob []byte) (modulus *big.Int, ok bool) {
	r := cryptobyte.String(blob)
	typ, err := readString(&r, "key type")
	if err != nil || string(typ) != ssh.KeyAlgoRSA {
		return nil, false
	}
	e, err := readString(&r, "exponent")
	if err != nil || len(e) > 0 && e[0]&0x80 != 0 {
		return nil, false
	}
	n, err := readString(&r, "modulus")
	if err != nil || !r.Empty() {
		return nil, false
	}
	modulus = mpintValue(n)
	if modulus.BitLen() > rsaMaxBits {
		// x/crypto refuses the modulus before it looks at the exponent.
		return nil, false
	}
	if exp := new(big.Int).SetBytes(e); exp.BitLen() <= 24 && exp.Int64() >= 3 && exp.Bit(0) == 1 {
		// x/crypto parses this exponent, so the key failed for another
		// reason.
		return nil, false
	}
	return modulus, true
}

// mpintValue returns the value of the SSH mpint b, a two's complement
// big-endian integer.
func mpintValue(b []byte) *big.Int {
	v := new(big.Int).SetBytes(b)
	if len(b) > 0 && b[0]&0x80 != 0 {
		v.Sub(v, new(big.Int).Lsh(big.NewInt(1), uint(8*len(b))))
	}
	return v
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
	r := cryptobyte.String(data)
	var offset uint64
	if !r.ReadUint64(&offset) {
		return fmt.Errorf("%w: serial bitmap: truncated", ErrMalformed)
	}
	mp, err := readString(&r, "bitmap")
	if err != nil {
		return fmt.Errorf("%w: serial bitmap: %w", ErrMalformed, err)
	}
	if !r.Empty() {
		return fmt.Errorf("%w: serial bitmap: %d bytes of trailing data", ErrMalformed, len(r))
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
	r := cryptobyte.String(data)
	for !r.Empty() {
		id, err := readCString(&r, "key ID")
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

// readString reads an SSH uint32-length-prefixed field. Its result aliases r.
func readString(r *cryptobyte.String, field string) ([]byte, error) {
	var n uint32
	if !r.ReadUint32(&n) {
		return nil, fmt.Errorf("%s length truncated", field)
	}
	var b []byte
	if uint64(n) > uint64(len(*r)) || !r.ReadBytes(&b, int(n)) {
		return nil, fmt.Errorf("%s length %d exceeds remaining %d", field, n, len(*r))
	}
	return b, nil
}

// readCString accepts an optional final NUL in an OpenSSH text field.
func readCString(r *cryptobyte.String, field string) ([]byte, error) {
	b, err := readString(r, field)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimSuffix(b, []byte{0})
	if bytes.IndexByte(b, 0) >= 0 {
		return nil, fmt.Errorf("%s contains NUL", field)
	}
	return b, nil
}
