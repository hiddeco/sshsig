package sshsig

import (
	"bytes"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // DSA keys are test input that must be refused.
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/composite"
	"github.com/hiddeco/sshsig/internal/sshcert"
)

// Signing keys, certificates and signatures built in Go for inputs that
// ssh-keygen or golang.org/x/crypto/ssh cannot create: RSA keys of any
// size and exponent, security keys without hardware, DSA and ML-DSA keys,
// and certificates in encodings Certificate.Marshal does not write.

func u32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }

func cat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func str(b []byte) []byte { return cat(u32(uint32(len(b))), b) }

func mpint(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return str(b)
}

// rawKey is a public key with an arbitrary wire blob, for keys and
// certificates x/crypto refuses to parse or encode.
type rawKey struct {
	typ  string
	blob []byte
}

func (k rawKey) Type() string                      { return k.typ }
func (k rawKey) Marshal() []byte                   { return k.blob }
func (rawKey) Verify([]byte, *ssh.Signature) error { return errors.New("rawKey cannot verify") }

// testKey is a signing key built in Go. It implements ssh.Signer, so it can
// also sign certificates as a CA.
type testKey struct {
	typ  string
	blob []byte
	sign func(data []byte) *ssh.Signature
}

func (k *testKey) PublicKey() ssh.PublicKey { return rawKey{k.typ, k.blob} }

func (k *testKey) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	return k.sign(data), nil
}

func newEd25519Key(t testing.TB) *testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testKey{typ: ssh.KeyAlgoED25519, blob: cat(str([]byte(ssh.KeyAlgoED25519)), str(pub)),
		sign: func(data []byte) *ssh.Signature {
			return &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: ed25519.Sign(priv, data)}
		}}
}

// ecdsaSig is the ECDSA signature blob of digest.
func ecdsaSig(t testing.TB, k *ecdsa.PrivateKey, digest []byte) []byte {
	t.Helper()
	r, s, err := ecdsa.Sign(rand.Reader, k, digest)
	if err != nil {
		t.Fatal(err)
	}
	return cat(mpint(r), mpint(s))
}

func newECDSAKey(t testing.TB, bits int) *testKey {
	t.Helper()
	var (
		curve elliptic.Curve
		h     crypto.Hash
	)
	switch bits {
	case 256:
		curve, h = elliptic.P256(), crypto.SHA256
	case 384:
		curve, h = elliptic.P384(), crypto.SHA384
	case 521:
		curve, h = elliptic.P521(), crypto.SHA512
	}
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	typ := pub.Type()
	curveName := typ[len("ecdsa-sha2-"):]
	return &testKey{typ: typ, blob: cat(str([]byte(typ)), str([]byte(curveName)), str(point)),
		sign: func(data []byte) *ssh.Signature {
			hf := h.New()
			hf.Write(data)
			return &ssh.Signature{Format: typ, Blob: ecdsaSig(t, k, hf.Sum(nil))}
		}}
}

// skApplication is the application string of every security key here.
const skApplication = "ssh:"

// newSKKey returns a security key of type algo (ssh.KeyAlgoSKED25519 or
// ssh.KeyAlgoSKECDSA256) whose signatures carry flags.
func newSKKey(t testing.TB, algo string, flags byte) *testKey {
	t.Helper()
	k := &testKey{typ: algo}
	var signBlob func(signed []byte) []byte
	switch algo {
	case ssh.KeyAlgoSKED25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k.blob = cat(str([]byte(algo)), str(pub), str([]byte(skApplication)))
		signBlob = func(signed []byte) []byte { return ed25519.Sign(priv, signed) }
	case ssh.KeyAlgoSKECDSA256:
		ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		point, err := ec.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		k.blob = cat(str([]byte(algo)), str([]byte("nistp256")), str(point), str([]byte(skApplication)))
		signBlob = func(signed []byte) []byte {
			h := sha256.Sum256(signed)
			return ecdsaSig(t, ec, h[:])
		}
	default:
		t.Fatalf("newSKKey: unsupported algorithm %q", algo)
	}
	k.sign = func(data []byte) *ssh.Signature {
		app, msg := sha256.Sum256([]byte(skApplication)), sha256.Sum256(data)
		fields := cat([]byte{flags}, u32(42))
		return &ssh.Signature{Format: algo, Blob: signBlob(cat(app[:], fields, msg[:])), Rest: fields}
	}
	return k
}

// Prefixes of the DER DigestInfo of PKCS #1 v1.5 RSA signatures.
var rsaDigestInfo = map[string]struct {
	prefix []byte
	hash   crypto.Hash
}{
	ssh.KeyAlgoRSA: {
		prefix: []byte{
			0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02,
			0x1a, 0x05, 0x00, 0x04, 0x14,
		},
		hash: crypto.SHA1,
	},
	ssh.KeyAlgoRSASHA256: {
		prefix: []byte{
			0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
			0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
		},
		hash: crypto.SHA256,
	},
	ssh.KeyAlgoRSASHA512: {
		prefix: []byte{
			0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
			0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
		},
		hash: crypto.SHA512,
	},
}

// rsaKey is an RSA key whose modulus is a product of primes of at most
// 512 bits, so that keys of any size and exponent are quick to make and
// to sign with. Verifiers only see the modulus and the exponent.
type rsaKey struct {
	n, e   *big.Int
	primes []*big.Int
	d      []*big.Int // d mod (p-1), for each prime
}

// rsaParams are the size and exponent of an RSA key.
type rsaParams struct {
	bits int
	e    string
}

// rsaKeys holds one key generator per rsaParams, so that each test
// binary makes one key of each size and exponent: the largest take
// tenths of a second each, and many subtests use them. No test needs two
// distinct keys of the same size and exponent.
var rsaKeys struct {
	sync.Mutex
	m map[rsaParams]func() (*rsaKey, error)
}

// newRSA returns an RSA key with a modulus of exactly bits bits and
// exponent e, made once per test binary for each bits and e. The key is
// shared and must not be modified.
func newRSA(t testing.TB, bits int, e *big.Int) *rsaKey {
	t.Helper()
	p := rsaParams{bits, e.String()}
	rsaKeys.Lock()
	get, ok := rsaKeys.m[p]
	if !ok {
		if rsaKeys.m == nil {
			rsaKeys.m = make(map[rsaParams]func() (*rsaKey, error))
		}
		get = sync.OnceValues(func() (*rsaKey, error) { return generateRSA(bits, e) })
		rsaKeys.m[p] = get
	}
	rsaKeys.Unlock()
	k, err := get()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// generateRSA makes a new key for newRSA.
func generateRSA(bits int, e *big.Int) (*rsaKey, error) {
	k := max(2, (bits+511)/512)
	size := bits / k
	one := big.NewInt(1)
	prime := func(bits int) (*big.Int, error) {
		for {
			p, err := rand.Prime(rand.Reader, bits)
			if err != nil {
				return nil, err
			}
			pm1 := new(big.Int).Sub(p, one)
			if new(big.Int).GCD(nil, nil, e, pm1).Cmp(one) == 0 {
				return p, nil
			}
		}
	}
	for {
		key := &rsaKey{n: big.NewInt(1), e: e}
		for range k - 1 {
			p, err := prime(size)
			if err != nil {
				return nil, err
			}
			key.primes = append(key.primes, p)
			key.n.Mul(key.n, p)
		}
		q, err := prime(bits - key.n.BitLen())
		if err != nil {
			return nil, err
		}
		key.primes = append(key.primes, q)
		key.n.Mul(key.n, q)
		if key.n.BitLen() != bits || !distinct(key.primes) {
			continue
		}
		for _, p := range key.primes {
			pm1 := new(big.Int).Sub(p, one)
			key.d = append(key.d, new(big.Int).ModInverse(new(big.Int).Mod(e, pm1), pm1))
		}
		return key, nil
	}
}

func distinct(primes []*big.Int) bool {
	for i := range primes {
		for j := range i {
			if primes[i].Cmp(primes[j]) == 0 {
				return false
			}
		}
	}
	return true
}

// blob is the wire encoding of the public key, with the exponent encoded
// as e if it is not nil.
func (k *rsaKey) blob(e []byte) []byte {
	if e == nil {
		return cat(str([]byte(ssh.KeyAlgoRSA)), mpint(k.e), mpint(k.n))
	}
	return cat(str([]byte(ssh.KeyAlgoRSA)), str(e), mpint(k.n))
}

// signRaw returns the PKCS #1 v1.5 signature of data for algo, computed
// with the Chinese remainder theorem over every prime.
func (k *rsaKey) signRaw(algo string, data []byte) []byte {
	di := rsaDigestInfo[algo]
	h := di.hash.New()
	h.Write(data)
	t := cat(di.prefix, h.Sum(nil))
	size := (k.n.BitLen() + 7) / 8
	em := make([]byte, size)
	em[1] = 0x01
	for i := 2; i < size-len(t)-1; i++ {
		em[i] = 0xff
	}
	copy(em[size-len(t):], t)
	m := new(big.Int).SetBytes(em)

	s := new(big.Int)
	for i, p := range k.primes {
		si := new(big.Int).Exp(m, k.d[i], p)
		mi := new(big.Int).Div(k.n, p)
		inv := new(big.Int).ModInverse(mi, p)
		s.Add(s, si.Mul(si, mi).Mul(si, inv))
	}
	return s.Mod(s, k.n).FillBytes(make([]byte, size))
}

// newRSAKey returns a signing key of bits bits and exponent e that signs
// with algo. The exponent is encoded as encodedE if it is not nil.
func newRSAKey(t testing.TB, bits int, e *big.Int, algo string, encodedE []byte) *testKey {
	t.Helper()
	k := newRSA(t, bits, e)
	return &testKey{typ: ssh.KeyAlgoRSA, blob: k.blob(encodedE),
		sign: func(data []byte) *ssh.Signature {
			return &ssh.Signature{Format: algo, Blob: k.signRaw(algo, data)}
		}}
}

// newNegativeRSAKey is like newRSAKey for rsa-sha2-512, with the modulus
// encoded as a negative mpint: its two's complement with the high bit set,
// whose absolute value is the modulus. x/crypto parses it as a negative
// number.
func newNegativeRSAKey(t testing.TB, bits int) *testKey {
	t.Helper()
	k := newRSA(t, bits, e65537)
	l := len(k.n.Bytes()) + 1
	mod := new(big.Int).Lsh(big.NewInt(1), uint(8*l))
	n := new(big.Int).Sub(mod, k.n).FillBytes(make([]byte, l))
	return &testKey{typ: ssh.KeyAlgoRSA, blob: cat(str([]byte(ssh.KeyAlgoRSA)), mpint(k.e), str(n)),
		sign: func(data []byte) *ssh.Signature {
			return &ssh.Signature{Format: ssh.KeyAlgoRSASHA512, Blob: k.signRaw(ssh.KeyAlgoRSASHA512, data)}
		}}
}

// e65537 is the usual RSA exponent.
var e65537 = big.NewInt(65537)

var dsaKey = sync.OnceValues(func() (*dsa.PrivateKey, error) {
	var params dsa.Parameters
	if err := dsa.GenerateParameters(&params, rand.Reader, dsa.L1024N160); err != nil {
		return nil, err
	}
	k := &dsa.PrivateKey{PublicKey: dsa.PublicKey{Parameters: params}}
	if err := dsa.GenerateKey(k, rand.Reader); err != nil {
		return nil, err
	}
	return k, nil
})

// newDSAKey returns a DSA key, generated once per test binary, that signs
// as ssh-dss: a SHA-1 digest, with r and s as 20 bytes each.
func newDSAKey(t testing.TB) *testKey {
	t.Helper()
	k, err := dsaKey()
	if err != nil {
		t.Fatal(err)
	}
	p := k.PublicKey
	return &testKey{typ: ssh.InsecureKeyAlgoDSA,
		blob: cat(str([]byte(ssh.InsecureKeyAlgoDSA)), mpint(p.P), mpint(p.Q), mpint(p.G), mpint(p.Y)),
		sign: func(data []byte) *ssh.Signature {
			h := sha1.Sum(data)
			r, s, err := dsa.Sign(rand.Reader, k, h[:])
			if err != nil {
				t.Fatal(err)
			}
			blob := make([]byte, 40)
			r.FillBytes(blob[:20])
			s.FillBytes(blob[20:])
			return &ssh.Signature{Format: ssh.InsecureKeyAlgoDSA, Blob: blob}
		}}
}

// newOversizedRSAKey returns an RSA key with a random modulus of exactly
// bits bits, whose signatures are random bytes of the modulus size. It
// is not a valid key: use it only where the size alone must refuse it.
func newOversizedRSAKey(t testing.TB, bits int) *testKey {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), uint(bits-1)))
	if err != nil {
		t.Fatal(err)
	}
	n.SetBit(n, bits-1, 1).SetBit(n, 0, 1)
	return &testKey{typ: ssh.KeyAlgoRSA, blob: cat(str([]byte(ssh.KeyAlgoRSA)), mpint(e65537), mpint(n)),
		sign: func([]byte) *ssh.Signature {
			b := make([]byte, (bits+7)/8)
			if _, err := rand.Read(b); err != nil {
				t.Fatal(err)
			}
			return &ssh.Signature{Format: ssh.KeyAlgoRSASHA512, Blob: b}
		}}
}

// mldsaSizes are the public key and signature sizes of the ML-DSA
// parameter sets, by key type.
var mldsaSizes = map[string][2]int{
	ssh.KeyAlgoMLDSA44: {1312, 2420},
	ssh.KeyAlgoMLDSA65: {1952, 3309},
	ssh.KeyAlgoMLDSA87: {2592, 4627},
}

// newMLDSAKey returns an ML-DSA key of type algo with random key bytes,
// whose signatures are random bytes of the right size. ssh-keygen 10.3
// has no ML-DSA keys, and x/crypto parses them only on Go 1.27 or later,
// so neither has to verify them: both must refuse them on their type.
func newMLDSAKey(t testing.TB, algo string) *testKey {
	t.Helper()
	sizes := mldsaSizes[algo]
	random := func(n int) []byte {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	return &testKey{typ: algo, blob: cat(str([]byte(algo)), str(random(sizes[0]))),
		sign: func([]byte) *ssh.Signature {
			return &ssh.Signature{Format: algo, Blob: random(sizes[1])}
		}}
}

// certTemplate returns an unsigned user certificate for key, with the
// extension "permit-pty".
func certTemplate(key ssh.PublicKey) *ssh.Certificate {
	return &ssh.Certificate{Key: key, Serial: 5, CertType: ssh.UserCert, KeyId: "alice-cert",
		ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity,
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}}}
}

// certBlob signs c with ca and returns its wire encoding. signed and
// listed, if not nil, change the bytes before the signature field: signed
// those the CA signs, listed those returned.
func certBlob(t testing.TB, c *ssh.Certificate, ca ssh.Signer, signed, listed func([]byte) []byte) []byte {
	t.Helper()
	c.Nonce = make([]byte, 32)
	c.SignatureKey = ca.PublicKey()
	c.Signature = nil
	// sshcert.Marshal encodes a certificate of a hybrid key, which
	// Certificate.Marshal cannot. Certificate.Marshal encodes one of a key
	// whose type differs from its encoding, which sshcert.Marshal refuses
	// and the DSA certificates are built with.
	b := c.Marshal
	if c.Key.Type() == composite.KeyAlgoMLDSA44Ed25519 {
		b = func() []byte {
			b, err := sshcert.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
	}
	encoded := b()
	data := encoded[:len(encoded)-4] // without the empty signature string
	apply := func(f func([]byte) []byte) []byte {
		if f == nil {
			return data
		}
		return f(bytes.Clone(data))
	}
	sig, err := ca.Sign(rand.Reader, apply(signed))
	if err != nil {
		t.Fatal(err)
	}
	return cat(apply(listed), str(ssh.Marshal(sig)))
}

// certKey returns a certificate of key, signed by ca, that signs with
// key. signed and listed are as for certBlob.
func certKey(t testing.TB, key *testKey, ca ssh.Signer, signed, listed func([]byte) []byte) *testKey {
	t.Helper()
	c := certTemplate(key.PublicKey())
	var blob []byte
	if key.typ == ssh.InsecureKeyAlgoDSA {
		// Certificate.Marshal cannot encode a DSA certificate, so the
		// certificate is built for an ed25519-typed key holding the DSA
		// key's fields, and renamed before it is signed.
		c.Key = rawKey{ssh.KeyAlgoED25519, key.blob}
		rename := func(b []byte) []byte {
			return bytes.Replace(b, str([]byte(ssh.CertAlgoED25519v01)), str([]byte(ssh.InsecureCertAlgoDSAv01)), 1)
		}
		blob = certBlob(t, c, ca, rename, rename)
	} else {
		blob = certBlob(t, c, ca, signed, listed)
	}
	typ, _, _ := cutString(blob)
	return &testKey{typ: typ, blob: blob, sign: key.sign}
}

// cutString returns the first string of b.
func cutString(b []byte) (string, []byte, bool) {
	if len(b) < 4 || int(binary.BigEndian.Uint32(b)) > len(b)-4 {
		return "", nil, false
	}
	n := 4 + int(binary.BigEndian.Uint32(b))
	return string(b[4:n]), b[n:], true
}

// replaceOnce returns a patch replacing the only occurrence of old by new.
func replaceOnce(t testing.TB, old, new []byte) func([]byte) []byte {
	return func(b []byte) []byte {
		if bytes.Count(b, old) != 1 {
			t.Fatalf("want one occurrence of %x", old)
		}
		return bytes.Replace(b, old, new, 1)
	}
}

// signatureBlob returns the SSHSIG wire encoding of a signature of message
// by key, with SHA-512 and namespace.
func signatureBlob(key *testKey, namespace string, message []byte) []byte {
	h := sha512.Sum512(message)
	sd := signedData{Namespace: namespace, HashAlgorithm: HashSHA512.String(), Hash: string(h[:])}
	return blob{
		Version:       sigVersion,
		PublicKey:     string(key.blob),
		Namespace:     namespace,
		HashAlgorithm: HashSHA512.String(),
		Signature:     string(ssh.Marshal(key.sign(sd.Marshal()))),
	}.Marshal()
}
