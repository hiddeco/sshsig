// Certificates from RSA CAs under 1024 bits are test input; the test
// binary must be able to create them.
//go:debug rsa1024min=0

package krl

import (
	"bytes"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // DSA keys are test input that must be refused.
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/composite"
	"github.com/hiddeco/sshsig/internal/sshcert"
)

// Keys and certificates for key-list inputs that ssh-keygen refuses or
// treats specially. None of them signs anything a test verifies.

// dsaAlgo is the ssh-dss key and signature algorithm, which
// golang.org/x/crypto/ssh no longer parses, signs or verifies.
const dsaAlgo = "ssh-dss"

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

// testDSA returns a DSA signer, generated once per test binary.
func testDSA(t testing.TB) ssh.Signer {
	t.Helper()
	k, err := dsaKey()
	if err != nil {
		t.Fatal(err)
	}
	return dsaSigner{k}
}

// dsaSigner signs as ssh-dss: a SHA-1 digest, with r and s as 20 bytes
// each.
type dsaSigner struct{ k *dsa.PrivateKey }

func (s dsaSigner) PublicKey() ssh.PublicKey {
	p := s.k.PublicKey
	return rawKey{dsaAlgo, cat(str([]byte(dsaAlgo)), mpint(p.P), mpint(p.Q), mpint(p.G), mpint(p.Y))}
}

func (s dsaSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	h := sha1.Sum(data)
	r, ss, err := dsa.Sign(rand, s.k, h[:])
	if err != nil {
		return nil, err
	}
	blob := make([]byte, 40)
	r.FillBytes(blob[:20])
	ss.FillBytes(blob[20:])
	return &ssh.Signature{Format: dsaAlgo, Blob: blob}, nil
}

// dsaCertLine returns the key-list line of a certificate of a DSA key,
// signed by ca. Certificate.Marshal cannot encode a DSA certificate, so
// the certificate is built for an ed25519-typed key holding the DSA key's
// fields, and renamed before it is signed.
func dsaCertLine(t testing.TB, ca ssh.Signer) string {
	t.Helper()
	const certAlgo = "ssh-dss-cert-v01@openssh.com"
	c := certTemplate(rawKey{ssh.KeyAlgoED25519, testDSA(t).PublicKey().Marshal()})
	rename := replaceOnce(t, str([]byte(ssh.CertAlgoED25519v01)), str([]byte(certAlgo)))
	return keyLine(certAlgo, signedCertBlob(t, c, ca, rename))
}

// testSigner returns a fresh ed25519 signer.
func testSigner(t testing.TB) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// e65537 is the RSA exponent 65537 as a minimal mpint.
var e65537 = []byte{0x01, 0x00, 0x01}

// testRSA returns a fresh RSA signer of bits bits that signs with algo.
func testRSA(t testing.TB, bits int, algo string) ssh.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return algoSigner{s, k, algo}
}

// algoSigner signs with algo. The Sign method of a signer from
// [ssh.NewSignerWithAlgorithms] ignores its algorithms, and signs with
// "ssh-rsa" for an RSA key. algoSigner makes an "ssh-rsa" signature with
// [rsa], as [ssh] makes none in FIPS 140-3 mode. It is not an
// [ssh.AlgorithmSigner], so that [ssh.Certificate.SignCert] signs with
// algo too.
type algoSigner struct {
	ssh.Signer
	k    *rsa.PrivateKey
	algo string
}

func (s algoSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	if s.algo != ssh.KeyAlgoRSA {
		return s.Signer.(ssh.AlgorithmSigner).SignWithAlgorithm(rand, data, s.algo)
	}
	h := sha1.Sum(data)
	sig, err := rsa.SignPKCS1v15(rand, s.k, crypto.SHA1, h[:])
	if err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: ssh.KeyAlgoRSA, Blob: sig}, nil
}

// rsaExpSigner is a 2048-bit RSA signer with any exponent, which
// golang.org/x/crypto/ssh refuses to make. It signs with rsa-sha2-512.
type rsaExpSigner struct{ k *rsa.PrivateKey }

// testRSAExp returns a fresh rsaExpSigner with exponent e.
func testRSAExp(t testing.TB, e int) ssh.Signer {
	t.Helper()
	E, one := big.NewInt(int64(e)), big.NewInt(1)
	prime := func() *big.Int {
		for {
			p, err := rand.Prime(rand.Reader, 1024)
			if err != nil {
				t.Fatal(err)
			}
			if new(big.Int).GCD(nil, nil, E, new(big.Int).Sub(p, one)).Cmp(one) == 0 {
				return p
			}
		}
	}
	for {
		p, q := prime(), prime()
		n := new(big.Int).Mul(p, q)
		if p.Cmp(q) == 0 || n.BitLen() != 2048 {
			continue
		}
		phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
		k := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: e},
			D: new(big.Int).ModInverse(E, phi), Primes: []*big.Int{p, q}}
		k.Precompute()
		return rsaExpSigner{k}
	}
}

func (s rsaExpSigner) PublicKey() ssh.PublicKey {
	return rawKey{ssh.KeyAlgoRSA,
		cat(str([]byte(ssh.KeyAlgoRSA)), mpint(big.NewInt(int64(s.k.E))), mpint(s.k.N))}
}

func (s rsaExpSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	h := sha512.Sum512(data)
	sig, err := rsa.SignPKCS1v15(rand, s.k, crypto.SHA512, h[:])
	if err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: ssh.KeyAlgoRSASHA512, Blob: sig}, nil
}

// testCertSigner returns a signer whose public key is a certificate.
func testCertSigner(t testing.TB) ssh.Signer {
	t.Helper()
	s := testSigner(t)
	c := certTemplate(s.PublicKey())
	if err := c.SignCert(rand.Reader, testSigner(t)); err != nil {
		t.Fatal(err)
	}
	cs, err := ssh.NewCertSigner(c, s)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

// rsaBlobE is the wire blob of an RSA public key with a modulus of bits
// bits (not a product of two primes) and exponent e, encoded as given.
func rsaBlobE(bits int, e []byte) []byte {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Or(n, big.NewInt(12345))
	return cat(str([]byte("ssh-rsa")), str(e), mpint(n))
}

// rsaModulusBlob preserves the supplied signed mpint encoding of N.
func rsaModulusBlob(n []byte) []byte {
	return cat(str([]byte(ssh.KeyAlgoRSA)), str(e65537), str(n))
}

// -2^1023 has a 1024-bit magnitude, within the accepted CA size range.
var negativeRSABlob = rsaModulusBlob(cat([]byte{0x80}, make([]byte, 127)))

// rawKey is a public key with an arbitrary wire blob, for building
// certificates around keys x/crypto refuses to parse.
type rawKey struct {
	typ  string
	blob []byte
}

func (k rawKey) Type() string                      { return k.typ }
func (k rawKey) Marshal() []byte                   { return k.blob }
func (rawKey) Verify([]byte, *ssh.Signature) error { return errors.New("rawKey cannot verify") }
func newRawRSA(bits int, e []byte) ssh.PublicKey   { return rawKey{ssh.KeyAlgoRSA, rsaBlobE(bits, e)} }
func keyLine(typ string, blob []byte) string {
	return typ + " " + base64.StdEncoding.EncodeToString(blob)
}
func pubLine(k ssh.PublicKey) string { return keyLine(k.Type(), k.Marshal()) }

// certTemplate returns an unsigned user certificate for key.
func certTemplate(key ssh.PublicKey) *ssh.Certificate {
	return &ssh.Certificate{Key: key, Serial: 5, CertType: ssh.UserCert, KeyId: "listed",
		ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
}

// signedCertBlob signs c with ca and returns its blob. patch, if not nil,
// changes the signed bytes before they are signed, to build encodings that
// Certificate.Marshal does not produce.
func signedCertBlob(t testing.TB, c *ssh.Certificate, ca ssh.Signer, patch func([]byte) []byte) []byte {
	t.Helper()
	return certBlob(t, c, ca, patch, patch)
}

// relistedCertBlob signs the canonical encoding of c with ca, then
// returns a blob whose signed part is changed by patch: the listed
// encoding is not the one the CA signed.
func relistedCertBlob(t testing.TB, c *ssh.Certificate, ca ssh.Signer, patch func([]byte) []byte) []byte {
	t.Helper()
	return certBlob(t, c, ca, nil, patch)
}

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

// replaceOnce returns a patch replacing the only occurrence of old by new.
func replaceOnce(t testing.TB, old, new []byte) func([]byte) []byte {
	return func(b []byte) []byte {
		if bytes.Count(b, old) != 1 {
			t.Fatalf("want one occurrence of %x", old)
		}
		return bytes.Replace(b, old, new, 1)
	}
}

// nonMinimalE re-encodes e = 65537 as the non-minimal mpint 00 01 00 01
// in the only RSA key string of a certificate body.
func nonMinimalE(t testing.TB) func([]byte) []byte {
	return replaceOnce(t, str(e65537), str([]byte{0, 1, 0, 1}))
}

// nonMinimalCAE re-encodes e = 65537 of the RSA CA key ca as the
// non-minimal mpint 00 01 00 01, adjusting the CA key string length.
func nonMinimalCAE(t testing.TB, ca ssh.PublicKey) func([]byte) []byte {
	blob := ca.Marshal()
	return replaceOnce(t, str(blob), str(bytes.Replace(blob, str(e65537), str([]byte{0, 1, 0, 1}), 1)))
}

// certLine returns the key-list line of c signed by ca.
func certLine(t testing.TB, c *ssh.Certificate, ca ssh.Signer) string {
	t.Helper()
	return keyLine(c.Type(), signedCertBlob(t, c, ca, nil))
}

// flip returns blob with the bit mask flipped in the byte at i, counted
// from the end if i is negative.
func flip(blob []byte, i int, mask byte) []byte {
	b := bytes.Clone(blob)
	if i < 0 {
		i += len(b)
	}
	b[i] ^= mask
	return b
}

// emptyWrappedExtension re-encodes the extension "permit-pty" with an
// empty value as a value holding an empty string, which ssh-keygen
// accepts and Certificate.Marshal never writes.
func emptyWrappedExtension(t testing.TB) func([]byte) []byte {
	return func(b []byte) []byte {
		old := cat(u32(18), str([]byte("permit-pty")), u32(0))
		if !bytes.Contains(b, old) {
			t.Fatal("permit-pty extension not found")
		}
		return bytes.Replace(b, old, cat(u32(22), str([]byte("permit-pty")), str(u32(0))), 1)
	}
}
