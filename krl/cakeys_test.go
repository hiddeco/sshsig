package krl

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"math/big"
	"testing"

	"golang.org/x/crypto/ssh"
)

// CA keys and signatures that ssh-keygen cannot create: security keys
// without hardware, ECDSA signatures in non-minimal encodings, and ML-DSA
// keys, which ssh-keygen 10.3 does not support.

// caSigner signs as an ECDSA P-256 key or a security key of either type
// would, for CA keys ssh-keygen cannot create without hardware and for
// signature encodings golang.org/x/crypto/ssh does not write.
type caSigner struct {
	algo string // ssh.KeyAlgoECDSA256, ssh.KeyAlgoSKECDSA256 or ssh.KeyAlgoSKED25519
	ec   *ecdsa.PrivateKey
	ed   ed25519.PrivateKey
	pub  ssh.PublicKey

	// flags and counter are the authenticator data of a security key
	// signature, and extra is appended to them.
	flags   byte
	counter uint32
	extra   []byte
	// rPad is the number of zero bytes added in front of the minimal
	// mpint encoding of an ECDSA r.
	rPad int
}

// skApplication is the application string of every security key here.
const skApplication = "ssh:"

// newCASigner returns a signer for a fresh key of type algo, setting the
// user-presence flag for a security key.
func newCASigner(t testing.TB, algo string) *caSigner {
	t.Helper()
	s := &caSigner{algo: algo}
	var blob []byte
	switch algo {
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoSKECDSA256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s.ec = k
		point, err := k.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		blob = cat(str([]byte(algo)), str([]byte("nistp256")), str(point))
	case ssh.KeyAlgoSKED25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s.ed = priv
		blob = cat(str([]byte(algo)), str(pub))
	default:
		t.Fatalf("caSigner: unsupported algorithm %q", algo)
	}
	if algo != ssh.KeyAlgoECDSA256 {
		blob = cat(blob, str([]byte(skApplication)))
		s.flags = 0x01
	}
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	s.pub = pub
	return s
}

func (s *caSigner) PublicKey() ssh.PublicKey { return s.pub }

func (s *caSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	signed := data
	if s.algo != ssh.KeyAlgoECDSA256 {
		app, msg := sha256.Sum256([]byte(skApplication)), sha256.Sum256(data)
		signed = cat(app[:], []byte{s.flags}, u32(s.counter), msg[:])
	}
	sig := &ssh.Signature{Format: s.algo}
	if s.ed != nil {
		sig.Blob = ed25519.Sign(s.ed, signed)
	} else {
		h := sha256.Sum256(signed)
		r, ss, err := ecdsa.Sign(rand, s.ec, h[:])
		if err != nil {
			return nil, err
		}
		sig.Blob = cat(paddedMpint(r, s.rPad), mpint(ss))
	}
	if s.algo != ssh.KeyAlgoECDSA256 {
		sig.Rest = cat([]byte{s.flags}, u32(s.counter), s.extra)
	}
	return sig, nil
}

// paddedMpint is the mpint encoding of n with pad zero bytes in front of
// its minimal encoding.
func paddedMpint(n *big.Int, pad int) []byte {
	m := mpint(n)
	return str(cat(make([]byte, pad), m[4:]))
}

// skCert returns a user certificate for key with serial 5 and key ID
// "alice-cert", signed by ca.
func skCert(t testing.TB, key ssh.PublicKey, ca ssh.Signer) *ssh.Certificate {
	t.Helper()
	c := &ssh.Certificate{Key: key, Serial: 5, CertType: ssh.UserCert, KeyId: "alice-cert",
		ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return c
}

// mldsa44Size is the public key size of ML-DSA-44. ssh-keygen 10.3 has
// no ML-DSA keys, so blobs are built here. The parsers refuse ML-DSA by
// type name, which keyalgo.TestAllowed checks for every parameter set,
// so one set is enough here.
const mldsa44Size = 1312

// mldsaBlob is the wire blob of an ML-DSA-44 public key, typed algo,
// with random key bytes.
func mldsaBlob(t testing.TB, algo string) []byte {
	t.Helper()
	key := make([]byte, mldsa44Size)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return cat(str([]byte(algo)), str(key))
}
