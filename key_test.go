package sshsig

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestUnsupportedKeyType(t *testing.T) {
	testNamespace := "file"

	// golang.org/x/crypto/ssh no longer supports DSA, so the key is made
	// by hand in its wire format. Its values do not matter, as it is
	// rejected on its type.
	dsaKey := ssh.Marshal(struct {
		Name       string
		P, Q, G, Y *big.Int
	}{ssh.InsecureKeyAlgoDSA, big.NewInt(23), big.NewInt(11), big.NewInt(4), big.NewInt(8)})
	dsaSig := &ssh.Signature{Format: ssh.InsecureKeyAlgoDSA, Blob: make([]byte, 40)}

	keys := []struct {
		name string
		pub  ssh.PublicKey
	}{
		{"dsa from agent", &agent.Key{Format: ssh.InsecureKeyAlgoDSA, Blob: dsaKey}},
		// A key that reports another type is rejected on its contents.
		{"dsa reporting another type", wireKey{ssh.KeyAlgoED25519, dsaKey}},
	}
	for _, k := range keys {
		t.Run(k.name, func(t *testing.T) {
			sig := &Signature{
				Version:       sigVersion,
				PublicKey:     k.pub,
				Namespace:     testNamespace,
				HashAlgorithm: HashSHA512,
				Signature:     dsaSig,
			}

			t.Run("Sign", func(t *testing.T) {
				got, err := Sign(unreadable{t}, keySigner{t, k.pub}, HashSHA512, testNamespace)
				assert.ErrorIs(t, err, ErrUnsupportedKeyType)
				assert.Nil(t, got)
			})

			t.Run("ParseSignature", func(t *testing.T) {
				got, err := ParseSignature(sig.Marshal())
				assert.ErrorIs(t, err, ErrUnsupportedKeyType)
				assert.NotErrorIs(t, err, ErrMalformedSignature)
				assert.Nil(t, got)
			})

			t.Run("Verify", func(t *testing.T) {
				err := Verify(unreadable{t}, sig, k.pub, HashSHA512, testNamespace)
				assert.ErrorIs(t, err, ErrUnsupportedKeyType)
				assert.NotErrorIs(t, err, ErrMalformedSignature)
			})
		})
	}
}

// wireKey is a public key given in its wire format, which must not be used
// to verify.
type wireKey struct {
	typ  string
	blob []byte
}

func (k wireKey) Type() string {
	return k.typ
}

func (k wireKey) Marshal() []byte {
	return k.blob
}

func (k wireKey) Verify([]byte, *ssh.Signature) error {
	panic("unexpected call to Verify")
}

// errRefused, as the expected error of a keyTypeCase, accepts any error.
// golang.org/x/crypto/ssh does not parse DSA keys, and parses ML-DSA keys
// only on Go 1.27 or later, so a certificate from such a CA does not
// parse (ErrMalformedSignature), or is refused as ErrUnsupportedKeyType.
var errRefused = errors.New("any error")

type keyTypeCase struct {
	name string
	key  func(t testing.TB) *testKey
	// err is nil if the signature verifies, or the error it is refused
	// with.
	err error
}

// keyTypeCases are signing keys of the types and sizes ssh-keygen
// accepts or refuses, with the result of Verify.
func keyTypeCases() []keyTypeCase {
	ed := func(t testing.TB) *testKey { return newEd25519Key(t) }
	rsa := func(bits int, e *big.Int, algo string) func(t testing.TB) *testKey {
		return func(t testing.TB) *testKey { return newRSAKey(t, bits, e, algo, nil) }
	}
	ecdsa := func(bits int) func(t testing.TB) *testKey {
		return func(t testing.TB) *testKey { return newECDSAKey(t, bits) }
	}
	sk := func(algo string, flags byte) func(t testing.TB) *testKey {
		return func(t testing.TB) *testKey { return newSKKey(t, algo, flags) }
	}
	mldsa := func(algo string) func(t testing.TB) *testKey {
		return func(t testing.TB) *testKey { return newMLDSAKey(t, algo) }
	}
	dsa := func(t testing.TB) *testKey { return newDSAKey(t) }
	// cert returns a certificate of key from ca.
	cert := func(key, ca func(t testing.TB) *testKey) func(t testing.TB) *testKey {
		return func(t testing.TB) *testKey { return certKey(t, key(t), ca(t), nil, nil) }
	}
	rsa2048 := rsa(2048, e65537, ssh.KeyAlgoRSASHA512)
	// Verify and ssh-keygen refuse a 16385-bit key on its size, before
	// any signature check, so a random modulus does; generating a real
	// key took longer than the rest of the package's unit tests.
	rsa16385 := func(t testing.TB) *testKey { return newOversizedRSAKey(t, 16385) }
	negRSA := func(t testing.TB) *testKey { return newNegativeRSAKey(t, 2048) }
	// zeroRSA has a modulus of zero, a key of 0 bits, and cannot sign: its
	// signature is 256 zero bytes.
	zeroRSA := func(testing.TB) *testKey {
		return &testKey{typ: ssh.KeyAlgoRSA, blob: cat(str([]byte(ssh.KeyAlgoRSA)), mpint(e65537), str(nil)),
			sign: func([]byte) *ssh.Signature {
				return &ssh.Signature{Format: ssh.KeyAlgoRSASHA512, Blob: make([]byte, 256)}
			}}
	}

	return []keyTypeCase{
		{"ed25519", ed, nil},
		{"ecdsa P-256", ecdsa(256), nil},
		{"ecdsa P-384", ecdsa(384), nil},
		{"ecdsa P-521", ecdsa(521), nil},
		{"rsa 1024 bits", rsa(1024, e65537, ssh.KeyAlgoRSASHA512), nil},
		{"rsa 2048 bits, rsa-sha2-256", rsa(2048, e65537, ssh.KeyAlgoRSASHA256), nil},
		{"rsa 2048 bits, rsa-sha2-512", rsa2048, nil},
		{"rsa 16384 bits", rsa(16384, e65537, ssh.KeyAlgoRSASHA512), nil},
		{"rsa 1023 bits", rsa(1023, e65537, ssh.KeyAlgoRSASHA512), ErrUnsupportedKeyType},
		{"rsa 16385 bits", rsa16385, ErrMalformedSignature},
		{"rsa 2048 bits, ssh-rsa", rsa(2048, e65537, ssh.KeyAlgoRSA), ErrUnsupportedSignatureFormat},
		{"rsa exponent 2^25+1", rsa(2048, exp2Plus1(25), ssh.KeyAlgoRSASHA512), ErrMalformedSignature},
		{"rsa exponent 2^33+1", rsa(2048, exp2Plus1(33), ssh.KeyAlgoRSASHA512), ErrMalformedSignature},
		{"rsa exponent 1", rsa(2048, big.NewInt(1), ssh.KeyAlgoRSASHA512), ErrMalformedSignature},
		{"rsa negative modulus", negRSA, ErrMalformedSignature},
		{"rsa zero modulus", zeroRSA, ErrUnsupportedKeyType},
		{"sk-ed25519, flags 1", sk(ssh.KeyAlgoSKED25519, 1), nil},
		{"sk-ed25519, flags 5", sk(ssh.KeyAlgoSKED25519, 5), nil},
		{"sk-ed25519, flags 0", sk(ssh.KeyAlgoSKED25519, 0), ErrSignatureMismatch},
		{"sk-ed25519, flags 4", sk(ssh.KeyAlgoSKED25519, 4), ErrSignatureMismatch},
		{"sk-ecdsa, flags 1", sk(ssh.KeyAlgoSKECDSA256, 1), nil},
		{"sk-ecdsa, flags 0", sk(ssh.KeyAlgoSKECDSA256, 0), ErrSignatureMismatch},
		{"dsa", dsa, ErrUnsupportedKeyType},
		{"ml-dsa-44", mldsa(ssh.KeyAlgoMLDSA44), ErrUnsupportedKeyType},
		{"ml-dsa-65", mldsa(ssh.KeyAlgoMLDSA65), ErrUnsupportedKeyType},
		{"ml-dsa-87", mldsa(ssh.KeyAlgoMLDSA87), ErrUnsupportedKeyType},

		{"ed25519 certificate", cert(ed, ed), nil},
		{"ecdsa P-256 certificate", cert(ecdsa(256), ed), nil},
		{"ecdsa P-384 certificate", cert(ecdsa(384), ed), nil},
		{"ecdsa P-521 certificate", cert(ecdsa(521), ed), nil},
		{"rsa 1024 bits certificate", cert(rsa(1024, e65537, ssh.KeyAlgoRSASHA512), ed), nil},
		{"rsa 2048 bits certificate", cert(rsa2048, ed), nil},
		{"rsa 16384 bits certificate", cert(rsa(16384, e65537, ssh.KeyAlgoRSASHA512), ed), nil},
		{
			name: "rsa 1023 bits certificate",
			key:  cert(rsa(1023, e65537, ssh.KeyAlgoRSASHA512), ed),
			err:  ErrUnsupportedKeyType,
		},
		{"rsa 16385 bits certificate", cert(rsa16385, ed), ErrMalformedSignature},
		{
			name: "rsa exponent 2^25+1 certificate",
			key:  cert(rsa(2048, exp2Plus1(25), ssh.KeyAlgoRSASHA512), ed),
			err:  ErrMalformedSignature,
		},
		{
			name: "rsa exponent 2^33+1 certificate",
			key:  cert(rsa(2048, exp2Plus1(33), ssh.KeyAlgoRSASHA512), ed),
			err:  ErrMalformedSignature,
		},
		{"sk-ed25519 certificate, flags 1", cert(sk(ssh.KeyAlgoSKED25519, 1), ed), nil},
		{"sk-ed25519 certificate, flags 0", cert(sk(ssh.KeyAlgoSKED25519, 0), ed), ErrSignatureMismatch},
		{"sk-ecdsa certificate, flags 1", cert(sk(ssh.KeyAlgoSKECDSA256, 1), ed), nil},
		{"sk-ecdsa certificate, flags 0", cert(sk(ssh.KeyAlgoSKECDSA256, 0), ed), ErrSignatureMismatch},
		{"dsa certificate", cert(dsa, ed), ErrUnsupportedKeyType},
		{"ml-dsa-44 certificate", cert(mldsa(ssh.KeyAlgoMLDSA44), ed), ErrUnsupportedKeyType},
		{"ml-dsa-65 certificate", cert(mldsa(ssh.KeyAlgoMLDSA65), ed), ErrUnsupportedKeyType},
		{"ml-dsa-87 certificate", cert(mldsa(ssh.KeyAlgoMLDSA87), ed), ErrUnsupportedKeyType},

		{"certificate from ecdsa P-256 CA", cert(ed, ecdsa(256)), nil},
		{"certificate from ecdsa P-384 CA", cert(ed, ecdsa(384)), nil},
		{"certificate from ecdsa P-521 CA", cert(ed, ecdsa(521)), nil},
		{"certificate from rsa 1024 bits CA", cert(ed, rsa(1024, e65537, ssh.KeyAlgoRSASHA512)), nil},
		{
			name: "certificate from rsa 2048 bits CA, rsa-sha2-256",
			key:  cert(ed, rsa(2048, e65537, ssh.KeyAlgoRSASHA256)),
			err:  nil,
		},
		{
			name: "certificate from rsa 2048 bits CA, ssh-rsa",
			key:  cert(ed, rsa(2048, e65537, ssh.KeyAlgoRSA)),
			err:  inFIPSMode(ErrUnsupportedSignatureFormat),
		},
		{"certificate from rsa 16384 bits CA", cert(ed, rsa(16384, e65537, ssh.KeyAlgoRSASHA512)), nil},
		{
			name: "certificate from rsa 1023 bits CA",
			key:  cert(ed, rsa(1023, e65537, ssh.KeyAlgoRSASHA512)),
			err:  ErrUnsupportedKeyType,
		},
		{"certificate from rsa 16385 bits CA", cert(ed, rsa16385), ErrMalformedSignature},
		{
			name: "certificate from rsa exponent 2^25+1 CA",
			key:  cert(ed, rsa(2048, exp2Plus1(25), ssh.KeyAlgoRSASHA512)),
			err:  ErrMalformedSignature,
		},
		{"certificate from dsa CA", cert(ed, dsa), errRefused},
		{"certificate from rsa CA with negative modulus", cert(ed, negRSA), ErrMalformedSignature},
		{"certificate from ml-dsa-44 CA", cert(ed, mldsa(ssh.KeyAlgoMLDSA44)), errRefused},
		{"certificate from sk-ed25519 CA, flags 1", cert(ed, sk(ssh.KeyAlgoSKED25519, 1)), nil},
		{"certificate from sk-ecdsa CA, flags 1", cert(ed, sk(ssh.KeyAlgoSKECDSA256, 1)), nil},
		// x/crypto requires the user-presence flag in a security key
		// signature, also from a CA.
		{
			name: "certificate from sk-ed25519 CA, flags 0",
			key:  cert(ed, sk(ssh.KeyAlgoSKED25519, 0)),
			err:  ErrInvalidCertificate,
		},
		{
			name: "certificate from sk-ecdsa CA, flags 0",
			key:  cert(ed, sk(ssh.KeyAlgoSKECDSA256, 0)),
			err:  ErrInvalidCertificate,
		},
	}
}

// exp2Plus1 returns 2^n + 1.
func exp2Plus1(n uint) *big.Int {
	return new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), n), big.NewInt(1))
}

// verifyBlob parses the signature b and verifies it as a signature of
// message with its own key, the way ssh-keygen -Y check-novalidate does.
func verifyBlob(b []byte, namespace string, message []byte) error {
	sig, err := ParseSignature(b)
	if err != nil {
		return err
	}
	return Verify(bytes.NewReader(message), sig, sig.PublicKey, sig.HashAlgorithm, namespace)
}

// assertVerdict asserts that err is nil if want is, and otherwise that it
// is want, or any error if want is errRefused.
func assertVerdict(t *testing.T, err, want error) {
	t.Helper()
	switch want {
	case nil:
		assert.NoError(t, err)
	case errRefused:
		assert.Error(t, err)
	default:
		assert.ErrorIs(t, err, want)
	}
}

func TestKeyTypes(t *testing.T) {
	message := []byte("hi\n")
	for _, c := range keyTypeCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			key := c.key(t)
			assertVerdict(t, verifyBlob(signatureBlob(key, "file", message), "file", message), c.err)
			if c.err != ErrUnsupportedKeyType && c.err != ErrMalformedSignature {
				return
			}

			// Refused for the key also when the Signature is built by
			// hand, and for signing; on its type also when x/crypto would
			// not parse it.
			sig := &Signature{Version: sigVersion, PublicKey: key.PublicKey(), Namespace: "file",
				HashAlgorithm: HashSHA512, Signature: key.sign(nil)}
			other := ErrMalformedSignature
			if c.err == ErrMalformedSignature {
				other = ErrUnsupportedKeyType
			}
			err := Verify(unreadable{t}, sig, sig.PublicKey, HashSHA512, "file")
			assert.ErrorIs(t, err, c.err)
			assert.NotErrorIs(t, err, other)
			got, err := Sign(unreadable{t}, key, HashSHA512, "file")
			assert.ErrorIs(t, err, c.err)
			assert.NotErrorIs(t, err, other)
			assert.Nil(t, got)
		})
	}
}
