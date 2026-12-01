package sshsig_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig"
)

func TestSign(t *testing.T) {
	t.Run("empty namespace", func(t *testing.T) {
		got, err := sshsig.Sign(nil, nil, sshsig.HashSHA256, "")
		assert.ErrorIs(t, err, sshsig.ErrMissingNamespace)
		assert.Nil(t, got)
	})

	t.Run("namespace with NUL byte", func(t *testing.T) {
		for _, ns := range []string{"file\x00other", "\x00file", "file\x00", "\x00"} {
			got, err := sshsig.Sign(nil, nil, sshsig.HashSHA256, ns)
			assert.ErrorIs(t, err, sshsig.ErrInvalidNamespace, "%q", ns)
			assert.Nil(t, got, "%q", ns)
		}
	})

	t.Run("unsupported hash", func(t *testing.T) {
		got, err := sshsig.Sign(nil, nil, "invalid", "test")
		assert.ErrorIs(t, err, sshsig.ErrUnsupportedHashAlgorithm)
		assert.Nil(t, got)
	})

	t.Run("message read error", func(t *testing.T) {
		mockErr := errors.New("read error")
		_, pk, err := ed25519.GenerateKey(rand.Reader)
		assert.NoError(t, err)
		signer, err := ssh.NewSignerFromKey(pk)
		assert.NoError(t, err)

		got, err := sshsig.Sign(iotest.ErrReader(mockErr), signer, sshsig.HashSHA256, "test")
		assert.ErrorIs(t, err, mockErr)
		assert.Nil(t, got)
	})

	t.Run("RSA signer without algorithm support", func(t *testing.T) {
		pk, err := rsa.GenerateKey(rand.Reader, 2048)
		assert.NoError(t, err)
		signer, err := ssh.NewSignerFromKey(pk)
		assert.NoError(t, err)

		got, err := sshsig.Sign(bytes.NewReader([]byte("message")), plainSigner{signer}, sshsig.HashSHA512, "test")
		assert.ErrorContains(t, err, "does not support")
		assert.Nil(t, got)
	})

	t.Run("RSA certificate", func(t *testing.T) {
		testMessage := []byte("He's not the Messiah, he's a very naughty boy!")

		pk, err := rsa.GenerateKey(rand.Reader, 1024)
		assert.NoError(t, err)
		signer, err := ssh.NewSignerFromKey(pk)
		assert.NoError(t, err)
		_, caKey, err := ed25519.GenerateKey(rand.Reader)
		assert.NoError(t, err)
		ca, err := ssh.NewSignerFromKey(caKey)
		assert.NoError(t, err)
		certSigner := newCertSigner(t, signer, ca, "sshsig@example.com")

		sig, err := sshsig.Sign(bytes.NewReader(testMessage), certSigner, sshsig.HashSHA512, "file")
		assert.NoError(t, err)
		assert.Equal(t, ssh.KeyAlgoRSASHA512, sig.Signature.Format)

		got, err := sshsig.Unarmor(sshsig.Armor(sig))
		assert.NoError(t, err)
		assert.Equal(t, certSigner.PublicKey().Marshal(), got.PublicKey.Marshal())
		assert.NoError(t, sshsig.Verify(bytes.NewReader(testMessage), got, certSigner.PublicKey(), sshsig.HashSHA512, "file"))

		// A certificate signature only verifies against the certificate
		// itself, not against the certified key or the CA.
		assert.ErrorIs(t, sshsig.Verify(bytes.NewReader(testMessage), got, signer.PublicKey(), sshsig.HashSHA512, "file"), sshsig.ErrPublicKeyMismatch)
		assert.ErrorIs(t, sshsig.Verify(bytes.NewReader(testMessage), got, ca.PublicKey(), sshsig.HashSHA512, "file"), sshsig.ErrPublicKeyMismatch)
	})
}

// plainSigner hides any ssh.AlgorithmSigner implementation of the wrapped
// ssh.Signer.
type plainSigner struct {
	s ssh.Signer
}

func (p plainSigner) PublicKey() ssh.PublicKey {
	return p.s.PublicKey()
}

func (p plainSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return p.s.Sign(rand, data)
}

func TestSignVerify(t *testing.T) {
	var (
		testNamespace = "file"
		testMessage   = []byte(`The problem with most conspiracy theories is that they seem to believe that
for a group of people to behave in a way detrimental to the common good
requires intent.`)
	)

	keyTypes := []struct {
		name     string
		generate func() (crypto.PublicKey, crypto.Signer, error)
	}{
		{"ed25519", func() (crypto.PublicKey, crypto.Signer, error) {
			return ed25519.GenerateKey(rand.Reader)
		}},
		{"ecdsa-p256", func() (crypto.PublicKey, crypto.Signer, error) {
			pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, nil, err
			}
			return &pk.PublicKey, pk, nil
		}},
		{"ecdsa-p384", func() (crypto.PublicKey, crypto.Signer, error) {
			pk, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				return nil, nil, err
			}
			return &pk.PublicKey, pk, nil
		}},
		{"ecdsa-p521", func() (crypto.PublicKey, crypto.Signer, error) {
			pk, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
			if err != nil {
				return nil, nil, err
			}
			return &pk.PublicKey, pk, nil
		}},
		{"rsa-1024", func() (crypto.PublicKey, crypto.Signer, error) {
			pk, err := rsa.GenerateKey(rand.Reader, 1024)
			if err != nil {
				return nil, nil, err
			}
			return &pk.PublicKey, pk, nil
		}},
		{"rsa-2048", func() (crypto.PublicKey, crypto.Signer, error) {
			pk, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				return nil, nil, err
			}
			return &pk.PublicKey, pk, nil
		}},
		{"rsa-3072", func() (crypto.PublicKey, crypto.Signer, error) {
			pk, err := rsa.GenerateKey(rand.Reader, 3072)
			if err != nil {
				return nil, nil, err
			}
			return &pk.PublicKey, pk, nil
		}},
		// rsa-4096 and rsa-8192 are technically also possibilities, but take a long time to generate...
	}
	// Each key, and the other key of each type, is generated once and
	// shared by the hash algorithms: RSA keys are slow to generate.
	others := make([]func() (crypto.PublicKey, crypto.Signer, error), len(keyTypes))
	for i, key := range keyTypes {
		keyTypes[i].generate, others[i] = generateOnce(key.generate), generateOnce(key.generate)
	}

	for _, algo := range sshsig.SupportedHashAlgorithms() {
		for i, key := range keyTypes {
			t.Run(fmt.Sprintf("%s-%s", algo, key.name), func(t *testing.T) {
				// Make test go brrrr...
				t.Parallel()

				// Generate a key to sign with.
				cPub, cSigner, err := key.generate()
				assert.NoError(t, err)
				pub, err := ssh.NewPublicKey(cPub)
				assert.NoError(t, err)
				signer, err := ssh.NewSignerFromSigner(cSigner)
				assert.NoError(t, err)

				// Sign with the first key.
				sig, err := sshsig.Sign(bytes.NewReader(testMessage), signer, algo, testNamespace)
				assert.NoError(t, err)

				// Confirm the signature algorithm matches the hash for RSA.
				if pub.Type() == ssh.KeyAlgoRSA {
					want := ssh.KeyAlgoRSASHA512
					if algo == sshsig.HashSHA256 {
						want = ssh.KeyAlgoRSASHA256
					}
					assert.Equal(t, want, sig.Signature.Format)
				} else {
					assert.Equal(t, sig.Signature.Format, pub.Type())
				}

				// Round trip as much as possible.
				armored := sshsig.Armor(sig)
				assert.NotNil(t, armored)
				sigFromArmored, err := sshsig.Unarmor(armored)
				assert.NoError(t, err)

				// Verify the signature.
				assert.NoError(t, sshsig.Verify(bytes.NewReader(testMessage), sigFromArmored, pub, algo, testNamespace))

				// Verify against other message (should fail).
				err = sshsig.Verify(bytes.NewReader([]byte("faulty")), sig, pub, algo, testNamespace)
				assert.ErrorIs(t, err, sshsig.ErrSignatureMismatch)
				assert.NotErrorIs(t, err, sshsig.ErrPublicKeyMismatch)

				// Verify against other hash algorithm (should fail).
				assert.ErrorIs(t, sshsig.Verify(bytes.NewReader(testMessage), sig, pub, oppositeAlgorithm(algo), testNamespace), sshsig.ErrHashAlgorithmMismatch)

				// Generate a second key to verify (and fail) with.
				cOtherPub, _, err := others[i]()
				assert.NoError(t, err)
				otherPub, err := ssh.NewPublicKey(cOtherPub)
				assert.NoError(t, err)

				// Ensure the fingerprints are different.
				assert.False(t, ssh.FingerprintSHA256(pub) == ssh.FingerprintSHA256(otherPub))

				// Verify against other key (should fail).
				assert.ErrorIs(t, sshsig.Verify(bytes.NewReader(testMessage), sig, otherPub, algo, testNamespace), sshsig.ErrPublicKeyMismatch)

				// Verify against other namespace (should fail).
				otherNamespace := "faulty"
				assert.ErrorIs(t, sshsig.Verify(bytes.NewReader(testMessage), sig, pub, algo, otherNamespace), sshsig.ErrNamespaceMismatch)
			})
		}
	}
}

// generateOnce returns a function that calls generate once and returns
// its results every time.
func generateOnce(generate func() (crypto.PublicKey, crypto.Signer, error)) func() (crypto.PublicKey, crypto.Signer, error) {
	type key struct {
		pub    crypto.PublicKey
		signer crypto.Signer
	}
	once := sync.OnceValues(func() (key, error) {
		pub, signer, err := generate()
		return key{pub, signer}, err
	})
	return func() (crypto.PublicKey, crypto.Signer, error) {
		k, err := once()
		return k.pub, k.signer, err
	}
}

// newCertSigner returns a signer for a user certificate of the given signer's
// key, valid for the given principal and signed by the given CA.
func newCertSigner(t *testing.T, signer, ca ssh.Signer, principal string) ssh.Signer {
	t.Helper()

	cert := &ssh.Certificate{
		Key:             signer.PublicKey(),
		CertType:        ssh.UserCert,
		KeyId:           principal,
		ValidPrincipals: []string{principal},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	assert.NoError(t, cert.SignCert(rand.Reader, ca))

	certSigner, err := ssh.NewCertSigner(cert, signer)
	assert.NoError(t, err)
	return certSigner
}

func TestSignVerify_TrailingSignatureData(t *testing.T) {
	testMessage := []byte("Nobody expects the Spanish Inquisition!")

	keyTypes := []struct {
		name     string
		generate func() (crypto.Signer, error)
	}{
		{"ed25519", func() (crypto.Signer, error) {
			_, pk, err := ed25519.GenerateKey(rand.Reader)
			return pk, err
		}},
		{"ecdsa-p256", func() (crypto.Signer, error) {
			return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		}},
	}

	for _, key := range keyTypes {
		t.Run(key.name, func(t *testing.T) {
			cSigner, err := key.generate()
			assert.NoError(t, err)
			signer, err := ssh.NewSignerFromSigner(cSigner)
			assert.NoError(t, err)

			sig, err := sshsig.Sign(bytes.NewReader(testMessage), signer, sshsig.HashSHA512, "file")
			assert.NoError(t, err)
			assert.NoError(t, sshsig.Verify(bytes.NewReader(testMessage), sig, signer.PublicKey(), sshsig.HashSHA512, "file"))

			// Append junk to the signature field, which a key type without
			// trailing signature data must reject.
			sig.Signature.Rest = []byte("junk")

			got, err := sshsig.ParseSignature(sig.Marshal())
			assert.ErrorIs(t, err, sshsig.ErrMalformedSignature)
			assert.Nil(t, got)

			err = sshsig.Verify(bytes.NewReader(testMessage), sig, signer.PublicKey(), sshsig.HashSHA512, "file")
			assert.ErrorIs(t, err, sshsig.ErrMalformedSignature)
		})
	}
}

// oppositeAlgorithm returns the opposite hash algorithm.
func oppositeAlgorithm(algo sshsig.HashAlgorithm) sshsig.HashAlgorithm {
	switch algo {
	case sshsig.HashSHA256:
		return sshsig.HashSHA512
	case sshsig.HashSHA512:
		return sshsig.HashSHA256
	default:
		panic("unknown hash algorithm")
	}
}
