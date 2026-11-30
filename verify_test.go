package sshsig_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig"
)

func TestVerify(t *testing.T) {
	t.Run("different namespace", func(t *testing.T) {
		cPub, _, err := ed25519.GenerateKey(rand.Reader)
		assert.NoError(t, err)

		pub, err := ssh.NewPublicKey(cPub)
		assert.NoError(t, err)

		namespaceA := "foo"
		namespaceB := "bar"

		err = sshsig.Verify(nil, &sshsig.Signature{
			Version:       1,
			PublicKey:     pub,
			Namespace:     namespaceA,
			HashAlgorithm: sshsig.HashSHA256,
			Signature:     &ssh.Signature{},
		}, pub, sshsig.HashSHA256, namespaceB)
		assert.ErrorIs(t, err, sshsig.ErrNamespaceMismatch)
	})

	t.Run("unsupported hash algorithm", func(t *testing.T) {
		cPub, _, err := ed25519.GenerateKey(rand.Reader)
		assert.NoError(t, err)

		pub, err := ssh.NewPublicKey(cPub)
		assert.NoError(t, err)

		err = sshsig.Verify(nil, &sshsig.Signature{
			Version:       1,
			PublicKey:     pub,
			HashAlgorithm: sshsig.HashSHA256,
			Signature:     &ssh.Signature{},
		}, pub, "unsupported", "")
		assert.ErrorIs(t, err, sshsig.ErrUnsupportedHashAlgorithm)
	})

	t.Run("message read error", func(t *testing.T) {
		cPub, _, err := ed25519.GenerateKey(rand.Reader)
		assert.NoError(t, err)

		pub, err := ssh.NewPublicKey(cPub)
		assert.NoError(t, err)

		mockErr := errors.New("read error")
		err = sshsig.Verify(iotest.ErrReader(mockErr), &sshsig.Signature{
			Version:       1,
			PublicKey:     pub,
			HashAlgorithm: sshsig.HashSHA256,
			Signature:     &ssh.Signature{Format: ssh.KeyAlgoED25519},
		}, pub, sshsig.HashSHA256, "")
		assert.ErrorIs(t, err, mockErr)
	})

	t.Run("nil input", func(t *testing.T) {
		cPub, _, err := ed25519.GenerateKey(rand.Reader)
		assert.NoError(t, err)

		pub, err := ssh.NewPublicKey(cPub)
		assert.NoError(t, err)

		valid := sshsig.Signature{
			Version:       1,
			PublicKey:     pub,
			HashAlgorithm: sshsig.HashSHA256,
			Signature:     &ssh.Signature{},
		}

		noPub := valid
		noPub.PublicKey = nil
		noSig := valid
		noSig.Signature = nil

		tests := []struct {
			name    string
			sig     *sshsig.Signature
			pub     ssh.PublicKey
			wantErr error
		}{
			{"nil signature", nil, pub, sshsig.ErrMalformedSignature},
			{"nil signature public key", &noPub, pub, sshsig.ErrMalformedSignature},
			{"nil signature data", &noSig, pub, sshsig.ErrMalformedSignature},
			{"nil public key", &valid, nil, sshsig.ErrPublicKeyMismatch},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				var err error
				assert.NotPanics(t, func() {
					err = sshsig.Verify(bytes.NewReader(nil), tt.sig, tt.pub, sshsig.HashSHA256, "")
				})
				assert.ErrorIs(t, err, tt.wantErr)
			})
		}
	})

	t.Run("unsupported version", func(t *testing.T) {
		cPub, _, err := ed25519.GenerateKey(rand.Reader)
		assert.NoError(t, err)

		pub, err := ssh.NewPublicKey(cPub)
		assert.NoError(t, err)

		err = sshsig.Verify(bytes.NewReader(nil), &sshsig.Signature{
			Version:       2,
			PublicKey:     pub,
			HashAlgorithm: sshsig.HashSHA256,
			Signature:     &ssh.Signature{},
		}, pub, sshsig.HashSHA256, "")
		assert.ErrorIs(t, err, sshsig.ErrUnsupportedSignatureVersion)
	})

	t.Run("different hash algorithm", func(t *testing.T) {
		cPub, _, err := ed25519.GenerateKey(rand.Reader)
		assert.NoError(t, err)

		pub, err := ssh.NewPublicKey(cPub)
		assert.NoError(t, err)

		err = sshsig.Verify(bytes.NewReader(nil), &sshsig.Signature{
			Version:       1,
			PublicKey:     pub,
			HashAlgorithm: sshsig.HashSHA512,
			Signature:     &ssh.Signature{},
		}, pub, sshsig.HashSHA256, "")
		assert.ErrorIs(t, err, sshsig.ErrHashAlgorithmMismatch)
	})

	t.Run("rewritten hash algorithm", func(t *testing.T) {
		_, cSigner, err := ed25519.GenerateKey(rand.Reader)
		assert.NoError(t, err)

		signer, err := ssh.NewSignerFromKey(cSigner)
		assert.NoError(t, err)

		message := []byte("message")
		sig, err := sshsig.Sign(bytes.NewReader(message), signer, sshsig.HashSHA512, "file")
		assert.NoError(t, err)

		// Rewrite the hash_algorithm field of the blob, leaving the
		// signature over the SHA-512 hash in place.
		sig.HashAlgorithm = sshsig.HashSHA256
		tampered, err := sshsig.ParseSignature(sig.Marshal())
		assert.NoError(t, err)

		err = sshsig.Verify(bytes.NewReader(message), tampered, signer.PublicKey(), sshsig.HashSHA512, "file")
		assert.ErrorIs(t, err, sshsig.ErrHashAlgorithmMismatch)
	})
}
