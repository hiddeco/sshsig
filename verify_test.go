package sshsig_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig"
)

func TestVerify(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	message := []byte("message")
	valid, err := sshsig.Sign(bytes.NewReader(message), signer, sshsig.HashSHA512, "file")
	require.NoError(t, err)
	err = sshsig.Verify(bytes.NewReader(message), valid, signer.PublicKey(), sshsig.HashSHA512, "file")
	require.NoError(t, err, "the unchanged signature verifies")

	// args are the arguments of Verify, other than the namespace.
	type args struct {
		m   io.Reader
		sig *sshsig.Signature
		pub ssh.PublicKey
		h   sshsig.HashAlgorithm
	}
	errRead := errors.New("read error")
	tests := []struct {
		name   string
		mutate func(t *testing.T, a *args)
		err    error
	}{
		{
			name:   "nil signature",
			mutate: func(_ *testing.T, a *args) { a.sig = nil },
			err:    sshsig.ErrMalformedSignature,
		},
		{
			name:   "nil signature public key",
			mutate: func(_ *testing.T, a *args) { a.sig.PublicKey = nil },
			err:    sshsig.ErrMalformedSignature,
		},
		{
			name:   "nil signature data",
			mutate: func(_ *testing.T, a *args) { a.sig.Signature = nil },
			err:    sshsig.ErrMalformedSignature,
		},
		{
			name:   "nil public key",
			mutate: func(_ *testing.T, a *args) { a.pub = nil },
			err:    sshsig.ErrPublicKeyMismatch,
		},
		{
			name:   "unsupported version",
			mutate: func(_ *testing.T, a *args) { a.sig.Version = 2 },
			err:    sshsig.ErrUnsupportedSignatureVersion,
		},
		{
			name:   "unsupported hash algorithm",
			mutate: func(_ *testing.T, a *args) { a.h = "unsupported" },
			err:    sshsig.ErrUnsupportedHashAlgorithm,
		},
		{
			name:   "message read error",
			mutate: func(_ *testing.T, a *args) { a.m = iotest.ErrReader(errRead) },
			err:    errRead,
		},
		{
			// The hash_algorithm field of the blob is rewritten, leaving
			// the signature over the SHA-512 hash in place.
			name: "rewritten hash algorithm",
			mutate: func(t *testing.T, a *args) {
				a.sig.HashAlgorithm = sshsig.HashSHA256
				var err error
				a.sig, err = sshsig.ParseSignature(a.sig.Marshal())
				require.NoError(t, err)
			},
			err: sshsig.ErrHashAlgorithmMismatch,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sig := *valid
			a := args{bytes.NewReader(message), &sig, signer.PublicKey(), sshsig.HashSHA512}
			tt.mutate(t, &a)
			assert.ErrorIs(t, sshsig.Verify(a.m, a.sig, a.pub, a.h, "file"), tt.err)
		})
	}
}
