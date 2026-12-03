package sshcert

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func str(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) }

// extOld is the extension "permit-pty" with an empty value as
// Certificate.Marshal writes it; extNew holds the same value as an empty
// string inside the value string, which parses to the same certificate.
var (
	extOld = append(append(binary.BigEndian.AppendUint32(nil, 18), str([]byte("permit-pty"))...), 0, 0, 0, 0)
	extNew = append(append(binary.BigEndian.AppendUint32(nil, 22), str([]byte("permit-pty"))...), str(make([]byte, 4))...)
)

// certBlob returns the wire encoding of a user certificate with the
// extension "permit-pty". The CA signs the canonical encoding, or the one
// with extNew if signWrapped; the blob holds extNew if listWrapped.
func certBlob(t *testing.T, signWrapped, listWrapped bool) []byte {
	t.Helper()
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ca, err := ssh.NewSignerFromKey(caPriv)
	require.NoError(t, err)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	c := &ssh.Certificate{Key: key, Serial: 5, CertType: ssh.UserCert, KeyId: "alice",
		ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity,
		Nonce: make([]byte, 32), SignatureKey: ca.PublicKey(),
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}}}
	b := c.Marshal()
	canonical := b[:len(b)-4] // without the empty signature string
	require.True(t, bytes.Contains(canonical, extOld))
	wrapped := bytes.Replace(canonical, extOld, extNew, 1)
	signed, listed := canonical, canonical
	if signWrapped {
		signed = wrapped
	}
	if listWrapped {
		listed = wrapped
	}
	sig, err := ca.Sign(rand.Reader, signed)
	require.NoError(t, err)
	return append(bytes.Clone(listed), str(ssh.Marshal(sig))...)
}

// sshRSASignedBlob returns the wire encoding of a certificate from ca
// whose signature is labelled "ssh-rsa" but was made with another
// algorithm, so that it does not verify.
func sshRSASignedBlob(t *testing.T, ca crypto.Signer) []byte {
	t.Helper()
	signer, err := ssh.NewSignerFromSigner(ca)
	require.NoError(t, err)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	c := &ssh.Certificate{Key: key, CertType: ssh.UserCert, ValidPrincipals: []string{"alice"},
		ValidBefore: ssh.CertTimeInfinity}
	require.NoError(t, c.SignCert(rand.Reader, signer))
	b := c.Marshal()
	listed := b[:len(b)-len(str(ssh.Marshal(c.Signature)))]
	sig := *c.Signature
	sig.Format = ssh.KeyAlgoRSA
	return append(bytes.Clone(listed), str(ssh.Marshal(&sig))...)
}

func parse(t *testing.T, blob []byte) *ssh.Certificate {
	t.Helper()
	k, err := ssh.ParsePublicKey(blob)
	require.NoError(t, err)
	c, ok := k.(*ssh.Certificate)
	require.True(t, ok)
	return c
}

func flip(b []byte, i int) []byte {
	b = bytes.Clone(b)
	if i < 0 {
		i += len(b)
	}
	b[i] ^= 0x01
	return b
}

func TestVerifySignature(t *testing.T) {
	blob := certBlob(t, false, false)
	c := parse(t, blob)

	t.Run("valid", func(t *testing.T) {
		assert.NoError(t, VerifySignature(c, blob))
	})
	t.Run("signature byte flipped", func(t *testing.T) {
		b := flip(blob, -1)
		assert.Error(t, VerifySignature(parse(t, b), b))
	})
	t.Run("body byte flipped", func(t *testing.T) {
		// Byte 40 lies in the nonce, right after the type string.
		b := flip(blob, 40)
		assert.Error(t, VerifySignature(parse(t, b), b))
		// The original certificate still carries the signature at the
		// end of b, but its signed bytes differ from b.
		assert.Error(t, VerifySignature(c, b))
	})
	t.Run("non-canonical encoding signed canonically", func(t *testing.T) {
		b := certBlob(t, false, true)
		assert.Error(t, VerifySignature(parse(t, b), b))
	})
	t.Run("non-canonical encoding signed as encoded", func(t *testing.T) {
		b := certBlob(t, true, true)
		assert.NoError(t, VerifySignature(parse(t, b), b))
	})
	t.Run("canonical encoding signed non-canonically", func(t *testing.T) {
		b := certBlob(t, true, false)
		assert.Error(t, VerifySignature(parse(t, b), b))
	})
	t.Run("ssh-rsa signature that does not verify", func(t *testing.T) {
		_, edCA, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		rsaCA, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		tests := []struct {
			name string
			ca   crypto.Signer
			// fips is whether the error reports the signature as one
			// FIPS 140-3 mode cannot check, rather than as invalid.
			fips bool
		}{
			{name: "Ed25519 CA", ca: edCA, fips: false},
			{name: "RSA CA", ca: rsaCA, fips: fips140.Enabled()},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				b := sshRSASignedBlob(t, tt.ca)
				err := VerifySignature(parse(t, b), b)
				assert.Error(t, err)
				assert.Equal(t, tt.fips, errors.Is(err, ErrFIPSAlgorithm))
			})
		}
	})
	t.Run("truncated blob", func(t *testing.T) {
		for _, n := range []int{0, 3, 10, len(blob) - 1} {
			assert.Error(t, VerifySignature(c, blob[:n]), n)
		}
		assert.Error(t, VerifySignature(c, nil))
	})
	t.Run("blob of another certificate", func(t *testing.T) {
		assert.Error(t, VerifySignature(c, certBlob(t, false, false)))
	})
	t.Run("unsigned", func(t *testing.T) {
		c2 := *c
		c2.Signature = nil
		assert.Error(t, VerifySignature(&c2, blob))
		c2 = *c
		c2.SignatureKey = nil
		assert.Error(t, VerifySignature(&c2, blob))
	})
}

// rawKey is a public key with an arbitrary type and wire encoding.
type rawKey struct {
	typ  string
	blob []byte
}

func (k rawKey) Type() string                      { return k.typ }
func (k rawKey) Marshal() []byte                   { return k.blob }
func (rawKey) Verify([]byte, *ssh.Signature) error { return nil }

// TestMarshalRefuses checks that Marshal returns an error, where
// Certificate.Marshal panics, for certificates a caller builds that cannot
// be encoded.
func TestMarshalRefuses(t *testing.T) {
	ca := parse(t, certBlob(t, false, false)).SignatureKey
	for _, tt := range []struct {
		name string
		cert *ssh.Certificate
	}{
		{
			name: "nil certificate",
			cert: nil,
		},
		{
			name: "no key",
			cert: &ssh.Certificate{SignatureKey: ca},
		},
		{
			name: "no CA key",
			cert: &ssh.Certificate{Key: ca},
		},
		{
			name: "key without a certificate type",
			cert: &ssh.Certificate{Key: rawKey{"unknown", str([]byte("unknown"))}, SignatureKey: ca},
		},
		{
			name: "hybrid key that is not in wire format",
			cert: &ssh.Certificate{Key: rawKey{"ssh-mldsa44-ed25519", []byte{0}}, SignatureKey: ca},
		},
		{
			name: "hybrid key reporting another type",
			cert: &ssh.Certificate{Key: rawKey{ssh.KeyAlgoED25519, append(str([]byte("ssh-mldsa44-ed25519")), str(make([]byte, 1344))...)}, SignatureKey: ca},
		},
		{
			name: "key of another type claiming to be a hybrid key",
			cert: &ssh.Certificate{Key: rawKey{"ssh-mldsa44-ed25519", ca.Marshal()}, SignatureKey: ca},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Marshal(tt.cert)
			assert.Error(t, err)
		})
	}
}
