//go:build go1.27

package sshcert

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/composite"
	"github.com/hiddeco/sshsig/internal/compositetest"
)

// readCert returns the wire encoding of a certificate in testdata. Each
// was made by ssh-keygen 10.6p1, with key ID and serial named after it.
func readCert(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name+"-cert.pub"))
	require.NoError(t, err)
	blob, err := base64.StdEncoding.DecodeString(strings.Fields(string(b))[1])
	require.NoError(t, err)
	return blob
}

// replaceField returns b with the only occurrence of the length-prefixed
// string old replaced by new, as a length-prefixed string.
func replaceField(t *testing.T, b, old, new []byte) []byte {
	t.Helper()
	require.Equal(t, 1, bytes.Count(b, str(old)))
	return bytes.Replace(b, str(old), str(new), 1)
}

// keyField returns the key field of a plain public key: what follows its
// type.
func keyField(pub ssh.PublicKey) []byte {
	_, rest, _ := cutString(pub.Marshal())
	k, _, _ := cutString(rest)
	return k
}

// TestParseHybrid checks that ParseHybrid parses the certificates of and
// from hybrid keys that ssh-keygen makes, keeps their encoding and CA
// signature, and refuses malformed ones before x/crypto could.
func TestParseHybrid(t *testing.T) {
	if !composite.Supported() {
		t.Skip("hybrid ML-DSA keys are not supported")
	}
	for _, tt := range []struct {
		name     string
		wantType string
		wantID   string
	}{
		{
			name:     "hybrid-from-hybrid-ca",
			wantType: composite.CertAlgoMLDSA44Ed25519,
			wantID:   "id-hh",
		},
		{
			name:     "hybrid-from-ed25519-ca",
			wantType: composite.CertAlgoMLDSA44Ed25519,
			wantID:   "id-he",
		},
		{
			name:     "ed25519-from-hybrid-ca",
			wantType: ssh.CertAlgoED25519v01,
			wantID:   "id-eh",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			blob := readCert(t, tt.name)
			require.True(t, IsHybrid(blob))
			pub, err := ParseHybrid(blob)
			require.NoError(t, err)
			assert.Equal(t, tt.wantType, pub.Type())
			assert.Equal(t, blob, pub.Marshal())
			cert, ok := Of(pub)
			require.True(t, ok)
			assert.Equal(t, tt.wantID, cert.KeyId)
			assert.Equal(t, []string{"alice"}, cert.ValidPrincipals)
			assert.NoError(t, VerifySignature(cert, blob))
			b, err := Marshal(cert)
			require.NoError(t, err)
			assert.Equal(t, blob, b)
		})
	}

	hh := readCert(t, "hybrid-from-hybrid-ca")
	he := readCert(t, "hybrid-from-ed25519-ca")
	eh := readCert(t, "ed25519-from-hybrid-ca")
	hhCert, err := ParseHybrid(hh)
	require.NoError(t, err)
	hhFields, _ := Of(hhCert)
	pk := keyField(hhFields.Key)
	ehCert, err := ParseHybrid(eh)
	require.NoError(t, err)
	hybridCA := ehCert.(*ssh.Certificate).SignatureKey.Marshal()
	caSig := ssh.Marshal(ehCert.(*ssh.Certificate).Signature)

	// Each is refused by one check: of package composite for the hybrid
	// keys, of x/crypto for the rest.
	for _, tt := range []struct {
		name string
		blob []byte
	}{
		{
			name: "key one byte short",
			blob: replaceField(t, he, pk, pk[:len(pk)-1]),
		},
		{
			name: "key one byte long",
			blob: replaceField(t, he, pk, append(bytes.Clone(pk), 0)),
		},
		{
			name: "trailing data",
			blob: append(bytes.Clone(hh), 0),
		},
		{
			name: "truncated",
			blob: hh[:len(hh)-1],
		},
		{
			name: "CA key with a trailing byte",
			blob: replaceField(t, eh, hybridCA, append(bytes.Clone(hybridCA), 0)),
		},
		{
			name: "CA signature with a trailing byte",
			blob: replaceField(t, eh, caSig, append(bytes.Clone(caSig), 0)),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.True(t, IsHybrid(tt.blob))
			_, err := ParseHybrid(tt.blob)
			assert.Error(t, err)
		})
	}
}

// TestIsHybrid checks which certificates ParseHybrid is for: those x/crypto
// cannot parse because of a hybrid key, and no others.
func TestIsHybrid(t *testing.T) {
	if !composite.Supported() {
		t.Skip("hybrid ML-DSA keys are not supported")
	}
	he := readCert(t, "hybrid-from-ed25519-ca")
	hh := readCert(t, "hybrid-from-hybrid-ca")
	eh := readCert(t, "ed25519-from-hybrid-ca")
	ehCert, err := ParseHybrid(eh)
	require.NoError(t, err)
	hybridCA := ehCert.(*ssh.Certificate).SignatureKey.Marshal()
	for _, tt := range []struct {
		name string
		blob []byte
		want bool
	}{
		{
			name: "certificate of a hybrid key, truncated to its type",
			blob: str([]byte(composite.CertAlgoMLDSA44Ed25519)),
			want: true,
		},
		{
			name: "certificate from an Ed25519 CA",
			blob: certBlob(t, false, false),
			want: false,
		},
		{
			name: "hybrid key under another certificate type",
			blob: replaceField(t, he, []byte(composite.CertAlgoMLDSA44Ed25519), []byte("ssh-mldsa44-ed25519-cert-v01@openssh.com")),
			want: false,
		},
		{
			name: "CA key is a certificate of a hybrid key",
			blob: replaceField(t, eh, hybridCA, hh),
			want: false,
		},
		{
			name: "plain hybrid key",
			blob: hybridCA,
			want: false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, IsHybrid(tt.blob))
		})
	}
}

// TestVerifySignatureHybridCA checks that a hybrid CA refuses a signature
// with trailing fields, which only security keys have, in a certificate a
// caller builds: x/crypto refuses them only when it parses one.
func TestVerifySignatureHybridCA(t *testing.T) {
	ca := compositetest.Generate(t)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)
	cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, ValidBefore: ssh.CertTimeInfinity, SignatureKey: ca.PublicKey()}
	b, err := Marshal(cert)
	require.NoError(t, err)
	cert.Signature, err = ca.Sign(rand.Reader, b[:len(b)-4])
	require.NoError(t, err)
	b, err = Marshal(cert)
	require.NoError(t, err)
	require.NoError(t, VerifySignature(cert, b))

	cert.Signature.Rest = []byte{1, 0, 0, 0, 0}
	b, err = Marshal(cert)
	require.NoError(t, err)
	assert.Error(t, VerifySignature(cert, b))
}
