//go:build go1.27

package krl

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/compositetest"
	"github.com/hiddeco/sshsig/internal/keyalgo"
	"github.com/hiddeco/sshsig/internal/sshcert"
)

// TestHybridMLDSACertificates checks that IsRevoked matches certificates
// of and from hybrid ML-DSA-44 and Ed25519 keys against the CA, serial,
// key ID and key revocations that apply to them, given in wire format,
// as from an SSH agent, as parsed, or as built by a caller.
func TestHybridMLDSACertificates(t *testing.T) {
	hybridCA := compositetest.Generate(t)
	edCA := testSigner(t)
	hybrid := compositetest.Generate(t).PublicKey()
	ed := testSigner(t).PublicKey()

	// Each certificate has serial 5 and key ID "listed".
	certs := map[string][]byte{
		"hybrid from hybrid CA":  signedCertBlob(t, certTemplate(hybrid), hybridCA, nil),
		"hybrid from ed25519 CA": signedCertBlob(t, certTemplate(hybrid), edCA, nil),
		"ed25519 from hybrid CA": signedCertBlob(t, certTemplate(ed), hybridCA, nil),
	}
	hybridCAKey := hybridCA.PublicKey().Marshal()

	tests := []struct {
		name string
		in   func() (*KRL, error)
		// revoked are the certificates the list revokes.
		revoked []string
	}{
		{
			name: "serial from the hybrid CA",
			in: func() (*KRL, error) {
				return ParseBinary(cat(hdr, certSec(hybridCAKey, sec(certSerialList, u64(5)))))
			},
			revoked: []string{"hybrid from hybrid CA", "ed25519 from hybrid CA"},
		},
		{
			name: "key ID from the hybrid CA",
			in: func() (*KRL, error) {
				return ParseBinary(cat(hdr, certSec(hybridCAKey, sec(certKeyID, str([]byte("listed"))))))
			},
			revoked: []string{"hybrid from hybrid CA", "ed25519 from hybrid CA"},
		},
		{
			name: "serial from any CA",
			in: func() (*KRL, error) {
				return ParseBinary(cat(hdr, certSec(nil, sec(certSerialList, u64(5)))))
			},
			revoked: []string{"hybrid from hybrid CA", "hybrid from ed25519 CA", "ed25519 from hybrid CA"},
		},
		{
			name: "hybrid CA key",
			in: func() (*KRL, error) {
				return ParseBinary(cat(hdr, sec(sectionExplicitKey, str(hybridCAKey))))
			},
			revoked: []string{"hybrid from hybrid CA", "ed25519 from hybrid CA"},
		},
		{
			name: "hybrid key",
			in: func() (*KRL, error) {
				return ParseBinary(cat(hdr, sec(sectionExplicitKey, str(hybrid.Marshal()))))
			},
			revoked: []string{"hybrid from hybrid CA", "hybrid from ed25519 CA"},
		},
		{
			// A plain list revokes the key of a listed certificate.
			name: "key list holding a certificate of the hybrid key",
			in: func() (*KRL, error) {
				return ParseKeyList([]byte(keyLine("ssh-mldsa44-ed25519-cert", certs["hybrid from ed25519 CA"]) + "\n"))
			},
			revoked: []string{"hybrid from hybrid CA", "hybrid from ed25519 CA"},
		},
		{
			name: "key list holding a certificate from the hybrid CA",
			in: func() (*KRL, error) {
				return ParseKeyList([]byte(keyLine(ssh.CertAlgoED25519v01, certs["ed25519 from hybrid CA"]) + "\n"))
			},
			revoked: []string{"ed25519 from hybrid CA"},
		},
		{
			name: "empty list",
			in:   func() (*KRL, error) { return ParseKeyList(nil) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, err := tt.in()
			require.NoError(t, err)
			for name, blob := range certs {
				p, err := keyalgo.ParsePublicKey(blob)
				require.NoError(t, err)
				built, ok := sshcert.Of(p)
				require.True(t, ok)
				want := slices.Contains(tt.revoked, name)
				for form, key := range map[string]ssh.PublicKey{
					"wire":   rawKey{p.Type(), blob},
					"parsed": p,
					"built":  built,
				} {
					assert.Equal(t, want, k.IsRevoked(key), "%s, %s", name, form)
				}
			}
		})
	}
}
