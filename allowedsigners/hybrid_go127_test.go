//go:build go1.27

package allowedsigners

import (
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/compositetest"
	"github.com/hiddeco/sshsig/internal/keyalgo"
	"github.com/hiddeco/sshsig/internal/sshcert"
)

// issue returns a user certificate of key for principal "a@x", signed by
// ca. It encodes the certificate with sshcert.Marshal, as
// Certificate.SignCert panics for a hybrid key.
func issue(t *testing.T, key ssh.PublicKey, ca ssh.Signer) *ssh.Certificate {
	t.Helper()
	cert := &ssh.Certificate{
		Key:             key,
		CertType:        ssh.UserCert,
		KeyId:           "id",
		ValidPrincipals: []string{"a@x"},
		ValidBefore:     ssh.CertTimeInfinity,
		SignatureKey:    ca.PublicKey(),
	}
	b, err := sshcert.Marshal(cert)
	require.NoError(t, err)
	// Without the empty signature string.
	cert.Signature, err = ca.Sign(rand.Reader, b[:len(b)-4])
	require.NoError(t, err)
	return cert
}

// parsed returns cert as parsed from its wire format: a certificate of a
// hybrid key is then not an *ssh.Certificate.
func parsed(t *testing.T, cert *ssh.Certificate) ssh.PublicKey {
	t.Helper()
	b, err := sshcert.Marshal(cert)
	require.NoError(t, err)
	p, err := keyalgo.ParsePublicKey(b)
	require.NoError(t, err)
	return p
}

// misnamedKey is a key whose Type reports "ssh-ed25519" whatever it holds,
// as a key a caller built may.
type misnamedKey struct{ ssh.PublicKey }

func (misnamedKey) Type() string { return ssh.KeyAlgoED25519 }

// misnamedSigner signs as its Signer, with a misnamedKey public key.
type misnamedSigner struct{ ssh.Signer }

func (s misnamedSigner) PublicKey() ssh.PublicKey { return misnamedKey{s.Signer.PublicKey()} }

// TestList_HybridCertificates checks that Authorize and FindPrincipals
// accept certificates of and from hybrid ML-DSA-44 and Ed25519 keys
// through a cert-authority entry, whether parsed or built by a caller,
// also when a hybrid key reports another type, and refuse one whose CA
// signature does not verify or that a CA signed in an encoding ssh-keygen
// refuses.
func TestList_HybridCertificates(t *testing.T) {
	hybridCA := compositetest.Generate(t)
	edCA := testSigner(t)
	hybrid := compositetest.Generate(t).PublicKey()
	ed := testSigner(t).PublicKey()

	altered := issue(t, hybrid, hybridCA)
	altered.Signature.Blob[0] ^= 1
	misnamedCert := &ssh.Certificate{
		Key:             misnamedKey{hybrid},
		CertType:        ssh.UserCert,
		KeyId:           "id",
		ValidPrincipals: []string{"a@x"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	require.NoError(t, misnamedCert.SignCert(rand.Reader, edCA))

	tests := []struct {
		name string
		// ca is the CA an entry trusts.
		ca   ssh.PublicKey
		key  ssh.PublicKey
		want error
	}{
		{
			name: "certificate from a hybrid CA",
			ca:   hybridCA.PublicKey(),
			key:  issue(t, ed, hybridCA),
		},
		{
			name: "certificate of a hybrid key, built",
			ca:   edCA.PublicKey(),
			key:  issue(t, hybrid, edCA),
		},
		{
			name: "certificate of a hybrid key, parsed",
			ca:   edCA.PublicKey(),
			key:  parsed(t, issue(t, hybrid, edCA)),
		},
		{
			name: "certificate of a hybrid key from a hybrid CA, parsed",
			ca:   hybridCA.PublicKey(),
			key:  parsed(t, issue(t, hybrid, hybridCA)),
		},
		{
			name: "CA signature altered",
			ca:   hybridCA.PublicKey(),
			key:  parsed(t, altered),
			want: ErrCertificateRejected,
		},
		{
			// Its encoding is that of any certificate from a hybrid CA.
			name: "certificate from a hybrid CA that reports another type",
			ca:   hybridCA.PublicKey(),
			key:  issue(t, ed, misnamedSigner{hybridCA}),
		},
		{
			// x/crypto encodes it as an Ed25519 certificate holding the
			// hybrid key, which ssh-keygen refuses, and the CA signed that.
			name: "certificate of a hybrid key that reports another type",
			ca:   edCA.PublicKey(),
			key:  misnamedCert,
			want: ErrCertificateRejected,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, err := ParseAll(strings.NewReader("a@x cert-authority "+string(ssh.MarshalAuthorizedKey(tt.ca))), nil)
			require.NoError(t, err)

			_, err = l.Authorize(tt.key, "a@x", "file", time.Now())
			principals, findErr := l.FindPrincipals(tt.key, time.Now())
			if tt.want != nil {
				assert.ErrorIs(t, err, tt.want)
				assert.ErrorIs(t, findErr, tt.want)
				return
			}
			assert.NoError(t, err)
			assert.NoError(t, findErr)
			assert.Equal(t, []string{"a@x"}, principals)
		})
	}
}

// hybridOrPlain returns the key k wraps if it is a misnamedKey, so that
// an allowed signers line names its real type.
func hybridOrPlain(k ssh.PublicKey) ssh.PublicKey {
	if m, ok := k.(misnamedKey); ok {
		return m.PublicKey
	}
	return k
}
