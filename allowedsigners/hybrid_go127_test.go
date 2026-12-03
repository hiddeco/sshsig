//go:build go1.27

package allowedsigners

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/composite"
	"github.com/hiddeco/sshsig/internal/keyalgo"
	"github.com/hiddeco/sshsig/internal/sshcert"
)

// hybridSigner signs as a hybrid ML-DSA-44 and Ed25519 key, as
// draft-ietf-sshm-composite-sigs specifies, to make certificates from a
// hybrid CA that x/crypto can neither parse nor make.
type hybridSigner struct {
	mldsa *mldsa.PrivateKey
	ed    ed25519.PrivateKey
	pub   ssh.PublicKey
}

func newHybridSigner(t *testing.T) *hybridSigner {
	t.Helper()
	mk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pub, err := keyalgo.ParsePublicKey(ssh.Marshal(struct {
		Name string
		Key  []byte
	}{composite.KeyAlgoMLDSA44Ed25519, append(mk.PublicKey().Bytes(), edPub...)}))
	require.NoError(t, err)
	return &hybridSigner{mldsa: mk, ed: edKey, pub: pub}
}

func (s *hybridSigner) PublicKey() ssh.PublicKey { return s.pub }

func (s *hybridSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	const label = "COMPSIG-MLDSA44-Ed25519-SHA512"
	h := sha512.Sum512(data)
	m := append([]byte("CompositeAlgorithmSignatures2025"+label+"\x00"), h[:]...)
	sig, err := s.mldsa.Sign(nil, m, &mldsa.Options{Context: label})
	if err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: composite.KeyAlgoMLDSA44Ed25519, Blob: append(sig, ed25519.Sign(s.ed, m)...)}, nil
}

// misnamedKey is a key whose Type reports "ssh-ed25519" whatever it holds,
// as a key a caller built may.
type misnamedKey struct{ ssh.PublicKey }

func (misnamedKey) Type() string { return ssh.KeyAlgoED25519 }

// misnamedSigner signs as its Signer, with a misnamedKey public key.
type misnamedSigner struct{ ssh.Signer }

func (s misnamedSigner) PublicKey() ssh.PublicKey { return misnamedKey{s.Signer.PublicKey()} }

// TestList_HybridCertificates checks that Authorize and FindPrincipals
// refuse certificates of and from hybrid ML-DSA-44 and Ed25519 keys, which
// ssh-keygen accepts from OpenSSH 10.6, although an entry trusts the CA and
// the CA signature verifies, also when the hybrid key reports another
// type. x/crypto parses none of them, so they are built here as a caller
// would. Authorize reports ErrStricter where an entry trusts the CA, and
// not for an empty list; TestList_HybridCertificateValues has the other
// cases.
func TestList_HybridCertificates(t *testing.T) {
	if !composite.Supported() {
		t.Skip("hybrid ML-DSA keys are not supported")
	}
	hybrid := newHybridSigner(t)
	ed := testSigner(t)
	user := testSigner(t).PublicKey()

	tests := []struct {
		name string
		// ca signs the certificate of key, and an entry trusts it.
		ca  ssh.Signer
		key ssh.PublicKey
	}{
		{
			name: "certificate from a hybrid CA",
			ca:   hybrid,
			key:  user,
		},
		{
			name: "certificate from a hybrid CA that reports another type",
			ca:   misnamedSigner{hybrid},
			key:  user,
		},
		{
			// Only a certificate of a key that reports another type
			// marshals and signs; TestList_HybridCertificateValues has
			// the one that reports its own.
			name: "certificate of a hybrid key that reports another type",
			ca:   ed,
			key:  misnamedKey{hybrid.PublicKey()},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, err := ParseAll(strings.NewReader("a@x cert-authority "+string(ssh.MarshalAuthorizedKey(hybridOrPlain(tt.ca.PublicKey())))), nil)
			require.NoError(t, err)
			cert := &ssh.Certificate{
				Key:             tt.key,
				CertType:        ssh.UserCert,
				KeyId:           "id",
				ValidPrincipals: []string{"a@x"},
				ValidBefore:     ssh.CertTimeInfinity,
			}
			require.NoError(t, cert.SignCert(rand.Reader, tt.ca))
			require.NoError(t, sshcert.VerifySignature(cert, cert.Marshal()), "the CA signature verifies")

			_, err = l.Authorize(cert, "a@x", "file", time.Now())
			assert.ErrorIs(t, err, ErrCertificateRejected)
			assert.ErrorIs(t, err, ErrStricter)
			_, err = List{}.Authorize(cert, "a@x", "file", time.Now())
			assert.ErrorIs(t, err, ErrCertificateRejected)
			assert.NotErrorIs(t, err, ErrStricter, "no entry trusts the CA")
			_, err = l.FindPrincipals(cert, time.Now())
			assert.ErrorIs(t, err, ErrCertificateRejected)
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
