package allowedsigners

import (
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/composite"
)

// TestParse_HybridMLDSA checks entries for a hybrid ML-DSA-44 and Ed25519
// key, which parseCases leaves out as ssh-keygen accepts them only from
// OpenSSH 10.6. Where these keys are not supported, they are refused.
func TestParse_HybridMLDSA(t *testing.T) {
	key := make([]byte, 1312+32) // random bytes are a valid encoding
	_, err := rand.Read(key)
	require.NoError(t, err)
	blob := ssh.Marshal(struct {
		Name string
		Key  []byte
	}{composite.KeyAlgoMLDSA44Ed25519, key})

	for _, in := range []string{
		"a@x " + keyLine(composite.KeyAlgoMLDSA44Ed25519, blob),
		"a@x cert-authority " + keyLine(composite.KeyAlgoMLDSA44Ed25519, blob),
	} {
		e, _, err := Parse([]byte(in+"\n"), nil)
		if !composite.Supported() {
			assert.ErrorIs(t, err, ErrMalformedEntry, in)
			continue
		}
		require.NoError(t, err, in)
		assert.Equal(t, blob, e.Key.Marshal(), in)
	}
}

// hybridTypeKey is a hybrid ML-DSA-44 and Ed25519 key in type and name
// only, which needs no ML-DSA: x/crypto cannot marshal a certificate of it.
type hybridTypeKey struct{}

func (hybridTypeKey) Type() string { return composite.KeyAlgoMLDSA44Ed25519 }

func (hybridTypeKey) Marshal() []byte {
	return ssh.Marshal(struct{ Name string }{composite.KeyAlgoMLDSA44Ed25519})
}

func (hybridTypeKey) Verify([]byte, *ssh.Signature) error {
	return errors.New("hybridTypeKey cannot verify")
}

// TestList_HybridCertificateValues checks that Authorize and FindPrincipals
// refuse, rather than panic on, a certificate of a hybrid ML-DSA-44 and
// Ed25519 key that a caller built, with any Go version. Authorize also
// reports ErrStricter only where ssh-keygen may accept the certificate.
func TestList_HybridCertificateValues(t *testing.T) {
	ca := testSigner(t).PublicKey()
	other := testSigner(t).PublicKey()
	now := time.Now()
	newCert := func() *ssh.Certificate {
		return &ssh.Certificate{
			Key:             hybridTypeKey{},
			CertType:        ssh.UserCert,
			ValidPrincipals: []string{"a@x"},
			ValidBefore:     ssh.CertTimeInfinity,
			SignatureKey:    ca,
			Signature:       &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: make([]byte, 64)},
		}
	}
	trusting := func() *Entry { return &Entry{Principals: []string{"a@x"}, CertAuthority: true, Key: ca} }

	tests := []struct {
		name string
		list List
		// cert changes the certificate, if not nil.
		cert func(c *ssh.Certificate)
		// stricter is whether ssh-keygen may accept the certificate.
		stricter bool
	}{
		{
			name:     "an entry trusts the CA",
			list:     List{trusting()},
			stricter: true,
		},
		{
			name:     "nil entries before one that trusts the CA",
			list:     List{nil, {Principals: []string{"a@x"}, CertAuthority: true}, trusting()},
			stricter: true,
		},
		{
			name: "no entry",
			list: List{},
		},
		{
			name: "entry for another CA",
			list: List{{Principals: []string{"a@x"}, CertAuthority: true, Key: other}},
		},
		{
			name: "entry for another principal",
			list: List{{Principals: []string{"b@x"}, CertAuthority: true, Key: ca}},
		},
		{
			name: "plain entry for the CA key",
			list: List{{Principals: []string{"a@x"}, Key: ca}},
		},
		{
			name: "entry for another namespace",
			list: List{{Principals: []string{"a@x"}, CertAuthority: true, Key: ca, Namespaces: []string{"git"}}},
		},
		{
			name: "expired entry",
			list: List{{Principals: []string{"a@x"}, CertAuthority: true, Key: ca, ValidBefore: now.Add(-time.Hour)}},
		},
		{
			name: "CA entry holding a certificate of a hybrid key",
			list: List{{Principals: []string{"a@x"}, CertAuthority: true, Key: newCert()}},
		},
		{
			name: "expired certificate",
			list: List{trusting()},
			cert: func(c *ssh.Certificate) { c.ValidBefore = uint64(now.Add(-time.Hour).Unix()) },
		},
		{
			name: "host certificate",
			list: List{trusting()},
			cert: func(c *ssh.Certificate) { c.CertType = ssh.HostCert },
		},
		{
			name: "certificate for another principal",
			list: List{trusting()},
			cert: func(c *ssh.Certificate) { c.ValidPrincipals = []string{"b@x"} },
		},
		{
			// A certificate as CA cannot be marshalled.
			name: "CA that is a certificate of a hybrid key",
			list: List{trusting()},
			cert: func(c *ssh.Certificate) { c.SignatureKey = newCert() },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := newCert()
			if tt.cert != nil {
				tt.cert(cert)
			}
			_, err := tt.list.Authorize(cert, "a@x", "file", now)
			assert.ErrorIs(t, err, ErrCertificateRejected)
			if tt.stricter {
				assert.ErrorIs(t, err, ErrStricter)
			} else {
				assert.NotErrorIs(t, err, ErrStricter)
			}
			_, err = tt.list.FindPrincipals(cert, now)
			assert.ErrorIs(t, err, ErrCertificateRejected)
		})
	}

	// An entry holding a certificate of a hybrid key matches no plain key.
	// A CA entry is not even looked at for one, as before hybrid keys,
	// whatever its key.
	user, _ := testKey(t)
	for _, e := range []*Entry{
		{Principals: []string{"a@x"}, Key: newCert()},
		{Principals: []string{"a@x"}, CertAuthority: true, Key: newCert()},
		{Principals: []string{"a@x"}, CertAuthority: true, Key: &ssh.Certificate{Key: user, SignatureKey: (*ssh.Certificate)(nil)}},
	} {
		_, err := List{e}.Authorize(user, "a@x", "file", now)
		assert.ErrorIs(t, err, ErrPrincipalNotFound)
		_, err = List{e}.FindPrincipals(user, now)
		assert.ErrorIs(t, err, ErrPrincipalNotFound)
	}

	// A CA entry holding a certificate of a hybrid key matches no
	// certificate either.
	caSigner := testSigner(t)
	userCert := &ssh.Certificate{Key: user, CertType: ssh.UserCert, ValidPrincipals: []string{"a@x"},
		ValidBefore: ssh.CertTimeInfinity}
	require.NoError(t, userCert.SignCert(rand.Reader, caSigner))
	l := List{{Principals: []string{"a@x"}, CertAuthority: true, Key: newCert()}}
	_, err := l.Authorize(userCert, "a@x", "file", now)
	assert.ErrorIs(t, err, ErrPrincipalNotFound)
	_, err = l.FindPrincipals(userCert, now)
	assert.ErrorIs(t, err, ErrPrincipalNotFound)
}
