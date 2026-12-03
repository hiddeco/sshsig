package allowedsigners

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/composite"
	"github.com/hiddeco/sshsig/internal/sshcert"
)

// TestParse_HybridMLDSA checks entries for a hybrid ML-DSA-44 and Ed25519
// key, and for the certificates of and from such keys in testdata that
// ssh-keygen 10.6p1 made, which parseCases leaves out as ssh-keygen
// accepts them only from OpenSSH 10.6. Where these keys are not
// supported, they are refused.
func TestParse_HybridMLDSA(t *testing.T) {
	key := make([]byte, 1312+32) // random bytes are a valid encoding
	_, err := rand.Read(key)
	require.NoError(t, err)
	blob := ssh.Marshal(struct {
		Name string
		Key  []byte
	}{composite.KeyAlgoMLDSA44Ed25519, key})

	lines := map[string][]byte{
		"a@x " + keyLine(composite.KeyAlgoMLDSA44Ed25519, blob):                blob,
		"a@x cert-authority " + keyLine(composite.KeyAlgoMLDSA44Ed25519, blob): blob,
	}
	for _, name := range []string{"hybrid-from-hybrid-ca", "hybrid-from-ed25519-ca", "ed25519-from-hybrid-ca"} {
		b, err := os.ReadFile(filepath.Join("..", "testdata", name+"-cert.pub"))
		require.NoError(t, err)
		f := strings.Fields(string(b))
		cert, err := base64.StdEncoding.DecodeString(f[1])
		require.NoError(t, err)
		lines["a@x "+keyLine(f[0], cert)] = cert
	}
	for in, want := range lines {
		e, _, err := Parse([]byte(in+"\n"), nil)
		if !composite.Supported() {
			assert.ErrorIs(t, err, ErrMalformedEntry, in)
			continue
		}
		require.NoError(t, err, in)
		assert.Equal(t, want, e.Key.Marshal(), in)
	}
}

// wireKey is a public key with a given type and wire encoding, as a
// caller may build one.
type wireKey struct {
	typ  string
	blob []byte
}

func (k wireKey) Type() string                      { return k.typ }
func (k wireKey) Marshal() []byte                   { return k.blob }
func (wireKey) Verify([]byte, *ssh.Signature) error { return errors.New("wireKey cannot verify") }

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
// Ed25519 key that a caller built, a key in name only, with any Go version.
// Where hybrid keys are not supported, Authorize refuses it for its key
// type, and reports ErrStricter only where ssh-keygen may accept the
// certificate. Where they are, it is refused as malformed.
// TestList_WellFormedHybridCertificate checks a well-formed one.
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
			if composite.Supported() {
				t.Skip("the certificate is refused as malformed, not for its key type")
			}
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

// TestList_WellFormedHybridCertificate checks Authorize and FindPrincipals,
// with any Go version, with a well-formed certificate of a hybrid ML-DSA-44
// and Ed25519 key that a caller built and its CA signed, as the key or as
// an entry's key. Where hybrid keys are supported, it is accepted.
// Elsewhere it is refused, as stricter than ssh-keygen only if an entry
// trusts its CA.
func TestList_WellFormedHybridCertificate(t *testing.T) {
	pk := make([]byte, 1312+32) // random bytes are a valid encoding
	_, err := rand.Read(pk)
	require.NoError(t, err)
	ca := testSigner(t)
	cert := &ssh.Certificate{
		Key: wireKey{composite.KeyAlgoMLDSA44Ed25519, ssh.Marshal(struct {
			Name string
			Key  []byte
		}{composite.KeyAlgoMLDSA44Ed25519, pk})},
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

	// verdict is the outcome of Authorize and FindPrincipals: nil err
	// accepts.
	type verdict struct {
		err      error
		stricter bool
	}
	tests := []struct {
		name string
		list List
		// supported and unsupported are the outcomes where hybrid keys
		// are and are not supported.
		supported, unsupported verdict
	}{
		{
			name:        "from a CA an entry trusts",
			list:        List{{Line: 1, Principals: []string{"a@x"}, CertAuthority: true, Key: ca.PublicKey()}},
			supported:   verdict{},
			unsupported: verdict{err: ErrCertificateRejected, stricter: true},
		},
		{
			name:        "listed by an entry",
			list:        List{{Line: 1, Principals: []string{"a@x"}, Key: cert}},
			supported:   verdict{},
			unsupported: verdict{err: ErrCertificateRejected},
		},
		{
			name:        "no entry",
			list:        List{},
			supported:   verdict{err: ErrPrincipalNotFound},
			unsupported: verdict{err: ErrCertificateRejected},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := tt.unsupported
			if composite.Supported() {
				want = tt.supported
			}
			_, err := tt.list.Authorize(cert, "a@x", "file", time.Now())
			principals, findErr := tt.list.FindPrincipals(cert, time.Now())
			if want.err == nil {
				assert.NoError(t, err)
				assert.NoError(t, findErr)
				assert.Equal(t, []string{"a@x"}, principals)
				return
			}
			assert.ErrorIs(t, err, want.err)
			assert.Equal(t, want.stricter, errors.Is(err, ErrStricter), "ErrStricter in %v", err)
			assert.ErrorIs(t, findErr, want.err)
		})
	}
}
