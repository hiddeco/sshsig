package sshsig

import (
	"bytes"
	"crypto/sha512"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/hiddeco/sshsig/allowedsigners"
	"github.com/hiddeco/sshsig/internal/composite"
	"github.com/hiddeco/sshsig/internal/keyalgo"
	"github.com/hiddeco/sshsig/internal/sshcert"
	"github.com/hiddeco/sshsig/krl"
)

// hybridParts are the key and signature of a signature by a hybrid
// ML-DSA-44 and Ed25519 key, as encoded in its wire format.
type hybridParts struct {
	// key is the public key in wire format.
	key []byte
	// sig is the composite signature: the ML-DSA-44 signature followed by
	// the Ed25519 signature.
	sig []byte
}

// TestHybridMLDSA checks the signature in testdata by a hybrid ML-DSA-44
// and Ed25519 key, made by ssh-keygen 10.6p1 over parityMessage in
// parityNamespace, and encodings made from it; that Sign accepts a signer
// of the key; that Verify accepts the key as an SSH agent lists it; and
// that the key itself refuses a signature labelled with another
// algorithm. Where these keys are not supported, every key of the
// type is refused. TestHybridMLDSACertificates checks certificates.
func TestHybridMLDSA(t *testing.T) {
	mldsaSigSize := mldsaSizes[ssh.KeyAlgoMLDSA44][1]
	b, err := os.ReadFile(filepath.Join("testdata", "mldsa44-ed25519.sig"))
	require.NoError(t, err)
	block, _ := pem.Decode(b)
	require.NotNil(t, block)
	var valid blob
	require.NoError(t, ssh.Unmarshal(block.Bytes, &valid))
	var sig ssh.Signature
	require.NoError(t, ssh.Unmarshal([]byte(valid.Signature), &sig))
	var key struct {
		Name string
		Key  []byte
	}
	require.NoError(t, ssh.Unmarshal([]byte(valid.PublicKey), &key))
	require.Equal(t, composite.KeyAlgoMLDSA44Ed25519, key.Name)

	// keyWith returns the wire format of a key of type name holding k.
	keyWith := func(name string, k []byte) []byte { return cat(str([]byte(name)), str(k)) }
	flip := func(i int) func(p *hybridParts) {
		return func(p *hybridParts) { p.sig[i] ^= 1 }
	}
	tests := []struct {
		name   string
		mutate func(p *hybridParts)
		// err is the result of Verify, and errUnsupported its result where
		// hybrid keys are not supported.
		err, errUnsupported error
	}{
		{
			name:           "unchanged",
			mutate:         func(*hybridParts) {},
			err:            nil,
			errUnsupported: ErrUnsupportedKeyType,
		},
		{
			name:           "ML-DSA-44 signature altered",
			mutate:         flip(0),
			err:            ErrSignatureMismatch,
			errUnsupported: ErrUnsupportedKeyType,
		},
		{
			name:           "Ed25519 signature altered",
			mutate:         flip(mldsaSigSize),
			err:            ErrSignatureMismatch,
			errUnsupported: ErrUnsupportedKeyType,
		},
		{
			name:           "signature truncated within the ML-DSA-44 signature",
			mutate:         func(p *hybridParts) { p.sig = p.sig[:mldsaSigSize-1] },
			err:            ErrSignatureMismatch,
			errUnsupported: ErrUnsupportedKeyType,
		},
		{
			name:           "signature with a trailing byte",
			mutate:         func(p *hybridParts) { p.sig = append(p.sig, 0) },
			err:            ErrSignatureMismatch,
			errUnsupported: ErrUnsupportedKeyType,
		},
		{
			name:           "key truncated",
			mutate:         func(p *hybridParts) { p.key = keyWith(key.Name, key.Key[:len(key.Key)-1]) },
			err:            ErrMalformedSignature,
			errUnsupported: ErrUnsupportedKeyType,
		},
		{
			name:           "key with a trailing byte",
			mutate:         func(p *hybridParts) { p.key = keyWith(key.Name, append(slices.Clone(key.Key), 0)) },
			err:            ErrMalformedSignature,
			errUnsupported: ErrUnsupportedKeyType,
		},
		{
			// x/crypto does not parse the type, and package sshcert
			// refuses a certificate that is only a key.
			name:           "key relabelled as a certificate",
			mutate:         func(p *hybridParts) { p.key = keyWith(composite.CertAlgoMLDSA44Ed25519, key.Key) },
			err:            ErrMalformedSignature,
			errUnsupported: ErrUnsupportedKeyType,
		},
		{
			name:           "key followed by trailing data",
			mutate:         func(p *hybridParts) { p.key = append(p.key, 0) },
			err:            ErrMalformedSignature,
			errUnsupported: ErrUnsupportedKeyType,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := hybridParts{key: []byte(valid.PublicKey), sig: slices.Clone(sig.Blob)}
			tt.mutate(&p)
			mutated := valid
			mutated.PublicKey = string(p.key)
			mutated.Signature = string(ssh.Marshal(ssh.Signature{Format: sig.Format, Blob: p.sig}))

			want := tt.err
			if !composite.Supported() {
				want = tt.errUnsupported
			}
			assertVerdict(t, verifyBlob(mutated.Marshal(), parityNamespace, parityMessage), want)
		})
	}

	// Sign accepts a signer of a hybrid key, such as an SSH agent, where
	// these keys are supported, and refuses it elsewhere. This one returns
	// the signature in testdata, made over the same message and namespace.
	signer := &testKey{typ: key.Name, blob: []byte(valid.PublicKey),
		sign: func([]byte) *ssh.Signature { return &sig }}
	signed, err := Sign(bytes.NewReader(parityMessage), signer, HashSHA512, parityNamespace)
	if !composite.Supported() {
		assert.ErrorIs(t, err, ErrUnsupportedKeyType)
		return
	}
	require.NoError(t, err)
	assert.NoError(t, verifyBlob(signed.Marshal(), parityNamespace, parityMessage))

	// Verify accepts the key as an SSH agent lists it, which x/crypto
	// cannot verify with.
	parsed, err := ParseSignature(block.Bytes)
	require.NoError(t, err)
	agentKey := &agent.Key{Format: parsed.PublicKey.Type(), Blob: parsed.PublicKey.Marshal()}
	assert.NoError(t, Verify(bytes.NewReader(parityMessage), parsed, agentKey, HashSHA512, parityNamespace))

	// The key refuses a signature labelled with another algorithm also
	// when its Verify method is called directly.
	h := sha512.Sum512(parityMessage)
	data := signedData{Namespace: parityNamespace, HashAlgorithm: HashSHA512.String(), Hash: string(h[:])}.Marshal()
	require.NoError(t, parsed.PublicKey.Verify(data, parsed.Signature))
	relabelled := *parsed.Signature
	relabelled.Format = ssh.KeyAlgoED25519
	assert.Error(t, parsed.PublicKey.Verify(data, &relabelled))
}

// hybridCertSigs are the signatures in testdata that ssh-keygen 10.6p1
// made with a certificate of or from a hybrid key, over parityMessage in
// parityNamespace, for the principal "alice". Each names its key and CA,
// and maps to the certificate's key ID; the serials are 11, 12 and 13.
var hybridCertSigs = map[string]string{
	"hybrid-from-hybrid-ca":  "id-hh",
	"hybrid-from-ed25519-ca": "id-he",
	"ed25519-from-hybrid-ca": "id-eh",
}

// readHybridCertSig returns the signature in testdata named name, in wire
// format.
func readHybridCertSig(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name+".sig"))
	require.NoError(t, err)
	block, _ := pem.Decode(b)
	require.NotNil(t, block)
	return block.Bytes
}

// TestHybridMLDSACertificates checks the signatures ssh-keygen made with
// certificates of and from hybrid keys: Verify and VerifyAllowed accept
// them, and refuse one whose CA signature is altered, and CertificateOf
// gives the fields an IsRevoked function needs, from the signature's key
// and from its wire encoding. Where hybrid keys
// are not supported, each is refused: x/crypto parses no certificate from
// a hybrid CA, and a certificate of a hybrid key is of a type that is not
// supported.
func TestHybridMLDSACertificates(t *testing.T) {
	for name, keyID := range hybridCertSigs {
		t.Run(name, func(t *testing.T) {
			b := readHybridCertSig(t, name)
			sig, err := ParseSignature(b)
			if !composite.Supported() {
				if strings.HasPrefix(name, "hybrid-") {
					assert.ErrorIs(t, err, ErrUnsupportedKeyType)
				} else {
					assert.ErrorIs(t, err, ErrMalformedSignature)
				}
				return
			}
			require.NoError(t, err)
			require.NoError(t, Verify(bytes.NewReader(parityMessage), sig, sig.PublicKey, HashSHA512, parityNamespace))
			cert, ok := CertificateOf(sig.PublicKey)
			require.True(t, ok)
			assert.Equal(t, keyID, cert.KeyId)
			var w blob
			require.NoError(t, ssh.Unmarshal(b, &w))
			typ, _, _ := cutString([]byte(w.PublicKey))
			fromWire, ok := CertificateOf(rawKey{typ, []byte(w.PublicKey)})
			require.True(t, ok)
			assert.Equal(t, cert.Serial, fromWire.Serial)

			list, err := allowedsigners.ParseAll(strings.NewReader("alice cert-authority "+string(ssh.MarshalAuthorizedKey(cert.SignatureKey))), nil)
			require.NoError(t, err)
			for _, revoked := range []bool{false, true} {
				_, err = VerifyAllowed(bytes.NewReader(parityMessage), sig, VerifyOptions{
					AllowedSigners: list,
					Principal:      "alice",
					Namespace:      parityNamespace,
					// Revokes the certificate by serial if revoked.
					IsRevoked: func(k ssh.PublicKey) bool {
						c, ok := CertificateOf(k)
						return revoked && ok && c.Serial == cert.Serial
					},
				})
				if revoked {
					assert.ErrorIs(t, err, ErrRevoked)
				} else {
					require.NoError(t, err)
				}
			}

			// The CA signature ends the certificate, and its last byte
			// is part of the Ed25519 signature in both kinds of CA.
			w.PublicKey = string(flipLast([]byte(w.PublicKey)))
			assert.ErrorIs(t, verifyBlob(w.Marshal(), parityNamespace, parityMessage), ErrInvalidCertificate)
		})
	}
}

// TestHybridMLDSACertificateSigners checks that Sign accepts a signer of
// a certificate of or from a hybrid key, whether its public key is in wire
// format, as from an SSH agent, or is a certificate a caller built, which
// x/crypto cannot encode for a hybrid key. Where hybrid keys are not
// supported, only the first form exists, and is refused: a certificate of
// a hybrid key for its type, and one from a hybrid CA because x/crypto
// cannot parse it. TestCertificateValuesRefused checks built
// certificates there.
func TestHybridMLDSACertificateSigners(t *testing.T) {
	for name := range hybridCertSigs {
		var w blob
		require.NoError(t, ssh.Unmarshal(readHybridCertSig(t, name), &w))
		var sig ssh.Signature
		require.NoError(t, ssh.Unmarshal([]byte(w.Signature), &sig))
		typ, _, _ := cutString([]byte(w.PublicKey))
		wire := rawKey{typ, []byte(w.PublicKey)}
		pubs := map[string]ssh.PublicKey{"wire": wire}
		if p, err := keyalgo.ParsePublicKey([]byte(w.PublicKey)); err == nil {
			cert, ok := sshcert.Of(p)
			require.True(t, ok)
			pubs["built"] = cert
		}
		for form, pub := range pubs {
			t.Run(name+"/"+form, func(t *testing.T) {
				signer := fixedSigner{pub: pub, sig: &sig}
				signed, err := Sign(bytes.NewReader(parityMessage), signer, HashSHA512, parityNamespace)
				if !composite.Supported() {
					if strings.HasPrefix(name, "hybrid-") {
						assert.ErrorIs(t, err, ErrUnsupportedKeyType)
					} else {
						// Like an RSA key over 16384 bits, which x/crypto
						// cannot parse either, with no sentinel.
						assert.Error(t, err)
					}
					return
				}
				require.NoError(t, err)
				// The signer's key cannot verify, as an SSH agent's
				// cannot: the Signature holds one this package parsed.
				assert.NoError(t, Verify(bytes.NewReader(parityMessage), signed, signed.PublicKey, HashSHA512, parityNamespace))
				assert.NoError(t, verifyBlob(signed.Marshal(), parityNamespace, parityMessage))
			})
		}
	}
}

// fixedSigner is a signer for pub that returns sig.
type fixedSigner struct {
	pub ssh.PublicKey
	sig *ssh.Signature
}

func (s fixedSigner) PublicKey() ssh.PublicKey { return s.pub }

func (s fixedSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) { return s.sig, nil }

// TestCertificateValuesRefused checks that the functions that take a key
// refuse, without panicking, certificates a caller built that cannot be
// encoded or parsed: x/crypto panics when it marshals a nil certificate,
// one without a CA key, or one of a key it has no certificate type for,
// such as a key that claims to be a hybrid key but is not one, or one
// that reports another type than its encoding names, also nested in
// another certificate. Where hybrid keys are not supported, Verify and Sign
// refuse those of or from a hybrid key, by type or by encoding, for the
// key type. Authorize never reports ErrStricter for them: no entry trusts
// their CA for a principal they list.
func TestCertificateValuesRefused(t *testing.T) {
	malformedHybrid := rawKey{composite.KeyAlgoMLDSA44Ed25519, []byte("any")}
	misnamedHybrid := rawKey{ssh.KeyAlgoED25519, cat(str([]byte(composite.KeyAlgoMLDSA44Ed25519)), str([]byte("any")))}
	ed := newEd25519Key(t).PublicKey()
	empty, err := krl.ParseKeyList(nil)
	require.NoError(t, err)
	tests := []struct {
		name string
		cert *ssh.Certificate
		// hybrid is set if Verify and Sign refuse the certificate with
		// ErrUnsupportedKeyType where hybrid keys are not supported.
		hybrid bool
		// errAuthorize is the error of Authorize with an entry that trusts
		// the Ed25519 CA, where the certificate is not refused for its
		// type. FindPrincipals, which checks the CA signature first,
		// refuses every one with ErrCertificateRejected.
		errAuthorize error
	}{
		{
			name:         "nil certificate",
			cert:         nil,
			errAuthorize: allowedsigners.ErrCertificateRejected,
		},
		{
			name:         "certificate of a malformed hybrid key",
			cert:         &ssh.Certificate{Key: malformedHybrid, SignatureKey: ed},
			hybrid:       true,
			errAuthorize: allowedsigners.ErrCertificateRejected,
		},
		{
			// The entry does not trust this CA.
			name:         "certificate from a malformed hybrid CA key",
			cert:         &ssh.Certificate{Key: ed, SignatureKey: malformedHybrid},
			hybrid:       true,
			errAuthorize: allowedsigners.ErrPrincipalNotFound,
		},
		{
			name:         "certificate without a CA key",
			cert:         &ssh.Certificate{Key: ed},
			errAuthorize: allowedsigners.ErrCertificateRejected,
		},
		{
			name:         "certificate of a key without a certificate type",
			cert:         &ssh.Certificate{Key: rawKey{"unknown", str([]byte("unknown"))}, SignatureKey: ed},
			errAuthorize: allowedsigners.ErrCertificateRejected,
		},
		{
			// Known as hybrid by the name in its encoding.
			name:         "certificate of a hybrid key reporting another type",
			cert:         &ssh.Certificate{Key: misnamedHybrid, SignatureKey: ed},
			hybrid:       true,
			errAuthorize: allowedsigners.ErrCertificateRejected,
		},
		{
			name:         "certificate from a hybrid CA key reporting another type",
			cert:         &ssh.Certificate{Key: ed, SignatureKey: misnamedHybrid},
			hybrid:       true,
			errAuthorize: allowedsigners.ErrPrincipalNotFound,
		},
		{
			name:         "certificate of a certificate of a hybrid key",
			cert:         &ssh.Certificate{Key: &ssh.Certificate{Key: malformedHybrid, SignatureKey: ed}, SignatureKey: ed},
			hybrid:       true,
			errAuthorize: allowedsigners.ErrCertificateRejected,
		},
		{
			name:         "certificate from a certificate from a hybrid CA",
			cert:         &ssh.Certificate{Key: ed, SignatureKey: &ssh.Certificate{Key: ed, SignatureKey: malformedHybrid}},
			hybrid:       true,
			errAuthorize: allowedsigners.ErrPrincipalNotFound,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.cert != nil {
				tt.cert.Signature = &ssh.Signature{Format: ssh.KeyAlgoED25519}
			}
			errVerify := ErrMalformedSignature
			if tt.hybrid && !composite.Supported() {
				errVerify = ErrUnsupportedKeyType
			}
			// Verify checks the signature's key and the trusted key: the
			// certificate in either refuses. As the trusted key, one that
			// cannot be encoded, or is not refused for its type, does not
			// match the signature's.
			errTrusted := ErrPublicKeyMismatch
			if errVerify == ErrUnsupportedKeyType {
				errTrusted = ErrUnsupportedKeyType
			}
			for _, c := range []struct {
				sigKey, trusted ssh.PublicKey
				want            error
			}{
				{sigKey: tt.cert, trusted: tt.cert, want: errVerify},
				{sigKey: ed, trusted: tt.cert, want: errTrusted},
			} {
				sig := &Signature{Version: sigVersion, PublicKey: c.sigKey, Namespace: "file",
					HashAlgorithm: HashSHA512, Signature: &ssh.Signature{Format: ssh.KeyAlgoED25519}}
				assert.ErrorIs(t, Verify(unreadable{t}, sig, c.trusted, HashSHA512, "file"), c.want)
			}
			// Sign wraps no sentinel for a key it cannot encode or parse,
			// only for one of a type it refuses.
			_, err := Sign(unreadable{t}, fixedSigner{pub: tt.cert}, HashSHA512, "file")
			if errVerify == ErrUnsupportedKeyType {
				assert.ErrorIs(t, err, ErrUnsupportedKeyType)
			} else {
				assert.Error(t, err)
			}

			list, err := allowedsigners.ParseAll(strings.NewReader("a@x cert-authority "+string(ssh.MarshalAuthorizedKey(ed))), nil)
			require.NoError(t, err)
			errAuthorize := tt.errAuthorize
			if errVerify == ErrUnsupportedKeyType {
				errAuthorize = allowedsigners.ErrCertificateRejected
			}
			_, err = list.Authorize(tt.cert, "a@x", "file", time.Time{})
			assert.ErrorIs(t, err, errAuthorize)
			assert.NotErrorIs(t, err, allowedsigners.ErrStricter)
			_, err = list.FindPrincipals(tt.cert, time.Time{})
			assert.ErrorIs(t, err, allowedsigners.ErrCertificateRejected)
			assert.True(t, empty.IsRevoked(tt.cert))
			_, ok := CertificateOf(tt.cert)
			assert.Equal(t, tt.cert != nil, ok)
		})
	}

	_, ok := CertificateOf(nil)
	assert.False(t, ok, "CertificateOf(nil)")
}
