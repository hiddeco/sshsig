package sshsig

import (
	"bytes"
	"crypto/sha512"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/hiddeco/sshsig/internal/composite"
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
// type is refused.
func TestHybridMLDSA(t *testing.T) {
	const hybridCert = composite.KeyAlgoMLDSA44Ed25519 + "-cert"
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
	// hybridCA signs certificates as the hybrid key. Its signatures are
	// never checked: x/crypto does not parse a certificate from it.
	hybridCA := &testKey{typ: key.Name, blob: []byte(valid.PublicKey),
		sign: func([]byte) *ssh.Signature {
			return &ssh.Signature{Format: key.Name, Blob: make([]byte, len(sig.Blob))}
		}}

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
			name:           "key followed by trailing data",
			mutate:         func(p *hybridParts) { p.key = append(p.key, 0) },
			err:            ErrMalformedSignature,
			errUnsupported: ErrUnsupportedKeyType,
		},
		{
			// Only the type is looked at: x/crypto does not parse it.
			name:           "certificate of a hybrid key",
			mutate:         func(p *hybridParts) { p.key = keyWith(hybridCert, key.Key) },
			err:            ErrUnsupportedKeyType,
			errUnsupported: ErrUnsupportedKeyType,
		},
		{
			name: "certificate from a hybrid CA",
			mutate: func(p *hybridParts) {
				p.key = certKey(t, newEd25519Key(t), hybridCA, nil, nil).blob
			},
			err:            ErrMalformedSignature,
			errUnsupported: ErrMalformedSignature,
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

// certSigner holds a certificate a caller built, and cannot sign.
type certSigner struct{ cert *ssh.Certificate }

func (s certSigner) PublicKey() ssh.PublicKey { return s.cert }

func (certSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return nil, errors.New("certSigner cannot sign")
}

// TestHybridMLDSACertificateValues checks that Verify and Sign refuse
// certificates of and from hybrid ML-DSA-44 and Ed25519 keys that a
// caller builds, also nested in another certificate, with any Go version. x/crypto panics when it marshals a
// certificate of such a key, and parses neither.
func TestHybridMLDSACertificateValues(t *testing.T) {
	hybrid := rawKey{composite.KeyAlgoMLDSA44Ed25519, []byte("any")}
	ed := newEd25519Key(t).PublicKey()
	tests := []struct {
		name string
		cert *ssh.Certificate
	}{
		{
			name: "certificate of a hybrid key",
			cert: &ssh.Certificate{Key: hybrid, SignatureKey: ed},
		},
		{
			name: "certificate from a hybrid CA",
			cert: &ssh.Certificate{Key: ed, SignatureKey: hybrid},
		},
		{
			name: "certificate of a certificate of a hybrid key",
			cert: &ssh.Certificate{Key: &ssh.Certificate{Key: hybrid, SignatureKey: ed}, SignatureKey: ed},
		},
		{
			name: "certificate from a certificate from a hybrid CA",
			cert: &ssh.Certificate{Key: ed, SignatureKey: &ssh.Certificate{Key: ed, SignatureKey: hybrid}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Verify checks the signature's key and the trusted key: the
			// certificate in either refuses.
			for _, keys := range [][2]ssh.PublicKey{{tt.cert, ed}, {ed, tt.cert}} {
				sig := &Signature{Version: sigVersion, PublicKey: keys[0], Namespace: "file",
					HashAlgorithm: HashSHA512, Signature: &ssh.Signature{Format: ssh.KeyAlgoED25519}}
				assert.ErrorIs(t, Verify(unreadable{t}, sig, keys[1], HashSHA512, "file"), ErrUnsupportedKeyType)
			}
			_, err := Sign(unreadable{t}, certSigner{tt.cert}, HashSHA512, "file")
			assert.ErrorIs(t, err, ErrUnsupportedKeyType)
		})
	}
}
