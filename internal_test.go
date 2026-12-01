package sshsig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/hiddeco/sshsig/internal/sshkeygen"
)

// This file contains "white box" tests that test certain things that are not
// exposed through the public API, but are still important to test.

func TestParseSignature(t *testing.T) {
	t.Run("not a signature", func(t *testing.T) {
		for name, b := range map[string][]byte{
			"empty":      nil,
			"text":       []byte("hello"),
			"public key": ssh.Marshal(struct{ Name string }{ssh.KeyAlgoED25519}),
			"magic only": []byte("SSHSI"),
		} {
			got, err := ParseSignature(b)
			assert.ErrorIs(t, err, ErrInvalidMagicPreamble, name)
			assert.ErrorIs(t, err, ErrMalformedSignature, name)
			assert.Nil(t, got, name)
		}
	})

	t.Run("invalid wire data", func(t *testing.T) {
		got, err := ParseSignature(append(magicPreamble[:], 0x00))
		assert.ErrorIs(t, err, ErrMalformedSignature)
		assert.NotErrorIs(t, err, ErrInvalidMagicPreamble)
		assert.Nil(t, got)
	})

	t.Run("invalid blob data", func(t *testing.T) {
		got, err := ParseSignature(blob{}.Marshal())
		assert.ErrorIs(t, err, ErrUnsupportedSignatureVersion)
		assert.Nil(t, got)
	})

	t.Run("invalid signature", func(t *testing.T) {
		got, err := ParseSignature(blob{
			Version:       sigVersion,
			Signature:     "invalid",
			HashAlgorithm: HashSHA256.String(),
		}.Marshal())
		assert.ErrorIs(t, err, ErrMalformedSignature)
		assert.ErrorContains(t, err, "malformed signature: signature: ")
		assert.Nil(t, got)
	})

	t.Run("invalid public key", func(t *testing.T) {
		got, err := ParseSignature(blob{
			Version:       sigVersion,
			Signature:     string(ssh.Marshal(&ssh.Signature{})),
			HashAlgorithm: HashSHA256.String(),
		}.Marshal())
		assert.ErrorIs(t, err, ErrMalformedSignature)
		assert.ErrorContains(t, err, "malformed signature: public key: ")
		assert.Nil(t, got)
	})

	t.Run("invalid RSA signature", func(t *testing.T) {
		pk, err := rsa.GenerateKey(rand.Reader, 1024)
		assert.NoError(t, err)

		pub, err := ssh.NewPublicKey(&pk.PublicKey)
		assert.NoError(t, err)

		got, err := ParseSignature(blob{
			Version:       sigVersion,
			PublicKey:     string(pub.Marshal()),
			HashAlgorithm: HashSHA256.String(),
			Signature: string(ssh.Marshal(&ssh.Signature{
				Format: ssh.KeyAlgoRSA,
			})),
		}.Marshal())
		assert.ErrorIs(t, err, ErrUnsupportedSignatureFormat)
		assert.Nil(t, got)
	})

	t.Run("invalid RSA certificate signature", func(t *testing.T) {
		pk, err := rsa.GenerateKey(rand.Reader, 1024)
		assert.NoError(t, err)
		rsaSigner, err := ssh.NewSignerFromKey(pk)
		assert.NoError(t, err)
		signer := newCertSigner(t, rsaSigner)

		sig, err := signer.(ssh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, []byte("data"), ssh.KeyAlgoRSA)
		assert.NoError(t, err)
		assert.Equal(t, ssh.KeyAlgoRSA, sig.Format)

		got, err := ParseSignature(blob{
			Version:       sigVersion,
			PublicKey:     string(signer.PublicKey().Marshal()),
			HashAlgorithm: HashSHA256.String(),
			Signature:     string(ssh.Marshal(sig)),
		}.Marshal())
		assert.ErrorIs(t, err, ErrUnsupportedSignatureFormat)
		assert.Nil(t, got)
	})
}

func TestSignatureFormat_RSA(t *testing.T) {
	testMessage := []byte("Nobody expects the Spanish Inquisition!")
	testNamespace := "file"

	pk, err := rsa.GenerateKey(rand.Reader, 1024)
	assert.NoError(t, err)
	rsaSigner, err := ssh.NewSignerFromKey(pk)
	assert.NoError(t, err)
	certSigner := newCertSigner(t, rsaSigner)
	agentCertSigner := newAgentSigner(t, pk, certSigner.PublicKey().(*ssh.Certificate))

	signers := []struct {
		name   string
		signer ssh.Signer
	}{
		{"rsa", rsaSigner},
		{"rsa certificate", certSigner},
		{"rsa certificate from agent", agentCertSigner},
	}
	for _, s := range signers {
		t.Run(s.name, func(t *testing.T) {
			t.Run("Sign", func(t *testing.T) {
				for h, format := range map[HashAlgorithm]string{
					HashSHA256: ssh.KeyAlgoRSASHA256,
					HashSHA512: ssh.KeyAlgoRSASHA512,
				} {
					sig, err := Sign(bytes.NewReader(testMessage), s.signer, h, testNamespace)
					assert.NoError(t, err)
					assert.Equal(t, format, sig.Signature.Format, h)
				}
			})

			for _, tt := range []struct {
				format string
				err    error
			}{
				// The SHA-1 "ssh-rsa" signature is accepted by the public
				// key itself, but not allowed by the protocol.
				{ssh.KeyAlgoRSA, ErrUnsupportedSignatureFormat},
				{ssh.KeyAlgoRSASHA256, nil},
				{ssh.KeyAlgoRSASHA512, nil},
			} {
				t.Run(tt.format, func(t *testing.T) {
					algo := HashSHA512
					sd := signedDataFor(t, algo, testNamespace, testMessage)

					sshSig, err := s.signer.(ssh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, sd, tt.format)
					assert.NoError(t, err)
					assert.Equal(t, tt.format, sshSig.Format)
					assert.NoError(t, s.signer.PublicKey().Verify(sd, sshSig))

					sig := &Signature{
						Version:       sigVersion,
						PublicKey:     s.signer.PublicKey(),
						Namespace:     testNamespace,
						HashAlgorithm: algo,
						Signature:     sshSig,
					}
					err = Verify(bytes.NewReader(testMessage), sig, s.signer.PublicKey(), algo, testNamespace)
					assertErrorIs(t, err, tt.err)

					_, err = ParseSignature(sig.Marshal())
					assertErrorIs(t, err, tt.err)
				})
			}
		})
	}
}

// assertErrorIs asserts that err is nil when target is nil, and that err
// wraps target otherwise.
func assertErrorIs(t *testing.T, err, target error) {
	t.Helper()
	if target == nil {
		assert.NoError(t, err)
		return
	}
	assert.ErrorIs(t, err, target)
}

// newCert returns a user certificate for pub, certified by a newly generated
// ED25519 certificate authority.
func newCert(t *testing.T, pub ssh.PublicKey) *ssh.Certificate {
	t.Helper()

	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	assert.NoError(t, err)
	ca, err := ssh.NewSignerFromKey(caKey)
	assert.NoError(t, err)

	cert := &ssh.Certificate{
		Key:             pub,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{"sshsig@example.com"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	assert.NoError(t, cert.SignCert(rand.Reader, ca))
	return cert
}

// newCertSigner returns a signer for a user certificate of the public key of
// signer, as created by newCert.
func newCertSigner(t *testing.T, signer ssh.Signer) ssh.Signer {
	t.Helper()

	certSigner, err := ssh.NewCertSigner(newCert(t, signer.PublicKey()), signer)
	assert.NoError(t, err)
	return certSigner
}

// newAgentSigner returns a signer for the private key and certificate held
// by an in-memory SSH agent. Its public key is an *agent.Key, not an
// *ssh.Certificate.
func newAgentSigner(t *testing.T, key any, cert *ssh.Certificate) ssh.Signer {
	t.Helper()

	keyring := agent.NewKeyring()
	assert.NoError(t, keyring.Add(agent.AddedKey{PrivateKey: key, Certificate: cert}))
	return serveAgent(t, keyring, cert)
}

// newBasicAgentSigner is like newAgentSigner, but the agent does not support
// the flags to request an RSA signature algorithm, and always uses the
// default of the key.
func newBasicAgentSigner(t *testing.T, key any, cert *ssh.Certificate) ssh.Signer {
	t.Helper()

	keyring := agent.NewKeyring()
	assert.NoError(t, keyring.Add(agent.AddedKey{PrivateKey: key, Certificate: cert}))
	return serveAgent(t, struct{ agent.Agent }{keyring}, cert)
}

// serveAgent serves the agent in memory, and returns the signer of its
// client for cert.
func serveAgent(t *testing.T, a agent.Agent, cert *ssh.Certificate) ssh.Signer {
	t.Helper()

	server, client := net.Pipe()
	t.Cleanup(func() {
		_ = server.Close()
		_ = client.Close()
	})
	go func() { _ = agent.ServeAgent(a, server) }()

	signers, err := agent.NewClient(client).Signers()
	assert.NoError(t, err)
	for _, s := range signers {
		if _, ok := s.PublicKey().(*agent.Key); ok && s.PublicKey().Type() == cert.Type() {
			return s
		}
	}
	t.Fatal("certificate not found in agent")
	return nil
}

func TestVerify_WithoutNamespace(t *testing.T) {
	testMessage := []byte("And now for something completely different.")

	// Deliberately generate a signature with an empty namespace,
	// which is not allowed through the public API.
	algo := HashSHA256
	_, cSigner, err := ed25519.GenerateKey(rand.Reader)
	assert.NoError(t, err)

	signer, err := ssh.NewSignerFromKey(cSigner)
	assert.NoError(t, err)

	sig, err := signer.Sign(rand.Reader, signedDataFor(t, algo, "", testMessage))
	assert.NoError(t, err)

	// Verify the namespace-less signature.
	err = Verify(bytes.NewReader(testMessage), &Signature{
		Version:       sigVersion,
		PublicKey:     signer.PublicKey(),
		HashAlgorithm: algo,
		Signature:     sig,
	}, signer.PublicKey(), algo, "")
	assert.NoError(t, err)
}

func TestSign_SignerIgnoresAlgorithm(t *testing.T) {
	testMessage := []byte("It's just a flesh wound.")

	pk, err := rsa.GenerateKey(rand.Reader, 1024)
	assert.NoError(t, err)
	rsaSigner, err := ssh.NewSignerFromKey(pk)
	assert.NoError(t, err)
	certSigner := newCertSigner(t, rsaSigner)

	signers := []struct {
		name   string
		signer ssh.Signer
	}{
		{"rsa", ignoreAlgorithmSigner{rsaSigner.(ssh.AlgorithmSigner)}},
		{"rsa certificate", ignoreAlgorithmSigner{certSigner.(ssh.AlgorithmSigner)}},
		// An agent without support for the flags to request an RSA
		// signature algorithm signs with "ssh-rsa".
		{"rsa certificate from agent", newBasicAgentSigner(t, pk, certSigner.PublicKey().(*ssh.Certificate))},
	}
	for _, s := range signers {
		t.Run(s.name, func(t *testing.T) {
			got, err := Sign(bytes.NewReader(testMessage), s.signer, HashSHA512, "file")
			assert.ErrorIs(t, err, ErrUnsupportedSignatureFormat)
			assert.Nil(t, got)
		})
	}
}

func TestSign_SignerMisbehaves(t *testing.T) {
	testMessage := []byte("It's just a flesh wound.")

	_, pk, err := ed25519.GenerateKey(rand.Reader)
	assert.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(pk)
	assert.NoError(t, err)

	t.Run("no signature", func(t *testing.T) {
		got, err := Sign(bytes.NewReader(testMessage), nilSigner{signer}, HashSHA512, "file")
		assert.ErrorContains(t, err, "no signature")
		assert.Nil(t, got)
	})

	t.Run("trailing data", func(t *testing.T) {
		got, err := Sign(bytes.NewReader(testMessage), restSigner{signer}, HashSHA512, "file")
		assert.ErrorIs(t, err, ErrMalformedSignature)
		assert.Nil(t, got)
	})

	t.Run("signature of another type", func(t *testing.T) {
		got, err := Sign(bytes.NewReader(testMessage), formatSigner{signer, ssh.KeyAlgoRSA}, HashSHA512, "file")
		assert.ErrorIs(t, err, ErrUnsupportedSignatureFormat)
		assert.Nil(t, got)
	})
}

func TestParseSignature_FormatMismatch(t *testing.T) {
	testMessage := []byte("It's just a flesh wound.")

	_, pk, err := ed25519.GenerateKey(rand.Reader)
	assert.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(pk)
	assert.NoError(t, err)

	sig, err := Sign(bytes.NewReader(testMessage), signer, HashSHA512, "file")
	assert.NoError(t, err)
	sig.Signature.Format = ssh.KeyAlgoECDSA256

	_, err = ParseSignature(sig.Marshal())
	assert.ErrorIs(t, err, ErrUnsupportedSignatureFormat)
	err = Verify(bytes.NewReader(testMessage), sig, signer.PublicKey(), HashSHA512, "file")
	assert.ErrorIs(t, err, ErrUnsupportedSignatureFormat)
}

func TestUnparseablePublicKey(t *testing.T) {
	// A key of an SSH agent that claims to be an RSA certificate, but cannot
	// be parsed.
	pub := &agent.Key{Format: ssh.CertAlgoRSAv01, Blob: []byte("invalid")}

	t.Run("Sign", func(t *testing.T) {
		got, err := Sign(unreadable{t}, keySigner{t, pub}, HashSHA512, "file")
		assert.ErrorContains(t, err, "parse")
		assert.Nil(t, got)
	})

	t.Run("certificate with a key of another type", func(t *testing.T) {
		// A certificate of which the key reports a type that does not match
		// its contents.
		pk, err := rsa.GenerateKey(rand.Reader, 1024)
		assert.NoError(t, err)
		rsaPub, err := ssh.NewPublicKey(&pk.PublicKey)
		assert.NoError(t, err)
		cert := newCert(t, lyingKey{rsaPub, ssh.KeyAlgoED25519})

		got, err := Sign(unreadable{t}, keySigner{t, cert}, HashSHA512, "file")
		assert.ErrorContains(t, err, "parse")
		assert.Nil(t, got)

		err = Verify(unreadable{t}, &Signature{
			Version:       sigVersion,
			PublicKey:     cert,
			Namespace:     "file",
			HashAlgorithm: HashSHA512,
			Signature:     &ssh.Signature{Format: ssh.KeyAlgoRSA},
		}, cert, HashSHA512, "file")
		assert.ErrorIs(t, err, ErrMalformedSignature)
	})

	t.Run("incomplete certificate", func(t *testing.T) {
		_, pk, err := ed25519.GenerateKey(rand.Reader)
		assert.NoError(t, err)
		signer, err := ssh.NewSignerFromKey(pk)
		assert.NoError(t, err)
		cert := &ssh.Certificate{Key: signer.PublicKey()}

		got, err := Sign(unreadable{t}, keySigner{t, cert}, HashSHA512, "file")
		assert.ErrorContains(t, err, "incomplete certificate")
		assert.Nil(t, got)
	})

	t.Run("Verify", func(t *testing.T) {
		err := Verify(unreadable{t}, &Signature{
			Version:       sigVersion,
			PublicKey:     pub,
			Namespace:     "file",
			HashAlgorithm: HashSHA512,
			Signature:     &ssh.Signature{Format: ssh.KeyAlgoRSA},
		}, pub, HashSHA512, "file")
		assert.ErrorIs(t, err, ErrMalformedSignature)
	})
}

// signedDataFor returns the data a signature of the message is made over.
func signedDataFor(t *testing.T, h HashAlgorithm, namespace string, message []byte) []byte {
	t.Helper()

	hf, err := h.New()
	assert.NoError(t, err)
	hf.Write(message)
	return signedData{
		Namespace:     namespace,
		HashAlgorithm: h.String(),
		Hash:          string(hf.Sum(nil)),
	}.Marshal()
}

// ignoreAlgorithmSigner signs with the default algorithm of the wrapped
// signer, whatever algorithm is requested.
type ignoreAlgorithmSigner struct {
	ssh.AlgorithmSigner
}

func (s ignoreAlgorithmSigner) SignWithAlgorithm(rand io.Reader, data []byte, _ string) (*ssh.Signature, error) {
	return s.Sign(rand, data)
}

// keySigner is a signer for pub, which fails the test when it is used to
// sign.
type keySigner struct {
	t   *testing.T
	pub ssh.PublicKey
}

func (s keySigner) PublicKey() ssh.PublicKey {
	return s.pub
}

func (s keySigner) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	s.t.Error("unexpected call to Sign")
	return nil, errors.New("unexpected call to Sign")
}

// lyingKey is a public key that reports a type other than its own.
type lyingKey struct {
	ssh.PublicKey
	typ string
}

func (k lyingKey) Type() string {
	return k.typ
}

// nilSigner is a signer that returns no signature, and no error.
type nilSigner struct {
	ssh.Signer
}

func (nilSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return nil, nil
}

// restSigner is a signer that appends data after its signatures.
type restSigner struct {
	ssh.Signer
}

func (s restSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	sig, err := s.Signer.Sign(rand, data)
	if err != nil {
		return nil, err
	}
	sig.Rest = []byte{0x00}
	return sig, nil
}

// formatSigner is a signer that labels its signatures with format.
type formatSigner struct {
	ssh.Signer
	format string
}

func (s formatSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	sig, err := s.Signer.Sign(rand, data)
	if err != nil {
		return nil, err
	}
	sig.Format = s.format
	return sig, nil
}

// unreadable is a message that fails the test when it is read.
type unreadable struct {
	t *testing.T
}

func (r unreadable) Read([]byte) (int, error) {
	r.t.Error("unexpected read of message")
	return 0, io.EOF
}

func TestVerify_SecurityKey(t *testing.T) {
	testMessage := []byte("I'm not dead yet!")
	testNamespace := "file"
	application := "ssh:"

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	assert.NoError(t, err)
	pub := newSKEd25519PublicKey(t, edPub, application)

	// sign mimics a security key, which signs the digests of the application
	// and data together with its flags and counter.
	sign := func(pub ssh.PublicKey) *Signature {
		h, err := HashSHA512.New()
		assert.NoError(t, err)
		h.Write(testMessage)
		sd := signedData{
			Namespace:     testNamespace,
			HashAlgorithm: HashSHA512.String(),
			Hash:          string(h.Sum(nil)),
		}.Marshal()

		appDigest := sha256.Sum256([]byte(application))
		dataDigest := sha256.Sum256(sd)
		fields := ssh.Marshal(struct {
			Flags   byte
			Counter uint32
		}{0x01, 42})
		signed := append(append(appDigest[:], fields...), dataDigest[:]...)

		return &Signature{
			Version:       sigVersion,
			PublicKey:     pub,
			Namespace:     testNamespace,
			HashAlgorithm: HashSHA512,
			Signature: &ssh.Signature{
				Format: ssh.KeyAlgoSKED25519,
				Blob:   ed25519.Sign(edPriv, signed),
				Rest:   fields,
			},
		}
	}

	for _, tt := range []struct {
		name string
		pub  ssh.PublicKey
	}{
		{"sk-ed25519", pub},
		{"sk-ed25519 certificate", newCert(t, pub)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sig := sign(tt.pub)
			assert.NoError(t, Verify(bytes.NewReader(testMessage), sig, tt.pub, HashSHA512, testNamespace))

			got, err := ParseSignature(sig.Marshal())
			assert.NoError(t, err)
			assert.NoError(t, Verify(bytes.NewReader(testMessage), got, tt.pub, HashSHA512, testNamespace))
		})
	}
}

func Test_checkSignature_trailingData(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	assert.NoError(t, err)
	ed, err := ssh.NewPublicKey(edPub)
	assert.NoError(t, err)
	skEd := newSKEd25519PublicKey(t, edPub, "ssh:")

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	assert.NoError(t, err)
	skEC := newSKECDSAPublicKey(t, &ecKey.PublicKey, "ssh:")

	skFields := []byte{0x01, 0x00, 0x00, 0x00, 0x2a}
	sig := func(pub ssh.PublicKey, rest []byte) *ssh.Signature {
		format := pub.Type()
		if cert, ok := pub.(*ssh.Certificate); ok {
			format = cert.Key.Type()
		}
		return &ssh.Signature{Format: format, Rest: rest}
	}
	edCert, skEdCert, skECCert := newCert(t, ed), newCert(t, skEd), newCert(t, skEC)

	tests := []struct {
		name string
		pub  ssh.PublicKey
		sig  *ssh.Signature
		err  error
	}{
		{"no trailing data", ed, sig(ed, nil), nil},
		{"ed25519 with trailing data", ed, sig(ed, skFields), ErrMalformedSignature},
		{"ed25519 certificate with trailing data", edCert, sig(edCert, skFields), ErrMalformedSignature},
		{"sk-ed25519 with flags and counter", skEd, sig(skEd, skFields), nil},
		{"sk-ecdsa-p256 with flags and counter", skEC, sig(skEC, skFields), nil},
		{"sk-ed25519 certificate with flags and counter", skEdCert, sig(skEdCert, skFields), nil},
		{"sk-ecdsa-p256 certificate with flags and counter", skECCert, sig(skECCert, skFields), nil},
		{"sk-ed25519 without flags and counter", skEd, sig(skEd, nil), ErrMalformedSignature},
		{"sk-ed25519 with trailing data", skEd, sig(skEd, append(skFields, 0xff)), ErrMalformedSignature},
		{"sk-ecdsa-p256 certificate with trailing data", skECCert, sig(skECCert, append(skFields, 0xff)), ErrMalformedSignature},
		// A webauthn signature carries more data after the signature, but is
		// not supported by golang.org/x/crypto/ssh.
		{"sk-ecdsa-p256 webauthn", skEC, &ssh.Signature{Format: "webauthn-sk-ecdsa-sha2-nistp256@openssh.com", Rest: append(skFields, 0xff)}, ErrUnsupportedSignatureFormat},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertErrorIs(t, checkSignature(tt.pub, tt.sig), tt.err)
		})
	}
}

// Security key public keys cannot be created from a crypto.PublicKey, so the
// helpers below parse them from their wire format instead.

// newSKEd25519PublicKey returns the sk-ed25519 public key for pub.
func newSKEd25519PublicKey(t *testing.T, pub ed25519.PublicKey, application string) ssh.PublicKey {
	t.Helper()

	k, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name        string
		KeyBytes    []byte
		Application string
	}{ssh.KeyAlgoSKED25519, pub, application}))
	assert.NoError(t, err)
	return k
}

// newSKECDSAPublicKey returns the sk-ecdsa-p256 public key for pub.
func newSKECDSAPublicKey(t *testing.T, pub *ecdsa.PublicKey, application string) ssh.PublicKey {
	t.Helper()

	ecdhPub, err := pub.ECDH()
	assert.NoError(t, err)
	k, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name        string
		ID          string
		Key         []byte
		Application string
	}{ssh.KeyAlgoSKECDSA256, "nistp256", ecdhPub.Bytes(), application}))
	assert.NoError(t, err)
	return k
}

// TestNamespaceNUL checks that a signature whose namespace contains a NUL
// byte is refused, as ssh-keygen refuses it, even when its signature over
// that namespace is valid. ssh-keygen ignores a single trailing NUL byte,
// which this package refuses too.
func TestNamespaceNUL(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	msg := []byte("hello")
	mh := sha512.Sum512(msg)

	// sign signs msg in namespace signedNS as Sign does, without checking
	// it, and encodes the signature with namespace ns.
	sign := func(t *testing.T, signedNS, ns string) (*Signature, []byte) {
		t.Helper()
		sig, err := signer.Sign(rand.Reader, signedData{
			Namespace:     signedNS,
			HashAlgorithm: HashSHA512.String(),
			Hash:          string(mh[:]),
		}.Marshal())
		require.NoError(t, err)
		s := &Signature{
			Version:       sigVersion,
			PublicKey:     signer.PublicKey(),
			Namespace:     ns,
			HashAlgorithm: HashSHA512,
			Signature:     sig,
		}
		return s, s.Marshal()
	}

	// checkNovalidate runs "ssh-keygen -Y check-novalidate" on the
	// signature b of msg in namespace "file".
	checkNovalidate := func(t *testing.T, b []byte) (output string, code int) {
		t.Helper()
		r := sshkeygen.New(t)
		path := r.WriteFile("sig", pem.EncodeToMemory(&pem.Block{Type: PEMType, Bytes: b}))
		stdout, stderr, code := r.Run(msg, "-Y", "check-novalidate", "-n", "file", "-s", path)
		return stdout + stderr, code
	}

	// refused checks that this package refuses s and b.
	refused := func(t *testing.T, s *Signature, b []byte) {
		t.Helper()
		got, err := ParseSignature(b)
		assert.ErrorIs(t, err, ErrInvalidNamespace)
		assert.ErrorIs(t, err, ErrMalformedSignature)
		assert.Nil(t, got)

		for _, ns := range []string{s.Namespace, "file"} {
			err = Verify(bytes.NewReader(msg), s, signer.PublicKey(), HashSHA512, ns)
			assert.ErrorIs(t, err, ErrInvalidNamespace, "%q", ns)
			assert.ErrorIs(t, err, ErrMalformedSignature, "%q", ns)
		}
	}

	for _, ns := range []string{"file\x00other", "\x00file", "file\x00\x00"} {
		t.Run(fmt.Sprintf("%q", ns), func(t *testing.T) {
			s, b := sign(t, ns, ns)
			refused(t, s, b)

			out, code := checkNovalidate(t, b)
			assert.NotEqual(t, 0, code)
			assert.Contains(t, out, "invalid format")
		})
	}

	t.Run("single trailing NUL byte", func(t *testing.T) {
		// ssh-keygen ignores the NUL byte, and accepts a signature made in
		// namespace "file". This package is stricter.
		s, b := sign(t, "file", "file\x00")
		refused(t, s, b)

		out, code := checkNovalidate(t, b)
		assert.Equal(t, 0, code, out)
		assert.Contains(t, out, `Good "file" signature`)
	})

	t.Run("control", func(t *testing.T) {
		s, b := sign(t, "file", "file")

		got, err := ParseSignature(b)
		require.NoError(t, err)
		assert.NoError(t, Verify(bytes.NewReader(msg), got, signer.PublicKey(), HashSHA512, "file"))
		assert.NoError(t, Verify(bytes.NewReader(msg), s, signer.PublicKey(), HashSHA512, "file"))

		out, code := checkNovalidate(t, b)
		assert.Equal(t, 0, code, out)
	})
}
