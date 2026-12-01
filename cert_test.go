package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// nonMinimalE re-encodes e = 65537 as the non-minimal mpint 00 01 00 01
// in the only RSA key string of a certificate body, which x/crypto parses
// and Certificate.Marshal never writes.
func nonMinimalE(t testing.TB) func([]byte) []byte {
	return replaceOnce(t, mpint(e65537), str([]byte{0, 1, 0, 1}))
}

// wrappedEmptyExtension re-encodes the extension "permit-pty" with an
// empty value as a value holding an empty string, which ssh-keygen and
// x/crypto accept and Certificate.Marshal never writes.
func wrappedEmptyExtension(t testing.TB) func([]byte) []byte {
	return replaceOnce(t, cat(u32(18), str([]byte("permit-pty")), u32(0)),
		cat(u32(22), str([]byte("permit-pty")), str(u32(0))))
}

// nonMinimalCAE re-encodes e = 65537 of the RSA CA key ca as the
// non-minimal mpint 00 01 00 01, adjusting the CA key string length.
func nonMinimalCAE(t testing.TB, ca ssh.PublicKey) func([]byte) []byte {
	blob := ca.Marshal()
	return replaceOnce(t, str(blob), str(bytes.Replace(blob, mpint(e65537), str([]byte{0, 1, 0, 1}), 1)))
}

// flipLast flips the last bit of b, which in a certificate is in its CA
// signature.
func flipLast(b []byte) []byte {
	b = bytes.Clone(b)
	b[len(b)-1] ^= 0x01
	return b
}

// certCase is a certificate in a signature, for the checks of its CA
// signature.
type certCase struct {
	name string
	key  func(t testing.TB) *testKey
	// err is nil if the signature verifies, or the error it is refused
	// with.
	err error
}

// certOfType returns a certificate of an ed25519 key with cert type typ,
// from an ed25519 CA.
func certOfType(typ uint32) func(t testing.TB) *testKey {
	return func(t testing.TB) *testKey {
		key := newEd25519Key(t)
		c := certTemplate(key.PublicKey())
		c.CertType = typ
		blob := certBlob(t, c, newEd25519Key(t), nil, nil)
		name, _, _ := cutString(blob)
		return &testKey{typ: name, blob: blob, sign: key.sign}
	}
}

// reorderedExtensions returns a certificate of an ed25519 key with the
// extensions "permit-X11-forwarding" and "permit-pty", whose extensions
// field is re-encoded, and CA-signed so, by patch. patch gets the encoding
// of each extension and returns the field's contents in lexical order
// (old) and as re-encoded (new).
func reorderedExtensions(patch func(t testing.TB, x11, pty []byte) (old, new []byte)) func(t testing.TB) *testKey {
	return func(t testing.TB) *testKey {
		key := newEd25519Key(t)
		c := certTemplate(key.PublicKey())
		c.Extensions = map[string]string{"permit-X11-forwarding": "", "permit-pty": ""}
		old, new := patch(t, cat(str([]byte("permit-X11-forwarding")), u32(0)), cat(str([]byte("permit-pty")), u32(0)))
		// The extensions field is a string holding the extensions.
		p := replaceOnce(t, str(old), str(new))
		blob := certBlob(t, c, newEd25519Key(t), p, p)
		name, _, _ := cutString(blob)
		return &testKey{typ: name, blob: blob, sign: key.sign}
	}
}

func certCases() []certCase {
	rsa := func(t testing.TB) *testKey { return newRSAKey(t, 2048, e65537, ssh.KeyAlgoRSASHA512, nil) }
	// patched returns a certificate of key from an ed25519 CA, whose CA
	// signed the bytes changed by signed, and which lists them changed by
	// listed.
	patched := func(key func(t testing.TB) *testKey, signed, listed func(t testing.TB) func([]byte) []byte) func(t testing.TB) *testKey {
		return func(t testing.TB) *testKey {
			var s, l func([]byte) []byte
			if signed != nil {
				s = signed(t)
			}
			if listed != nil {
				l = listed(t)
			}
			return certKey(t, key(t), newEd25519Key(t), s, l)
		}
	}
	ed := func(t testing.TB) *testKey { return newEd25519Key(t) }
	// rsaCA returns a certificate of an ed25519 key from an RSA CA whose
	// key is listed with a non-minimal exponent, signed as listed or
	// over the canonical CA key.
	rsaCA := func(signedAsListed bool) func(t testing.TB) *testKey {
		return func(t testing.TB) *testKey {
			ca := newRSAKey(t, 2048, e65537, ssh.KeyAlgoRSASHA512, nil)
			patch := nonMinimalCAE(t, ca.PublicKey())
			signed := patch
			if !signedAsListed {
				signed = nil
			}
			return certKey(t, newEd25519Key(t), ca, signed, patch)
		}
	}
	// forged returns a certificate of an ed25519 key whose blob is
	// changed by change after it was signed.
	forged := func(change func(t testing.TB, b []byte) []byte) func(t testing.TB) *testKey {
		return func(t testing.TB) *testKey {
			k := certKey(t, newEd25519Key(t), newEd25519Key(t), nil, nil)
			k.blob = change(t, k.blob)
			return k
		}
	}

	return []certCase{
		// Not a certificate: no CA signature covers the encoding.
		{"plain rsa key with non-minimal exponent", func(t testing.TB) *testKey {
			return newRSAKey(t, 2048, e65537, ssh.KeyAlgoRSASHA512, []byte{0, 1, 0, 1})
		}, nil},
		{"rsa key with non-minimal exponent, signed as listed", patched(rsa, nonMinimalE, nonMinimalE), nil},
		{"rsa key with non-minimal exponent, signed canonically", patched(rsa, nil, nonMinimalE), ErrInvalidCertificate},
		{"rsa key listed canonically, signed with non-minimal exponent", patched(rsa, nonMinimalE, nil), ErrInvalidCertificate},
		{"wrapped empty extension value, signed as listed", patched(ed, wrappedEmptyExtension, wrappedEmptyExtension), nil},
		{"wrapped empty extension value, signed canonically", patched(ed, nil, wrappedEmptyExtension), ErrInvalidCertificate},
		{"extension listed canonically, signed wrapped", patched(ed, wrappedEmptyExtension, nil), ErrInvalidCertificate},
		{"rsa CA with non-minimal exponent, signed as listed", rsaCA(true), nil},
		{"rsa CA with non-minimal exponent, signed canonically", rsaCA(false), ErrInvalidCertificate},
		{"flipped CA signature", forged(func(_ testing.TB, b []byte) []byte { return flipLast(b) }), ErrInvalidCertificate},
		{"key ID changed after signing", forged(func(t testing.TB, b []byte) []byte {
			return replaceOnce(t, str([]byte("alice-cert")), str([]byte("Alice-cert")))(b)
		}), ErrInvalidCertificate},
		{name: "host certificate", key: certOfType(ssh.HostCert)},
		{name: "certificate type 3", key: certOfType(3), err: ErrInvalidCertificate},
		// x/crypto refuses to parse options out of lexical order, or
		// repeated; ssh-keygen accepts them when the CA signed them so.
		{name: "extensions out of lexical order, signed as listed", key: reorderedExtensions(func(_ testing.TB, x11, pty []byte) ([]byte, []byte) {
			return cat(x11, pty), cat(pty, x11)
		}), err: ErrMalformedSignature},
		{name: "duplicate extension, signed as listed", key: reorderedExtensions(func(_ testing.TB, x11, pty []byte) ([]byte, []byte) {
			return cat(x11, pty), cat(pty, pty)
		}), err: ErrMalformedSignature},
	}
}

func TestVerify_CertificateSignature(t *testing.T) {
	message := []byte("hi\n")
	for _, c := range certCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			b := signatureBlob(c.key(t), "file", message)
			assertVerdict(t, verifyBlob(b, "file", message), c.err)

			// Marshal and Armor keep the certificate as encoded.
			sig, err := ParseSignature(b)
			if c.err == ErrMalformedSignature {
				assert.ErrorIs(t, err, c.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, b, sig.Marshal())
			got, err := Unarmor(Armor(sig))
			require.NoError(t, err)
			assertVerdict(t, Verify(bytes.NewReader(message), got, got.PublicKey, HashSHA512, "file"), c.err)
		})
	}
}

func TestVerify_ForgedCertificate(t *testing.T) {
	message := []byte("hi\n")
	priv, caPriv := newEd25519Signer(t), newEd25519Signer(t)

	cert := &ssh.Certificate{Key: priv.PublicKey(), CertType: ssh.UserCert,
		ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
	require.NoError(t, cert.SignCert(rand.Reader, caPriv))
	signer, err := ssh.NewCertSigner(cert, priv)
	require.NoError(t, err)
	sig, err := Sign(bytes.NewReader(message), signer, HashSHA512, "file")
	require.NoError(t, err)
	require.NoError(t, Verify(bytes.NewReader(message), sig, sig.PublicKey, HashSHA512, "file"))

	forged := *cert
	forged.Signature = &ssh.Signature{Format: cert.Signature.Format, Blob: flipLast(cert.Signature.Blob)}
	signer, err = ssh.NewCertSigner(&forged, priv)
	require.NoError(t, err)
	sig, err = Sign(bytes.NewReader(message), signer, HashSHA512, "file")
	require.NoError(t, err)
	err = Verify(bytes.NewReader(message), sig, sig.PublicKey, HashSHA512, "file")
	assert.ErrorIs(t, err, ErrInvalidCertificate)
	assert.NotErrorIs(t, err, ErrSignatureMismatch)

	// Also through the wire format.
	got, err := ParseSignature(sig.Marshal())
	require.NoError(t, err)
	assert.ErrorIs(t, Verify(bytes.NewReader(message), got, got.PublicKey, HashSHA512, "file"), ErrInvalidCertificate)
}

// TestVerify_CertificateEncoding checks which encoding of a certificate
// Verify checks the CA signature over: the one in the signature it was
// parsed from, unless PublicKey was replaced, and otherwise the one of
// PublicKey.Marshal.
func TestVerify_CertificateEncoding(t *testing.T) {
	message := []byte("hi\n")
	key := newRSAKey(t, 2048, e65537, ssh.KeyAlgoRSASHA512, nil)
	ca := newEd25519Key(t)
	patch := nonMinimalE(t)
	nonCanonical := certKey(t, key, ca, patch, patch)
	b := signatureBlob(nonCanonical, "file", message)

	sig, err := ParseSignature(b)
	require.NoError(t, err)
	require.NoError(t, Verify(bytes.NewReader(message), sig, sig.PublicKey, HashSHA512, "file"))

	t.Run("built by hand", func(t *testing.T) {
		// Without the bytes it was parsed from, the CA signature is
		// checked over the canonical encoding, which the CA did not sign.
		byHand := &Signature{Version: sig.Version, PublicKey: sig.PublicKey, Namespace: sig.Namespace,
			HashAlgorithm: sig.HashAlgorithm, Signature: sig.Signature}
		err := Verify(bytes.NewReader(message), byHand, byHand.PublicKey, HashSHA512, "file")
		assert.ErrorIs(t, err, ErrInvalidCertificate)
	})

	t.Run("public key replaced", func(t *testing.T) {
		// A certificate of the same key, signed canonically by another CA:
		// the parsed bytes no longer belong to PublicKey.
		other, err := ssh.ParsePublicKey(certKey(t, key, newEd25519Key(t), nil, nil).blob)
		require.NoError(t, err)
		replaced := *sig
		replaced.PublicKey = other
		require.NoError(t, Verify(bytes.NewReader(message), &replaced, other, HashSHA512, "file"))
		parsed, err := ParseSignature(replaced.Marshal())
		require.NoError(t, err)
		require.NoError(t, Verify(bytes.NewReader(message), parsed, other, HashSHA512, "file"))
	})

	t.Run("certificate changed in place", func(t *testing.T) {
		parsed, err := ParseSignature(b)
		require.NoError(t, err)
		cert := parsed.PublicKey.(*ssh.Certificate)
		cert.KeyId = "mallory"
		err = Verify(bytes.NewReader(message), parsed, parsed.PublicKey, HashSHA512, "file")
		assert.ErrorIs(t, err, ErrInvalidCertificate)
	})
}

func newEd25519Signer(t testing.TB) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	s, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	return s
}

// TestSignature_Comparable checks that Signature, which keeps the
// encoding of its key when parsed, stays comparable: this compiles only if
// it is. (At run time, == panics for keys of an uncomparable type, such as
// ed25519 keys, as it did before.)
func TestSignature_Comparable(t *testing.T) {
	assert.True(t, Signature{Namespace: "a"} == Signature{Namespace: "a"})
	assert.Len(t, map[Signature]bool{{Namespace: "a"}: true, {}: true}, 2)
}
