package krl

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// These encode RSA moduli 0x01 and 0x010203 with nonzero unused bits.
// The canonical base64 endings are QE= and Aw==, respectively.
const (
	badTwoPadBits  = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAQF="
	badFourPadBits = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAwECAx=="
)

func TestParseKeyList(t *testing.T) {
	user := authorizedKey(readKey(t, "user.pub"))
	other := authorizedKey(readKey(t, "other.pub"))
	ca := authorizedKey(readKey(t, "ca.pub"))
	userCert := authorizedKey(readKey(t, "user-cert.pub"))
	otherCert := authorizedKey(readKey(t, "other-cert.pub"))
	goCertTmpl := certTemplate(readKey(t, "user.pub"))
	goCertBlob := signedCertBlob(t, goCertTmpl, testSigner(t), nil)
	goCertType := goCertTmpl.Type()
	goCert := keyLine(goCertType, goCertBlob)

	cases := []struct {
		name    string
		in      string
		revoked []string // subjects revoked, out of testdata subjects
		err     bool
	}{
		{"mixed", "# c\n\n  " + user + " alice@host\r\n\t" + other + " # x\r\n", []string{"user.pub", "user-cert.pub", "other.pub", "other-cert.pub"}, false},
		{"no final newline", user, []string{"user.pub", "user-cert.pub"}, false},
		{"final CR", user + "\r", []string{"user.pub", "user-cert.pub"}, false},
		{"comment without newline", user + "\n# c", []string{"user.pub", "user-cert.pub"}, false},
		{"empty", "", nil, false},
		{"only comments and blanks", "\n  \n# c\n", nil, false},
		{"NUL starts a line", user + "\n\x00" + other + "\n", []string{"user.pub", "user-cert.pub"}, false},
		{"garbage", user + "\ngarbage line\n", nil, true},
		{"garbage first", "garbage line\n" + user + "\n", nil, true},
		{"options", "no-touch-required " + user + "\n", nil, true},
		{"principal", "alice " + user + "\n", nil, true},
		{"lone CR line", user + "\r\n\r\n", nil, true},
		{"CR inside line", user + "\rX\n", nil, true},
		{"CR in comment", other + " c\rX\n", []string{"other.pub", "other-cert.pub"}, false},
		{"VT inside base64", user[:30] + "\v" + user[30:], []string{"user.pub", "user-cert.pub"}, false},
		{"FF inside base64", user[:30] + "\f" + user[30:], []string{"user.pub", "user-cert.pub"}, false},
		{"VT in key type", strings.Replace(user, " ", "\v ", 1), nil, true},
		{"whitespace-only base64 before comment", strings.Replace(user, " ", " \v\f ", 1), nil, true},
		{"declared key type mismatch", strings.Replace(user, "ssh-ed25519", "ssh-rsa", 1), nil, true},
		{"nonzero unused bits before single padding", user + "\n" + badTwoPadBits, nil, true},
		{"nonzero unused bits before double padding", user + "\n" + badFourPadBits, nil, true},
		{"CR starts base64", strings.Replace(user, " ", " \r", 1) + "\n", []string{"user.pub", "user-cert.pub"}, false},
		{"CR inside base64", user[:30] + "\r" + user[30:] + "\n", []string{"user.pub", "user-cert.pub"}, false},
		{"CRs inside base64", user[:30] + "\r\r" + user[30:] + " c\r\n", []string{"user.pub", "user-cert.pub"}, false},
		{"CR after type", strings.Replace(user, " ", "\r ", 1) + "\n", nil, true},
		{"CR as separator", strings.Replace(user, " ", "\r", 1) + "\n", nil, true},
		{"leading CR", "\r" + user + "\n", nil, true},
		{"CR as base64 field", strings.Replace(user, " ", " \r ", 1) + "\n", nil, true},
		{"CR CR LF", other + "\r\r\n", []string{"other.pub", "other-cert.pub"}, false},
		{"CR CR LF in comment", other + " c\r\r\n", []string{"other.pub", "other-cert.pub"}, false},
		{"BOM", "\xef\xbb\xbf" + user + "\n", nil, true},
		{"bad base64", "ssh-ed25519 AAAA!!!!\n", nil, true},
		{"fingerprint", "SHA256:abc\n", nil, true},
		{"long line", strings.Repeat("x", 100000) + "\n", nil, true},
		{"certificate", userCert + "\n", []string{"user.pub", "user-cert.pub"}, false},
		{"other certificate", otherCert + "\n", []string{"other.pub", "other-cert.pub"}, false},
		{"CA key", ca + "\n", []string{"user-cert.pub", "other-cert.pub"}, false},
		{"RSA negative modulus after a valid key", user + "\n" + keyLine(ssh.KeyAlgoRSA, negativeRSABlob), nil, true},
		{"RSA zero modulus before a valid key", keyLine(ssh.KeyAlgoRSA, rsaModulusBlob(nil)) + "\n" + user, []string{"user.pub", "user-cert.pub"}, false},
		{"RSA 512-bit key", keyLine(ssh.KeyAlgoRSA, rsaBlobE(512, e65537)) + "\n", nil, false},
		{"RSA 16384-bit key", keyLine(ssh.KeyAlgoRSA, rsaBlobE(16384, e65537)) + "\n", nil, false},
		{"RSA 16385-bit key", keyLine(ssh.KeyAlgoRSA, rsaBlobE(16385, e65537)) + "\n", nil, true},
		// x/crypto cannot parse these keys and IsRevoked reports them as
		// revoked, so the lines are checked and skipped.
		{"RSA key with exponent 4 before a valid key", keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{4})) + "\n" + user, []string{"user.pub", "user-cert.pub"}, false},
		{"RSA key with exponent 2^25+1", keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{2, 0, 0, 1})) + "\n", nil, false},
		{"RSA key with exponent 2^33+1", keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{2, 0, 0, 0, 1})) + "\n", nil, false},
		{"RSA key with empty exponent", keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, nil)) + "\n", nil, false},
		{"RSA key with exponent 1", keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{1})) + "\n", nil, false},
		{"RSA key with negative exponent", keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{0x80, 0, 1})) + "\n", nil, true},
		{"RSA key with exponent 4 and 16385 bits", keyLine(ssh.KeyAlgoRSA, rsaBlobE(16385, []byte{4})) + "\n", nil, true},
		{"RSA key with exponent 4 and trailing data", keyLine(ssh.KeyAlgoRSA, cat(rsaBlobE(2048, []byte{4}), []byte{0})) + "\n", nil, true},
		{"certificate signed in Go", goCert + "\n", []string{"user.pub", "user-cert.pub"}, false},
		{"certificate with flipped signature", keyLine(goCertType, flip(goCertBlob, -1, 0x01)) + "\n", nil, true},
		{"certificate with flipped nonce", keyLine(goCertType, flip(goCertBlob, 40, 0x01)) + "\n", nil, true},
		{"certificate from DSA CA", certLine(t, certTemplate(readKey(t, "other.pub")), testDSA(t)) + "\n", nil, true},
		{"certificate of RSA 16385-bit key", certLine(t, certTemplate(newRawRSA(16385, e65537)), testSigner(t)) + "\n", nil, true},
		{"certificate from RSA 16385-bit CA", string(readTestdata(t, "rsa16385-ca-cert.pub")), nil, true},
		{"certificate from certificate CA", certLine(t, certTemplate(readKey(t, "other.pub")), testCertSigner(t)) + "\n", nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wire := []byte(c.in)
			k, err := ParseKeyList(wire)
			assert.Equal(t, c.in, string(wire), "input changed")
			if c.err {
				require.ErrorIs(t, err, ErrMalformed)
				assert.Nil(t, k)
				assert.Contains(t, err.Error(), "krl: ")
				return
			}
			require.NoError(t, err)
			for _, s := range subjects {
				want := false
				for _, r := range c.revoked {
					want = want || r == s
				}
				assert.Equal(t, want, k.IsRevoked(readKey(t, s)), s)
			}
		})
	}

	t.Run("error names line", func(t *testing.T) {
		_, err := ParseKeyList([]byte(user + "\n\nbad\n"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "line 3")
	})
}

func TestParse(t *testing.T) {
	user := authorizedKey(readKey(t, "user.pub"))

	t.Run("binary", func(t *testing.T) {
		k, err := Parse(readTestdata(t, "key.krl"))
		require.NoError(t, err)
		assert.True(t, k.IsRevoked(readKey(t, "user.pub")))
		assert.False(t, k.IsRevoked(readKey(t, "other.pub")))
	})
	t.Run("text", func(t *testing.T) {
		k, err := Parse([]byte(user + "\n"))
		require.NoError(t, err)
		assert.True(t, k.IsRevoked(readKey(t, "user.pub")))
		assert.False(t, k.IsRevoked(readKey(t, "other.pub")))
	})
	t.Run("empty", func(t *testing.T) {
		k, err := Parse(nil)
		require.NoError(t, err)
		assert.False(t, k.IsRevoked(readKey(t, "user.pub")))
	})
	t.Run("magic then garbage", func(t *testing.T) {
		k, err := Parse([]byte("SSHKRL\n\x00xy"))
		require.ErrorIs(t, err, ErrMalformed)
		assert.Nil(t, k)
	})
	t.Run("magic only", func(t *testing.T) {
		k, err := Parse([]byte("SSHKRL\n\x00"))
		require.ErrorIs(t, err, ErrMalformed)
		assert.Nil(t, k)
	})
	t.Run("short text is a key list", func(t *testing.T) {
		_, err := Parse([]byte("SSHKRL"))
		require.ErrorIs(t, err, ErrMalformed)
	})
}

func TestKeyListPolicyErrors(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		want       error
	}{
		{"DSA key", pubLine(testDSA(t).PublicKey()), ErrUnsupported},
		{"DSA certificate", dsaCertLine(t, testSigner(t)), ErrUnsupported},
		{"unsupported wire algorithm", keyLine("ssh-unknown", cat(str([]byte("ssh-unknown")), str(nil))), ErrUnsupported},
		{"undersized RSA CA", certLine(t, certTemplate(readKey(t, "user.pub")), testRSA(t, 1023, ssh.KeyAlgoRSASHA256)), ErrUnsupported},
		{"negative modulus", keyLine(ssh.KeyAlgoRSA, negativeRSABlob), ErrMalformed},
		{"RSA CA with exponent 2^25+1", certLine(t, certTemplate(readKey(t, "user.pub")), testRSAExp(t, 1<<25+1)), ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, err := ParseKeyList([]byte(tc.line))
			require.Nil(t, k)
			require.ErrorIs(t, err, tc.want)
			if tc.want == ErrUnsupported {
				require.NotErrorIs(t, err, ErrMalformed)
			} else {
				require.NotErrorIs(t, err, ErrUnsupported)
			}
		})
	}
}

var listedCertificates = []struct {
	name     string
	set      func(*ssh.Certificate)
	accepted bool
}{
	{"embedded NUL in ID", func(c *ssh.Certificate) { c.KeyId = "a\x00b" }, false},
	{"terminated ID", func(c *ssh.Certificate) { c.KeyId = "a\x00" }, true},
	{"embedded NUL in principal", func(c *ssh.Certificate) { c.ValidPrincipals = []string{"a\x00b"} }, false},
	{"terminated principal", func(c *ssh.Certificate) { c.ValidPrincipals = []string{"a\x00"} }, true},
	{"256 principals", func(c *ssh.Certificate) { c.ValidPrincipals = make([]string, 256) }, true},
	{"257 principals", func(c *ssh.Certificate) { c.ValidPrincipals = make([]string, 257) }, false},
	{"unknown certificate type", func(c *ssh.Certificate) { c.CertType = 3 }, false},
	{"host certificate", func(c *ssh.Certificate) { c.CertType = ssh.HostCert }, true},
}

func TestKeyListCertificateFields(t *testing.T) {
	subject := readKey(t, "user.pub")
	ca := testSigner(t)
	for _, tc := range listedCertificates {
		t.Run(tc.name, func(t *testing.T) {
			c := certTemplate(subject)
			tc.set(c)
			k, err := ParseKeyList([]byte(certLine(t, c, ca)))
			if tc.accepted {
				require.NoError(t, err)
				require.True(t, k.IsRevoked(subject))
			} else {
				require.ErrorIs(t, err, ErrMalformed)
				require.Nil(t, k)
			}
		})
	}
}

func TestKeyListRSAAliases(t *testing.T) {
	pub := readKey(t, "ca-rsa.pub")
	c := certTemplate(pub)
	signed := signedCertBlob(t, c, testSigner(t), nil)
	for _, tc := range []struct {
		name string
		blob []byte
	}{
		{ssh.KeyAlgoRSASHA256, pub.Marshal()}, {ssh.KeyAlgoRSASHA512, pub.Marshal()},
		{ssh.CertAlgoRSASHA256v01, signed}, {ssh.CertAlgoRSASHA512v01, signed},
	} {
		k, err := ParseKeyList([]byte(keyLine(tc.name, tc.blob)))
		require.NoError(t, err)
		require.True(t, k.IsRevoked(pub))
	}
}
