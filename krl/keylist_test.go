package krl

import (
	"slices"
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
	goCertTmpl := certTemplate(readKey(t, "user.pub"))
	goCertBlob := signedCertBlob(t, goCertTmpl, testSigner(t), nil)
	goCertType := goCertTmpl.Type()
	goCert := keyLine(goCertType, goCertBlob)
	// ca-rsa.pub issued user3-cert.pub.
	rsaCA := readKey(t, "ca-rsa.pub")
	rsaCACert := signedCertBlob(t, certTemplate(rsaCA), testSigner(t), nil)

	type listCase struct {
		name    string
		in      string
		revoked []string // subjects revoked, out of testdata subjects
		wantErr error
	}
	cases := []listCase{
		{"mixed", "# c\n\n  " + user + " alice@host\r\n\t" + other + " # x\r\n", []string{"user.pub", "user-cert.pub", "other.pub", "other-cert.pub"}, nil},
		{"no final newline", user, []string{"user.pub", "user-cert.pub"}, nil},
		{"final CR", user + "\r", []string{"user.pub", "user-cert.pub"}, nil},
		{"comment without newline", user + "\n# c", []string{"user.pub", "user-cert.pub"}, nil},
		{"empty", "", nil, nil},
		{"only comments and blanks", "\n  \n# c\n", nil, nil},
		{"NUL starts a line", user + "\n\x00" + other + "\n", []string{"user.pub", "user-cert.pub"}, nil},
		{"garbage", user + "\ngarbage line\n", nil, ErrMalformed},
		{"garbage first", "garbage line\n" + user + "\n", nil, ErrMalformed},
		{"options", "no-touch-required " + user + "\n", nil, ErrMalformed},
		{"principal", "alice " + user + "\n", nil, ErrMalformed},
		{"lone CR line", user + "\r\n\r\n", nil, ErrMalformed},
		{"CR inside line", user + "\rX\n", nil, ErrMalformed},
		{"CR in comment", other + " c\rX\n", []string{"other.pub", "other-cert.pub"}, nil},
		{"VT and FF inside base64", user[:30] + "\v" + user[30:40] + "\f" + user[40:], []string{"user.pub", "user-cert.pub"}, nil},
		{"VT in key type", strings.Replace(user, " ", "\v ", 1), nil, ErrMalformed},
		{"whitespace-only base64 before comment", strings.Replace(user, " ", " \v\f ", 1), nil, ErrMalformed},
		{"declared key type mismatch", strings.Replace(user, "ssh-ed25519", "ssh-rsa", 1), nil, ErrMalformed},
		{"nonzero unused bits before single padding", user + "\n" + badTwoPadBits, nil, ErrMalformed},
		{"nonzero unused bits before double padding", user + "\n" + badFourPadBits, nil, ErrMalformed},
		{"CR starts base64", strings.Replace(user, " ", " \r", 1) + "\n", []string{"user.pub", "user-cert.pub"}, nil},
		{"CR inside base64", user[:30] + "\r" + user[30:] + "\n", []string{"user.pub", "user-cert.pub"}, nil},
		{"CRs inside base64", user[:30] + "\r\r" + user[30:] + " c\r\n", []string{"user.pub", "user-cert.pub"}, nil},
		{"CR after type", strings.Replace(user, " ", "\r ", 1) + "\n", nil, ErrMalformed},
		{"CR as separator", strings.Replace(user, " ", "\r", 1) + "\n", nil, ErrMalformed},
		{"leading CR", "\r" + user + "\n", nil, ErrMalformed},
		{"CR as base64 field", strings.Replace(user, " ", " \r ", 1) + "\n", nil, ErrMalformed},
		{"CR CR LF", other + "\r\r\n", []string{"other.pub", "other-cert.pub"}, nil},
		{"CR CR LF in comment", other + " c\r\r\n", []string{"other.pub", "other-cert.pub"}, nil},
		{"BOM", "\xef\xbb\xbf" + user + "\n", nil, ErrMalformed},
		{"bad base64", "ssh-ed25519 AAAA!!!!\n", nil, ErrMalformed},
		{"fingerprint", "SHA256:abc\n", nil, ErrMalformed},
		{"long line", strings.Repeat("x", 100000) + "\n", nil, ErrMalformed},
		{"certificate", userCert + "\n", []string{"user.pub", "user-cert.pub"}, nil},
		{"CA key", ca + "\n", []string{"user-cert.pub", "other-cert.pub"}, nil},
		{"RSA negative modulus after a valid key", user + "\n" + keyLine(ssh.KeyAlgoRSA, negativeRSABlob), nil, ErrMalformed},
		{"RSA zero modulus before a valid key", keyLine(ssh.KeyAlgoRSA, rsaModulusBlob(nil)) + "\n" + user, []string{"user.pub", "user-cert.pub"}, nil},
		{"RSA 512-bit key", keyLine(ssh.KeyAlgoRSA, rsaBlobE(512, e65537)) + "\n", nil, nil},
		{"RSA 16384-bit key", keyLine(ssh.KeyAlgoRSA, rsaBlobE(16384, e65537)) + "\n", nil, nil},
		{"RSA 16385-bit key", keyLine(ssh.KeyAlgoRSA, rsaBlobE(16385, e65537)) + "\n", nil, ErrMalformed},
		// x/crypto cannot parse these keys and IsRevoked reports them as
		// revoked, so the lines are checked and skipped.
		{"RSA key with exponent 4 before a valid key", keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{4})) + "\n" + user, []string{"user.pub", "user-cert.pub"}, nil},
		{"RSA key with exponent 2^25+1", keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{2, 0, 0, 1})) + "\n", nil, nil},
		{"RSA key with exponent 2^33+1", keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{2, 0, 0, 0, 1})) + "\n", nil, nil},
		{"RSA key with empty exponent", keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, nil)) + "\n", nil, nil},
		{"RSA key with exponent 1", keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{1})) + "\n", nil, nil},
		{"RSA key with negative exponent", keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{0x80, 0, 1})) + "\n", nil, ErrMalformed},
		{"RSA key with exponent 4 and 16385 bits", keyLine(ssh.KeyAlgoRSA, rsaBlobE(16385, []byte{4})) + "\n", nil, ErrMalformed},
		{"RSA key with exponent 4 and trailing data", keyLine(ssh.KeyAlgoRSA, cat(rsaBlobE(2048, []byte{4}), []byte{0})) + "\n", nil, ErrMalformed},
		{"certificate signed in Go", goCert + "\n", []string{"user.pub", "user-cert.pub"}, nil},
		{"certificate with flipped signature", keyLine(goCertType, flip(goCertBlob, -1, 0x01)) + "\n", nil, ErrMalformed},
		{"certificate from DSA CA", certLine(t, certTemplate(readKey(t, "other.pub")), testDSA(t)) + "\n", nil, ErrMalformed},
		{"certificate of RSA 16385-bit key", certLine(t, certTemplate(newRawRSA(16385, e65537)), testSigner(t)) + "\n", nil, ErrMalformed},
		{"certificate from RSA 16385-bit CA", string(readTestdata(t, "rsa16385-ca-cert.pub")), nil, ErrMalformed},
		{"certificate from certificate CA", certLine(t, certTemplate(readKey(t, "other.pub")), testCertSigner(t)) + "\n", nil, ErrMalformed},
		{"RSA negative modulus", keyLine(ssh.KeyAlgoRSA, negativeRSABlob), nil, ErrMalformed},
		{"DSA key", pubLine(testDSA(t).PublicKey()), nil, ErrUnsupported},
		{"DSA certificate", dsaCertLine(t, testSigner(t)), nil, ErrUnsupported},
		{"unsupported wire algorithm", keyLine("ssh-unknown", cat(str([]byte("ssh-unknown")), str(nil))), nil, ErrUnsupported},
		{"certificate from RSA 1023-bit CA", certLine(t, certTemplate(readKey(t, "user.pub")), testRSA(t, 1023, ssh.KeyAlgoRSASHA256)), nil, ErrUnsupported},
		{"certificate from RSA CA with exponent 2^25+1", certLine(t, certTemplate(readKey(t, "user.pub")), testRSAExp(t, 1<<25+1)), nil, ErrMalformed},
		// An RSA key, or a certificate of it, under the name of a signature
		// algorithm.
		{"RSA alias " + ssh.KeyAlgoRSASHA256, keyLine(ssh.KeyAlgoRSASHA256, rsaCA.Marshal()), []string{"user3-cert.pub"}, nil},
		{"RSA alias " + ssh.KeyAlgoRSASHA512, keyLine(ssh.KeyAlgoRSASHA512, rsaCA.Marshal()), []string{"user3-cert.pub"}, nil},
		{"RSA alias " + ssh.CertAlgoRSASHA256v01, keyLine(ssh.CertAlgoRSASHA256v01, rsaCACert), []string{"user3-cert.pub"}, nil},
		{"RSA alias " + ssh.CertAlgoRSASHA512v01, keyLine(ssh.CertAlgoRSASHA512v01, rsaCACert), []string{"user3-cert.pub"}, nil},
	}
	for _, c := range listedCertificates {
		cert := certTemplate(readKey(t, "user.pub"))
		c.set(cert)
		row := listCase{name: "certificate with " + c.name, in: certLine(t, cert, testSigner(t)), wantErr: ErrMalformed}
		if c.accepted {
			row.revoked, row.wantErr = []string{"user.pub", "user-cert.pub"}, nil
		}
		cases = append(cases, row)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wire := []byte(c.in)
			k, err := ParseKeyList(wire)
			assert.Equal(t, c.in, string(wire), "input changed")
			if c.wantErr != nil {
				require.ErrorIs(t, err, c.wantErr)
				if c.wantErr == ErrMalformed {
					assert.NotErrorIs(t, err, ErrUnsupported)
				} else {
					assert.NotErrorIs(t, err, ErrMalformed)
				}
				assert.Nil(t, k)
				return
			}
			require.NoError(t, err)
			for _, s := range subjects {
				assert.Equal(t, slices.Contains(c.revoked, s), k.IsRevoked(readKey(t, s)), s)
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
	user, other := readKey(t, "user.pub"), readKey(t, "other.pub")
	for _, tc := range []struct {
		name    string
		in      []byte
		revoked bool // whether user.pub is revoked; other.pub never is
		wantErr error
	}{
		{"binary", readTestdata(t, "key.krl"), true, nil},
		{"text", []byte(authorizedKey(user) + "\n"), true, nil},
		{"empty", nil, false, nil},
		{"magic then garbage", []byte("SSHKRL\n\x00xy"), false, ErrMalformed},
		{"magic only", []byte("SSHKRL\n\x00"), false, ErrMalformed},
		{"short text is a key list", []byte("SSHKRL"), false, ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, err := Parse(tc.in)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Nil(t, k)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.revoked, k.IsRevoked(user), "user.pub")
			assert.False(t, k.IsRevoked(other), "other.pub")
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
