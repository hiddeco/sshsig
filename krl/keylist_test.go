package krl

import (
	"crypto/fips140"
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
	rsaCA := readKey(t, "ca-rsa.pub")
	rsaCACert := signedCertBlob(t, certTemplate(rsaCA), testSigner(t), nil)

	// The subjects a line revokes: a key also revokes its certificates.
	userRevoked := []string{"user.pub", "user-cert.pub"}
	otherRevoked := []string{"other.pub", "other-cert.pub"}

	type listCase struct {
		name string
		in   string
		// revoked are the testdata subjects the list revokes.
		revoked []string
		wantErr error
	}
	cases := []listCase{
		// Lines, comments and line endings.
		{
			name:    "mixed",
			in:      "# c\n\n  " + user + " alice@host\r\n\t" + other + " # x\r\n",
			revoked: slices.Concat(userRevoked, otherRevoked),
		},
		{name: "no final newline", in: user, revoked: userRevoked},
		{name: "final CR", in: user + "\r", revoked: userRevoked},
		{name: "comment without newline", in: user + "\n# c", revoked: userRevoked},
		{name: "empty", in: ""},
		{name: "only comments and blanks", in: "\n  \n# c\n"},
		{name: "NUL starts a line", in: user + "\n\x00" + other + "\n", revoked: userRevoked},
		{name: "garbage", in: user + "\ngarbage line\n", wantErr: ErrMalformed},
		{name: "garbage first", in: "garbage line\n" + user + "\n", wantErr: ErrMalformed},
		{name: "options", in: "no-touch-required " + user + "\n", wantErr: ErrMalformed},
		{name: "principal", in: "alice " + user + "\n", wantErr: ErrMalformed},
		{name: "BOM", in: "\xef\xbb\xbf" + user + "\n", wantErr: ErrMalformed},
		{name: "long line", in: strings.Repeat("x", 100000) + "\n", wantErr: ErrMalformed},

		// Control characters inside a line.
		{name: "lone CR line", in: user + "\r\n\r\n", wantErr: ErrMalformed},
		{name: "CR inside line", in: user + "\rX\n", wantErr: ErrMalformed},
		{name: "CR in comment", in: other + " c\rX\n", revoked: otherRevoked},
		{name: "CR CR LF", in: other + "\r\r\n", revoked: otherRevoked},
		{name: "CR CR LF in comment", in: other + " c\r\r\n", revoked: otherRevoked},
		{name: "CR after type", in: strings.Replace(user, " ", "\r ", 1) + "\n", wantErr: ErrMalformed},
		{name: "CR as separator", in: strings.Replace(user, " ", "\r", 1) + "\n", wantErr: ErrMalformed},
		{name: "leading CR", in: "\r" + user + "\n", wantErr: ErrMalformed},
		{name: "VT in key type", in: strings.Replace(user, " ", "\v ", 1), wantErr: ErrMalformed},

		// The base64 field.
		{name: "CR starts base64", in: strings.Replace(user, " ", " \r", 1) + "\n", revoked: userRevoked},
		{name: "CR inside base64", in: user[:30] + "\r" + user[30:] + "\n", revoked: userRevoked},
		{name: "CRs inside base64", in: user[:30] + "\r\r" + user[30:] + " c\r\n", revoked: userRevoked},
		{
			name:    "CR as base64 field",
			in:      strings.Replace(user, " ", " \r ", 1) + "\n",
			wantErr: ErrMalformed,
		},
		{
			name:    "VT and FF inside base64",
			in:      user[:30] + "\v" + user[30:40] + "\f" + user[40:],
			revoked: userRevoked,
		},
		{
			name:    "whitespace-only base64 before comment",
			in:      strings.Replace(user, " ", " \v\f ", 1),
			wantErr: ErrMalformed,
		},
		{
			name:    "nonzero unused bits before single padding",
			in:      user + "\n" + badTwoPadBits,
			wantErr: ErrMalformed,
		},
		{
			name:    "nonzero unused bits before double padding",
			in:      user + "\n" + badFourPadBits,
			wantErr: ErrMalformed,
		},
		{name: "bad base64", in: "ssh-ed25519 AAAA!!!!\n", wantErr: ErrMalformed},
		{name: "fingerprint", in: "SHA256:abc\n", wantErr: ErrMalformed},

		// Key types.
		{
			name:    "declared key type mismatch",
			in:      strings.Replace(user, "ssh-ed25519", "ssh-rsa", 1),
			wantErr: ErrMalformed,
		},
		{name: "DSA key", in: pubLine(testDSA(t).PublicKey()), wantErr: ErrUnsupported},
		{name: "DSA certificate", in: dsaCertLine(t, testSigner(t)), wantErr: ErrUnsupported},
		{
			name:    "unsupported wire algorithm",
			in:      keyLine("ssh-unknown", cat(str([]byte("ssh-unknown")), str(nil))),
			wantErr: ErrUnsupported,
		},

		// RSA keys.
		{
			name:    "RSA negative modulus",
			in:      keyLine(ssh.KeyAlgoRSA, negativeRSABlob),
			wantErr: ErrMalformed,
		},
		{
			name:    "RSA negative modulus after a valid key",
			in:      user + "\n" + keyLine(ssh.KeyAlgoRSA, negativeRSABlob),
			wantErr: ErrMalformed,
		},
		{
			name:    "RSA zero modulus before a valid key",
			in:      keyLine(ssh.KeyAlgoRSA, rsaModulusBlob(nil)) + "\n" + user,
			revoked: userRevoked,
		},
		{name: "RSA 512-bit key", in: keyLine(ssh.KeyAlgoRSA, rsaBlobE(512, e65537)) + "\n"},
		{name: "RSA 16384-bit key", in: keyLine(ssh.KeyAlgoRSA, rsaBlobE(16384, e65537)) + "\n"},
		{
			name:    "RSA 16385-bit key",
			in:      keyLine(ssh.KeyAlgoRSA, rsaBlobE(16385, e65537)) + "\n",
			wantErr: ErrMalformed,
		},

		// x/crypto cannot parse these keys and IsRevoked reports them as
		// revoked, so the lines are checked and skipped.
		{
			name:    "RSA key with exponent 4 before a valid key",
			in:      keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{4})) + "\n" + user,
			revoked: userRevoked,
		},
		{
			name: "RSA key with exponent 2^25+1",
			in:   keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{2, 0, 0, 1})) + "\n",
		},
		{
			name: "RSA key with exponent 2^33+1",
			in:   keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{2, 0, 0, 0, 1})) + "\n",
		},
		{name: "RSA key with empty exponent", in: keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, nil)) + "\n"},
		{name: "RSA key with exponent 1", in: keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{1})) + "\n"},
		{
			name:    "RSA key with negative exponent",
			in:      keyLine(ssh.KeyAlgoRSA, rsaBlobE(2048, []byte{0x80, 0, 1})) + "\n",
			wantErr: ErrMalformed,
		},
		{
			name:    "RSA key with exponent 4 and 16385 bits",
			in:      keyLine(ssh.KeyAlgoRSA, rsaBlobE(16385, []byte{4})) + "\n",
			wantErr: ErrMalformed,
		},
		{
			name:    "RSA key with exponent 4 and trailing data",
			in:      keyLine(ssh.KeyAlgoRSA, cat(rsaBlobE(2048, []byte{4}), []byte{0})) + "\n",
			wantErr: ErrMalformed,
		},

		// An RSA key, or a certificate of it, under the name of a
		// signature algorithm. ca-rsa.pub issued user3-cert.pub.
		{
			name:    "RSA alias " + ssh.KeyAlgoRSASHA256,
			in:      keyLine(ssh.KeyAlgoRSASHA256, rsaCA.Marshal()),
			revoked: []string{"user3-cert.pub"},
		},
		{
			name:    "RSA alias " + ssh.KeyAlgoRSASHA512,
			in:      keyLine(ssh.KeyAlgoRSASHA512, rsaCA.Marshal()),
			revoked: []string{"user3-cert.pub"},
		},
		{
			name:    "RSA alias " + ssh.CertAlgoRSASHA256v01,
			in:      keyLine(ssh.CertAlgoRSASHA256v01, rsaCACert),
			revoked: []string{"user3-cert.pub"},
		},
		{
			name:    "RSA alias " + ssh.CertAlgoRSASHA512v01,
			in:      keyLine(ssh.CertAlgoRSASHA512v01, rsaCACert),
			revoked: []string{"user3-cert.pub"},
		},

		// Certificates and CA keys.
		{name: "certificate", in: userCert + "\n", revoked: userRevoked},
		{name: "certificate signed in Go", in: goCert + "\n", revoked: userRevoked},
		{name: "CA key", in: ca + "\n", revoked: []string{"user-cert.pub", "other-cert.pub"}},
		{
			name:    "certificate with flipped signature",
			in:      keyLine(goCertType, flip(goCertBlob, -1, 0x01)) + "\n",
			wantErr: ErrMalformed,
		},
		{
			name:    "certificate from DSA CA",
			in:      certLine(t, certTemplate(readKey(t, "other.pub")), testDSA(t)) + "\n",
			wantErr: ErrMalformed,
		},
		{
			name:    "certificate of RSA 16385-bit key",
			in:      certLine(t, certTemplate(newRawRSA(16385, e65537)), testSigner(t)) + "\n",
			wantErr: ErrMalformed,
		},
		{
			name:    "certificate from RSA 16385-bit CA",
			in:      string(readTestdata(t, "rsa16385-ca-cert.pub")),
			wantErr: ErrMalformed,
		},
		{
			name:    "certificate from certificate CA",
			in:      certLine(t, certTemplate(readKey(t, "other.pub")), testCertSigner(t)) + "\n",
			wantErr: ErrMalformed,
		},
		{
			name:    "certificate from RSA 1023-bit CA",
			in:      certLine(t, certTemplate(readKey(t, "user.pub")), testRSA(t, 1023, ssh.KeyAlgoRSASHA256)),
			wantErr: ErrUnsupported,
		},
		{
			name:    "certificate from RSA CA with exponent 2^25+1",
			in:      certLine(t, certTemplate(readKey(t, "user.pub")), testRSAExp(t, 1<<25+1)),
			wantErr: ErrMalformed,
		},
	}
	// golang.org/x/crypto/ssh does not verify an "ssh-rsa" CA signature
	// in FIPS 140-3 mode.
	sha1CA := listCase{
		name:    "certificate from RSA CA, ssh-rsa signature",
		in:      certLine(t, certTemplate(readKey(t, "user.pub")), testRSA(t, 2048, ssh.KeyAlgoRSA)),
		revoked: userRevoked,
	}
	if fips140.Enabled() {
		sha1CA.revoked, sha1CA.wantErr = nil, ErrUnsupported
	}
	cases = append(cases, sha1CA)
	// Certificates whose fields ssh-keygen refuses, or accepts, in a list.
	for _, c := range listedCertificates {
		cert := certTemplate(readKey(t, "user.pub"))
		c.set(cert)
		row := listCase{
			name:    "certificate with " + c.name,
			in:      certLine(t, cert, testSigner(t)),
			wantErr: ErrMalformed,
		}
		if c.accepted {
			row.revoked, row.wantErr = userRevoked, nil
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
