package sshsig

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/hiddeco/sshsig/internal/sshkeygen"
)

const parityNamespace = "file"

var parityMessage = []byte("hi\n")

type parityCase struct {
	name string
	// stricter, if not empty, describes the difference where Verify
	// refuses a signature ssh-keygen accepts.
	stricter string
	// varies marks a stricter case that ssh-keygen accepts or refuses
	// depending on its build: Verify must refuse, and ssh-keygen may do
	// either.
	varies bool
	// build returns the signature in wire format.
	build func(t testing.TB) []byte
	// err is nil if Verify accepts the signature, or the error it refuses
	// it with (errRefused for any error).
	err error
	// reason is part of the output of ssh-keygen when it refuses the
	// signature.
	reason string
}

// The differences of the stricter keyTypeCases: what
// golang.org/x/crypto/ssh refuses to parse or verify.
const (
	stricterExponent = "an RSA exponent over 24 bits is refused"
	stricterPresence = "a security key signature without the user-presence flag is refused"
)

// keyTypeStricter are the keyTypeCases that Verify refuses and ssh-keygen
// accepts, or, for keyTypeVaries, may accept, with the difference.
var keyTypeStricter = map[string]string{
	"rsa exponent 1":                  "an RSA exponent of 1 is refused",
	"rsa exponent 2^25+1":             stricterExponent,
	"rsa exponent 2^33+1":             stricterExponent,
	"sk-ed25519, flags 0":             stricterPresence,
	"sk-ed25519, flags 4":             stricterPresence,
	"sk-ecdsa, flags 0":               stricterPresence,
	"rsa exponent 2^25+1 certificate": stricterExponent,
	"rsa exponent 2^33+1 certificate": stricterExponent,
	// RSA CA keys with such an exponent.
	"certificate from rsa exponent 2^25+1 CA": stricterExponent,
	"sk-ed25519 certificate, flags 0":         stricterPresence,
	"sk-ecdsa certificate, flags 0":           stricterPresence,
	// Security key CA signatures without the flag.
	"certificate from sk-ed25519 CA, flags 0": stricterPresence,
	"certificate from sk-ecdsa CA, flags 0":   stricterPresence,
}

// keyTypeVaries are the keyTypeStricter cases that ssh-keygen accepts
// or refuses depending on its build.
var keyTypeVaries = map[string]bool{
	// Any value is its own signature under exponent 1. ssh-keygen built
	// with OpenSSL accepts it; built with LibreSSL, it refuses it as an
	// incorrect signature.
	"rsa exponent 1": true,
}

// keyTypeReasons are the reasons ssh-keygen gives for refusing a keyTypeCase.
var keyTypeReasons = map[string]string{
	"rsa 1023 bits":                                 "Invalid key length",
	"rsa 16385 bits":                                "invalid format",
	"rsa 2048 bits, ssh-rsa":                        "unsupported RSA signature algorithm ssh-rsa",
	"dsa":                                           "unknown or unsupported key type",
	"ml-dsa-44":                                     "unknown or unsupported key type",
	"ml-dsa-65":                                     "unknown or unsupported key type",
	"ml-dsa-87":                                     "unknown or unsupported key type",
	"rsa 1023 bits certificate":                     "Invalid key length",
	"rsa 16385 bits certificate":                    "invalid format",
	"dsa certificate":                               "unknown or unsupported key type",
	"ml-dsa-44 certificate":                         "unknown or unsupported key type",
	"ml-dsa-65 certificate":                         "unknown or unsupported key type",
	"ml-dsa-87 certificate":                         "unknown or unsupported key type",
	"certificate from rsa 1023 bits CA":             "invalid certificate signing key",
	"certificate from rsa 16385 bits CA":            "invalid certificate signing key",
	"certificate from dsa CA":                       "invalid certificate signing key",
	"certificate from ml-dsa-44 CA":                 "invalid certificate signing key",
	"rsa negative modulus":                          "invalid format",
	"rsa zero modulus":                              "Invalid key length",
	"certificate from rsa CA with negative modulus": "invalid certificate signing key",
}

// stricterOptionOrder is the difference of the stricter certCases:
// options golang.org/x/crypto/ssh refuses to parse.
const stricterOptionOrder = "certificate options out of lexical order, or repeated, are refused"

// certStricter are the certCases that ssh-keygen accepts and Verify
// refuses, with the difference.
var certStricter = map[string]string{
	"extensions out of lexical order, signed as listed": stricterOptionOrder,
	"duplicate extension, signed as listed":             stricterOptionOrder,
}

// certReasons are the reasons ssh-keygen gives for refusing a certCase,
// where it is not "incorrect signature".
var certReasons = map[string]string{
	"certificate type 3": "unknown/unsupported certificate type",
}

func parityCases() []parityCase {
	var cases []parityCase
	for _, c := range keyTypeCases() {
		p := parityCase{name: c.name, err: c.err, stricter: keyTypeStricter[c.name], reason: keyTypeReasons[c.name],
			varies: keyTypeVaries[c.name],
			build:  func(t testing.TB) []byte { return signatureBlob(c.key(t), parityNamespace, parityMessage) }}
		cases = append(cases, p)
	}
	for _, c := range certCases() {
		p := parityCase{name: c.name, err: c.err, stricter: certStricter[c.name], reason: certReasons[c.name],
			build: func(t testing.TB) []byte { return signatureBlob(c.key(t), parityNamespace, parityMessage) }}
		if c.err != nil && p.reason == "" {
			p.reason = "incorrect signature"
		}
		cases = append(cases, p)
	}
	return cases
}

// TestParity_Verify checks Verify against ssh-keygen -Y check-novalidate,
// which verifies a signature with its own key: Verify called with
// sig.PublicKey and sig.HashAlgorithm.
func TestParity_Verify(t *testing.T) {
	sshkeygen.New(t) // skip, or fail, before building anything
	for _, c := range parityCases() {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := sshkeygen.New(t)
			b := c.build(t)
			goErr := verifyBlob(b, parityNamespace, parityMessage)
			assertVerdict(t, goErr, c.err)

			path := r.WriteFile("sig", pem.EncodeToMemory(&pem.Block{Type: PEMType, Bytes: b}))
			stdout, stderr, code := r.Run(parityMessage, "-Y", "check-novalidate", "-n", parityNamespace, "-s", path)
			out := stdout + stderr
			if c.stricter != "" {
				require.Error(t, c.err, "stricter (%s): Verify refuses", c.stricter)
				if c.varies {
					t.Logf("%s: ssh-keygen exit status %d: %s", c.stricter, code, out)
				} else {
					assert.Equal(t, 0, code, "stricter (%s): ssh-keygen accepts: %s", c.stricter, out)
				}
				return
			}
			assert.Equal(t, c.err == nil, code == 0, "ssh-keygen verdict (rc=%d): %s", code, out)
			if code != 0 && c.reason != "" {
				assert.Contains(t, out, c.reason)
			}
		})
	}
}

// TestParity_HybridMLDSA checks a signature by an ML-DSA-44 and Ed25519
// hybrid key, made by ssh-keygen 10.6 over parityMessage in
// parityNamespace. OpenSSH 10.6 enabled the key type; sshsig does not
// support it.
func TestParity_HybridMLDSA(t *testing.T) {
	const stricter = "a signature by a hybrid ML-DSA key is refused"
	b, err := os.ReadFile(filepath.Join("testdata", "mldsa44-ed25519.sig"))
	require.NoError(t, err)
	_, err = Unarmor(b)
	require.ErrorIs(t, err, ErrUnsupportedKeyType)

	// Before 10.6, ssh-keygen refuses the key type too: there is no
	// difference to check.
	r := sshkeygen.New(t)
	if major, minor := r.Version(); major < 10 || (major == 10 && minor < 6) {
		return
	}
	path := r.WriteFile("sig", b)
	stdout, stderr, code := r.Run(parityMessage, "-Y", "check-novalidate", "-n", parityNamespace, "-s", path)
	assert.Equal(t, 0, code, "stricter (%s): ssh-keygen accepts: %s", stricter, stdout+stderr)
}
