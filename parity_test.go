package sshsig

import (
	"bytes"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh/agent"

	"github.com/hiddeco/sshsig/allowedsigners"
	"github.com/hiddeco/sshsig/internal/composite"
	"github.com/hiddeco/sshsig/internal/sshkeygen"
	"github.com/hiddeco/sshsig/krl"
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
	stricterSHA1CA   = `an "ssh-rsa" CA signature is refused in FIPS 140-3 mode`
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
	// An "ssh-rsa" CA signature, in FIPS 140-3 mode.
	"certificate from rsa 2048 bits CA, ssh-rsa": inFIPSMode(stricterSHA1CA),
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

// TestParity_HybridMLDSA checks signatures that ssh-keygen makes with a
// hybrid ML-DSA-44 and Ed25519 key, with certificates of one, and with
// certificates from one. ssh-keygen accepts each with
// “ssh-keygen -Y check-novalidate” and “ssh-keygen -Y verify”, and so do
// Verify and VerifyAllowed. It needs OpenSSH 10.6, which enabled the key
// type, and Go 1.27: TestHybridMLDSA and TestHybridMLDSACertificates
// check the refusal before. FindPrincipals agrees with
// “ssh-keygen -Y find-principals”, and VerifyAllowed with
// “ssh-keygen -Y verify -r” on a key list that lists the signing key, or
// the certificate signed with, and on one that lists another key.
func TestParity_HybridMLDSA(t *testing.T) {
	r := sshkeygen.New(t)
	r.SkipBefore(10, 6)
	if !composite.Supported() {
		t.Skip("hybrid ML-DSA keys are not supported")
	}
	hybrid, _ := r.GenerateKey("hybrid", "mldsa44-ed25519")
	hybrid2, _ := r.GenerateKey("hybrid2", "mldsa44-ed25519")
	other, _ := r.GenerateKey("other", "mldsa44-ed25519")
	hybridCA, _ := r.GenerateKey("hybrid-ca", "mldsa44-ed25519")
	edCA, _ := r.GenerateKey("ed-ca", "ed25519")
	ed, _ := r.GenerateKey("ed", "ed25519")
	// pubLine returns the public key line of the key at priv.
	pubLine := func(priv string) string {
		b, err := os.ReadFile(priv + ".pub")
		require.NoError(t, err)
		return strings.TrimSpace(string(b))
	}
	// certify certifies the key at priv for principal "a@x" with the CA
	// at caPriv, and returns the path to sign with. x/crypto parses
	// none of these certificates, so Runner.SignCert cannot be used.
	certify := func(caPriv, priv string) string {
		_, stderr, code := r.Run(nil, "-q", "-s", caPriv, "-I", "id", "-n", "a@x", priv+".pub")
		require.Equal(t, 0, code, stderr)
		return priv + "-cert.pub"
	}

	tests := []struct {
		name string
		// key is the private key or certificate to sign with.
		key string
		// plain is the private key of the signing key.
		plain string
		// allowed is the allowed signers entry, without the principal.
		allowed string
	}{
		{
			name:    "hybrid key",
			key:     hybrid,
			plain:   hybrid,
			allowed: pubLine(hybrid),
		},
		{
			name:    "certificate of a hybrid key",
			key:     certify(edCA, hybrid),
			plain:   hybrid,
			allowed: "cert-authority " + pubLine(edCA),
		},
		{
			name:    "certificate from a hybrid CA",
			key:     certify(hybridCA, ed),
			plain:   ed,
			allowed: "cert-authority " + pubLine(hybridCA),
		},
		{
			name:    "certificate of a hybrid key from a hybrid CA",
			key:     certify(hybridCA, hybrid2),
			plain:   hybrid2,
			allowed: "cert-authority " + pubLine(hybridCA),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sigPath := r.Sign(tt.key, parityNamespace, parityMessage)
			allowed := "a@x " + tt.allowed + "\n"
			allowedPath := r.WriteFile("allowed_signers", []byte(allowed))
			stdout, stderr, code := r.Run(parityMessage, "-Y", "check-novalidate", "-n", parityNamespace, "-s", sigPath)
			assert.Equal(t, 0, code, "ssh-keygen -Y check-novalidate: %s", stdout+stderr)
			stdout, stderr, code = r.Run(parityMessage, "-Y", "verify", "-f", allowedPath, "-I", "a@x",
				"-n", parityNamespace, "-s", sigPath)
			assert.Equal(t, 0, code, "ssh-keygen -Y verify: %s", stdout+stderr)

			b, err := os.ReadFile(sigPath)
			require.NoError(t, err)
			sig, err := Unarmor(b)
			require.NoError(t, err)
			assert.NoError(t, Verify(bytes.NewReader(parityMessage), sig, sig.PublicKey, sig.HashAlgorithm, parityNamespace))
			list, err := allowedsigners.ParseAll(strings.NewReader(allowed), nil)
			require.NoError(t, err)
			res, err := VerifyAllowed(bytes.NewReader(parityMessage), sig, VerifyOptions{
				AllowedSigners: list,
				Principal:      "a@x",
				Namespace:      parityNamespace,
			})
			require.NoError(t, err)
			assert.Equal(t, "a@x", res.Principal)

			stdout, stderr, code = r.Run(nil, "-Y", "find-principals", "-f", allowedPath, "-s", sigPath)
			require.Equal(t, 0, code, "ssh-keygen -Y find-principals: %s", stdout+stderr)
			principals, err := list.FindPrincipals(sig.PublicKey, time.Time{})
			require.NoError(t, err)
			assert.Equal(t, strings.Fields(stdout), principals)

			for _, rev := range []struct {
				name, line string
				revoked    bool
			}{
				{name: "signing key", line: pubLine(tt.plain), revoked: true},
				{name: "certificate", line: pubLine(strings.TrimSuffix(tt.key, ".pub")), revoked: true},
				{name: "other key", line: pubLine(other), revoked: false},
			} {
				revPath := r.WriteFile("revoked", []byte(rev.line+"\n"))
				_, _, code := r.Run(parityMessage, "-Y", "verify", "-f", allowedPath, "-I", "a@x",
					"-n", parityNamespace, "-s", sigPath, "-r", revPath)
				assert.Equal(t, rev.revoked, code != 0, "ssh-keygen -Y verify -r (%s)", rev.name)
				k, err := krl.Parse([]byte(rev.line + "\n"))
				require.NoError(t, err)
				_, err = VerifyAllowed(bytes.NewReader(parityMessage), sig, VerifyOptions{
					AllowedSigners: list,
					IsRevoked:      k.IsRevoked,
					Principal:      "a@x",
					Namespace:      parityNamespace,
				})
				assert.Equal(t, rev.revoked, errors.Is(err, ErrRevoked), "VerifyAllowed (%s): %v", rev.name, err)
			}
		})
	}
}

// TestParity_HybridMLDSAAgent checks Sign with an SSH agent that holds a
// hybrid ML-DSA-44 and Ed25519 key made by ssh-keygen, the way a Go
// program signs with one: x/crypto cannot load the private key. ssh-keygen
// accepts the signature, and Verify accepts it with the key the Signature
// holds. It needs OpenSSH 10.6 and hybrid key support.
func TestParity_HybridMLDSAAgent(t *testing.T) {
	r := sshkeygen.New(t)
	r.SkipBefore(10, 6)
	if !composite.Supported() {
		t.Skip("hybrid ML-DSA keys are not supported")
	}
	priv, _ := r.GenerateKey("hybrid", "mldsa44-ed25519")
	conn, err := net.Dial("unix", r.StartAgent(priv))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	signers, err := agent.NewClient(conn).Signers()
	require.NoError(t, err)
	require.Len(t, signers, 1)

	sig, err := Sign(bytes.NewReader(parityMessage), signers[0], HashSHA512, parityNamespace)
	require.NoError(t, err)
	assert.NoError(t, Verify(bytes.NewReader(parityMessage), sig, sig.PublicKey, HashSHA512, parityNamespace))
	path := r.WriteFile("agent.sig", Armor(sig))
	stdout, stderr, code := r.Run(parityMessage, "-Y", "check-novalidate", "-n", parityNamespace, "-s", path)
	assert.Equal(t, 0, code, "ssh-keygen -Y check-novalidate: %s", stdout+stderr)
}
