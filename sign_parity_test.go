package sshsig_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig"
	"github.com/hiddeco/sshsig/internal/sshkeygen"
)

const (
	parityNamespace = "file"
	parityPrincipal = "a@x"
)

var parityMessage = []byte("hi\n")

// parityKeys returns an Ed25519, an ECDSA P-256 and a 1024-bit RSA key.
func parityKeys(t *testing.T) map[string]crypto.Signer {
	t.Helper()
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	// 1024 bits is the smallest size ssh-keygen accepts, and the
	// quickest to generate.
	rs, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	return map[string]crypto.Signer{"ed25519": ed, "ecdsa": ec, "rsa": rs}
}

func authorizedKey(k ssh.PublicKey) string {
	return string(bytes.TrimSuffix(ssh.MarshalAuthorizedKey(k), []byte("\n")))
}

// TestParity_Sign checks that ssh-keygen verifies the signatures Sign
// makes, with either hash algorithm and by a certificate.
func TestParity_Sign(t *testing.T) {
	sshkeygen.New(t) // skip, or fail, before building anything
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ca, err := ssh.NewSignerFromKey(caKey)
	require.NoError(t, err)

	type signer struct {
		ssh.Signer
		// line is the allowed signers entry for the signer.
		line string
	}
	signers := map[string]signer{}
	for name, k := range parityKeys(t) {
		s, err := ssh.NewSignerFromKey(k)
		require.NoError(t, err)
		signers[name] = signer{s, parityPrincipal + " " + authorizedKey(s.PublicKey())}
		if name == "rsa" {
			// An RSA certificate must sign with rsa-sha2-*, not the
			// ssh-rsa of its type name.
			signers["rsa certificate"] = signer{newCertSigner(t, s, ca, parityPrincipal),
				parityPrincipal + " cert-authority " + authorizedKey(ca.PublicKey())}
		}
	}

	for name, s := range signers {
		for _, algo := range sshsig.SupportedHashAlgorithms() {
			t.Run(name+"-"+algo.String(), func(t *testing.T) {
				t.Parallel()
				r := sshkeygen.New(t)
				sig, err := sshsig.Sign(bytes.NewReader(parityMessage), s.Signer, algo, parityNamespace)
				require.NoError(t, err)
				path := r.WriteFile("sig", sshsig.Armor(sig))
				allowed := r.WriteFile("allowed_signers", []byte(s.line+"\n"))
				stdout, stderr, code := r.Run(parityMessage, "-Y", "verify", "-f", allowed,
					"-I", parityPrincipal, "-n", parityNamespace, "-s", path)
				assert.Equal(t, 0, code, "ssh-keygen rejects: %s", stdout+stderr)
			})
		}
	}
}

// TestParity_VerifyKeygen checks that Verify accepts the signatures
// ssh-keygen makes, with either hash algorithm.
func TestParity_VerifyKeygen(t *testing.T) {
	r := sshkeygen.New(t)
	type key struct {
		path string
		pub  ssh.PublicKey
	}
	keys := map[string]key{}
	for name, k := range parityKeys(t) {
		b, err := ssh.MarshalPrivateKey(k, "")
		require.NoError(t, err)
		path := r.WriteFile(name, pem.EncodeToMemory(b))
		pub, err := ssh.NewPublicKey(k.Public())
		require.NoError(t, err)
		r.WriteFile(name+".pub", ssh.MarshalAuthorizedKey(pub))
		keys[name] = key{path, pub}
	}

	for name, k := range keys {
		for _, algo := range sshsig.SupportedHashAlgorithms() {
			t.Run(name+"-"+algo.String(), func(t *testing.T) {
				t.Parallel()
				r := sshkeygen.New(t)
				msgPath := r.WriteFile("msg", parityMessage)
				_, stderr, code := r.Run(nil, "-Y", "sign", "-f", k.path, "-n", parityNamespace,
					"-O", "hashalg="+algo.String(), msgPath)
				require.Equal(t, 0, code, "sign: %s", stderr)
				b, err := os.ReadFile(msgPath + ".sig")
				require.NoError(t, err)

				sig, err := sshsig.Unarmor(b)
				require.NoError(t, err)
				assert.Equal(t, algo, sig.HashAlgorithm)
				assert.NoError(t, sshsig.Verify(bytes.NewReader(parityMessage), sig, k.pub, algo, parityNamespace))
			})
		}
	}
}
