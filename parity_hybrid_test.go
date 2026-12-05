//go:build go1.27

package sshsig

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/compositetest"
	"github.com/hiddeco/sshsig/internal/sshcert"
	"github.com/hiddeco/sshsig/internal/sshkeygen"
)

// TestParity_HybridSigner checks the test signer of hybrid ML-DSA-44 and
// Ed25519 keys against ssh-keygen, which the unit tests rely on to issue
// certificates from hybrid CAs: ssh-keygen accepts a signature it makes
// with a certificate it issues. The certificate is of a hybrid key, which
// sshcert.Marshal encodes and Sign accepts from a caller, so ssh-keygen
// also checks that encoding.
func TestParity_HybridSigner(t *testing.T) {
	r := sshkeygen.New(t)
	r.SkipBefore(10, 6)
	key := compositetest.Generate(t)
	ca := compositetest.Generate(t)

	cert := &ssh.Certificate{
		Key:             key.PublicKey(),
		CertType:        ssh.UserCert,
		KeyId:           "id",
		ValidPrincipals: []string{"a@x"},
		ValidBefore:     ssh.CertTimeInfinity,
		SignatureKey:    ca.PublicKey(),
	}
	b, err := sshcert.Marshal(cert)
	require.NoError(t, err)
	cert.Signature, err = ca.Sign(rand.Reader, b[:len(b)-4])
	require.NoError(t, err)

	sig, err := Sign(bytes.NewReader(parityMessage), fixedKeySigner{cert, key}, HashSHA512, parityNamespace)
	require.NoError(t, err)
	sigPath := r.WriteFile("hybrid.sig", Armor(sig))
	allowedPath := r.WriteFile("allowed_signers", []byte("a@x cert-authority "+string(ssh.MarshalAuthorizedKey(ca.PublicKey()))))
	stdout, stderr, code := r.Run(parityMessage, "-Y", "verify", "-f", allowedPath, "-I", "a@x",
		"-n", parityNamespace, "-s", sigPath)
	require.Equal(t, 0, code, "ssh-keygen -Y verify: %s", stdout+stderr)
}

// fixedKeySigner signs with key as pub, such as a certificate of key.
type fixedKeySigner struct {
	pub ssh.PublicKey
	key ssh.Signer
}

func (s fixedKeySigner) PublicKey() ssh.PublicKey { return s.pub }

func (s fixedKeySigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return s.key.Sign(rand, data)
}
