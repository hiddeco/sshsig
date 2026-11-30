package krl_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig"
	"github.com/hiddeco/sshsig/krl"
)

func ExampleKRL_IsRevoked() {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		panic(err)
	}
	message := []byte("release manifest")
	sig, err := sshsig.Sign(bytes.NewReader(message), signer, sshsig.HashSHA512, "file")
	if err != nil {
		panic(err)
	}

	// Verify against the expected signer's trusted public key.
	trusted := signer.PublicKey()
	if err := sshsig.Verify(bytes.NewReader(message), sig, trusted, sshsig.HashSHA512, "file"); err != nil {
		panic(err)
	}
	// The signer has since been added to the revocation file.
	revocations, err := krl.Parse(ssh.MarshalAuthorizedKey(trusted))
	if err != nil {
		panic(err)
	}
	if revocations.IsRevoked(sig.PublicKey) {
		fmt.Println("signing key revoked")
	}
	// Output: signing key revoked
}
