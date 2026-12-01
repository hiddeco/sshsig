package sshsig_test

import (
	"bytes"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig"
)

// The key the examples sign and verify with.
const (
	// ecdsaPrivateKey is a ECDSA-P256 private key, generated with:
	// `ssh-keygen -t ecdsa -b 256 -C "sshsig@example.com"`
	ecdsaPrivateKey = `-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQQ4hi5YXS//DxdWs4tRrfScyEvCJd2x
/hqjDzyR+md8D9mf5eGv2dGH3t601XX8qq/VUT86f9gf7T3giGVq3IQtAAAAsPbhCNX24Q
jVAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBDiGLlhdL/8PF1az
i1Gt9JzIS8Il3bH+GqMPPJH6Z3wP2Z/l4a/Z0Yfe3rTVdfyqr9VRPzp/2B/tPeCIZWrchC
0AAAAgat7A5GYa+yEHE/QWotjwVO3cPxGuyn6ErMUKhIzzetwAAAASc3Noc2lnQGV4YW1w
bGUuY29tAQIDBAUG
-----END OPENSSH PRIVATE KEY-----`
	// ecdsaPublicKey is the public key corresponding to ecdsaPrivateKey.
	ecdsaPublicKey = `ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBDiGLlhdL/8PF1azi1Gt9JzIS8Il3bH+GqMPPJH6Z3wP2Z/l4a/Z0Yfe3rTVdfyqr9VRPzp/2B/tPeCIZWrchC0= sshsig@example.com`
)

func ExampleSign() {
	// Load the private key to sign with.
	signer, err := ssh.ParsePrivateKey([]byte(ecdsaPrivateKey))
	if err != nil {
		panic(err)
	}

	// Sign a message with the private key, using an SHA-512 hash and the
	// namespace "file".
	message := []byte("Hello world!")
	sig, err := sshsig.Sign(bytes.NewReader(message), signer, sshsig.HashSHA512, "file")
	if err != nil {
		panic(err)
	}

	// Print the signature in armored (PEM) format.
	armored := sshsig.Armor(sig)
	fmt.Printf("%s", armored)
}

func ExampleVerify() {
	// Load a public key to verify with.
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ecdsaPublicKey))
	if err != nil {
		panic(err)
	}

	// Load the armored (PEM) signature to verify.
	armored := []byte(`-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAGgAAAATZWNkc2Etc2hhMi1uaXN0cDI1NgAAAAhuaXN0cDI1
NgAAAEEEOIYuWF0v/w8XVrOLUa30nMhLwiXdsf4aow88kfpnfA/Zn+Xhr9nRh97e
tNV1/Kqv1VE/On/YH+094IhlatyELQAAAARmaWxlAAAAAAAAAAZzaGE1MTIAAABk
AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAABJAAAAIBXp90537Om8Xbv0iTxVwvSy
iZmhAca7kPt0uSg0IVtTAAAAIQCbN+co4miAJ7t9XLIQuOaOQCM5P0AxRCdsMG4e
BnAL0w==
-----END SSH SIGNATURE-----`)
	sig, err := sshsig.Unarmor(armored)
	if err != nil {
		panic(err)
	}

	// Verify the signature against the trusted key and the namespace the
	// application expects. Never take the namespace from sig: the signer
	// chose it, so Verify would accept a signature made for any purpose.
	// Like ssh-keygen, accept either supported hash algorithm. If the
	// signature is valid, no error is returned.
	message := []byte("Hello world!")
	if err := sshsig.Verify(bytes.NewReader(message), sig, pub, sig.HashAlgorithm, "file"); err != nil {
		panic(err)
	}

	// To require a specific hash algorithm, pass it instead.
	if err := sshsig.Verify(bytes.NewReader(message), sig, pub, sshsig.HashSHA512, "file"); err != nil {
		panic(err)
	}
	// Output:
}
