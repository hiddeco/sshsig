package sshsig_test

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/hiddeco/sshsig"
	"github.com/hiddeco/sshsig/allowedsigners"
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

// This example signs with a key held by an SSH agent, such as one added
// with “ssh-add”. An agent is also how to sign with a hybrid ML-DSA-44 and
// Ed25519 key, or a certificate of one, as [golang.org/x/crypto/ssh]
// cannot load its private key.
func ExampleSign_agent() {
	conn, err := net.Dial("unix", os.Getenv("SSH_AUTH_SOCK"))
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	signers, err := agent.NewClient(conn).Signers()
	if err != nil {
		panic(err)
	}
	if len(signers) == 0 {
		panic("the agent holds no keys")
	}

	// Sign with the first key the agent lists, which may be a certificate.
	message := []byte("Hello world!")
	sig, err := sshsig.Sign(bytes.NewReader(message), signers[0], sshsig.HashSHA512, "file")
	switch {
	case errors.Is(err, sshsig.ErrUnsupportedKeyType):
		// For example a hybrid key before Go 1.27.
		panic(fmt.Sprintf("cannot sign with a %s key: %v", signers[0].PublicKey().Type(), err))
	case err != nil:
		panic(err)
	}
	fmt.Printf("%s", sshsig.Armor(sig))
}

// This example verifies a signed release against an allowed signers file,
// which lists who may sign, and for what.
func ExampleVerifyAllowed() {
	// Only release@example.com may sign, and only files.
	allowed, err := allowedsigners.ParseAll(strings.NewReader(
		`release@example.com namespaces="file" `+ecdsaPublicKey+"\n"), nil)
	if err != nil {
		panic(err)
	}

	// Sign the release. In practice the signature comes from a file next to
	// it, read with sshsig.Unarmor.
	signer, err := ssh.ParsePrivateKey([]byte(ecdsaPrivateKey))
	if err != nil {
		panic(err)
	}
	release := []byte("release v1.2.3\n")
	sign := func(namespace string) *sshsig.Signature {
		sig, err := sshsig.Sign(bytes.NewReader(release), signer, sshsig.HashSHA512, namespace)
		if err != nil {
			panic(err)
		}
		return sig
	}

	// The principal the signature must be for, and the namespace, are the
	// verifier's choice: take neither from the signature.
	verify := func(sig *sshsig.Signature, principal string) {
		res, err := sshsig.VerifyAllowed(bytes.NewReader(release), sig, sshsig.VerifyOptions{
			AllowedSigners: allowed,
			Principal:      principal,
			Namespace:      "file",
		})
		switch {
		case errors.Is(err, allowedsigners.ErrPrincipalNotFound):
			fmt.Printf("%s: not an allowed signer\n", principal)
		case errors.Is(err, sshsig.ErrNamespaceMismatch):
			fmt.Printf("%s: signed for %q, not \"file\"\n", principal, sig.Namespace)
		case err != nil:
			fmt.Printf("%s: refused: %v\n", principal, err)
		default:
			fmt.Printf("%s: good signature (line %d)\n", res.Principal, res.Entry.Line)
		}
	}
	verify(sign("file"), "release@example.com")
	verify(sign("file"), "admin@example.com")
	verify(sign("git"), "release@example.com")
	// Output:
	// release@example.com: good signature (line 1)
	// admin@example.com: not an allowed signer
	// release@example.com: signed for "git", not "file"
}
