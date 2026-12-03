//go:build go1.27 && !fips140v1.0

package sshsig_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig"
	"github.com/hiddeco/sshsig/allowedsigners"
)

// The hybrid examples check signatures that ssh-keygen 10.6 made over
// hybridMessage in the namespace "file": by bob's hybrid ML-DSA-44 and
// Ed25519 key, and by certificates for alice. Each certificate file is
// named after its key and CA.
var hybridMessage = []byte("hi\n")

// readHybridSig returns the signature in the file name in testdata.
func readHybridSig(name string) *sshsig.Signature {
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		panic(err)
	}
	sig, err := sshsig.Unarmor(b)
	if err != nil {
		panic(err)
	}
	return sig
}

// This example verifies signatures by a hybrid ML-DSA-44 and Ed25519 key,
// which ssh-keygen supports from OpenSSH 10.6, and by certificates from a
// hybrid CA, against an allowed signers file. A hybrid CA can certify
// hybrid and other keys alike, and an entry that trusts it does not admit
// certificates from another CA. Hybrid keys need Go 1.27, outside the
// FIPS 140-3 Go Cryptographic Module v1.0.0.
func ExampleVerifyAllowed_hybrid() {
	b, err := os.ReadFile(filepath.Join("testdata", "hybrid", "allowed_signers"))
	if err != nil {
		panic(err)
	}
	// alice's certificates come from a hybrid CA; bob has a hybrid key.
	allowed, err := allowedsigners.ParseAll(bytes.NewReader(b), nil)
	if err != nil {
		panic(err)
	}

	for _, s := range []struct{ file, principal string }{
		{"mldsa44-ed25519.sig", "bob"},
		{"hybrid-from-hybrid-ca.sig", "alice"},
		{"ed25519-from-hybrid-ca.sig", "alice"},
		{"hybrid-from-ed25519-ca.sig", "alice"},
	} {
		sig := readHybridSig(s.file)
		_, err := sshsig.VerifyAllowed(bytes.NewReader(hybridMessage), sig, sshsig.VerifyOptions{
			AllowedSigners: allowed,
			Principal:      s.principal,
			Namespace:      "file",
		})
		switch {
		case errors.Is(err, allowedsigners.ErrPrincipalNotFound):
			fmt.Printf("%s: %s is not allowed to sign with this %s key\n", s.file, s.principal, sig.PublicKey.Type())
		case err != nil:
			fmt.Printf("%s: refused: %v\n", s.file, err)
		default:
			fmt.Printf("%s: good signature for %s with a %s key\n", s.file, s.principal, sig.PublicKey.Type())
		}
	}
	// Output:
	// mldsa44-ed25519.sig: good signature for bob with a ssh-mldsa44-ed25519 key
	// hybrid-from-hybrid-ca.sig: good signature for alice with a ssh-mldsa44-ed25519-cert key
	// ed25519-from-hybrid-ca.sig: good signature for alice with a ssh-ed25519-cert-v01@openssh.com key
	// hybrid-from-ed25519-ca.sig: alice is not allowed to sign with this ssh-mldsa44-ed25519-cert key
}

// This example revokes certificates by serial number in a
// [sshsig.VerifyOptions.IsRevoked] function, as an application with its
// own revocation list may. A certificate of a hybrid key is not an
// [*ssh.Certificate], so the function reads it with [sshsig.CertificateOf]:
// a type assertion would take it for a plain key and miss its revocation.
// Use [github.com/hiddeco/sshsig/krl.KRL.IsRevoked] for OpenSSH revocation
// files.
func ExampleCertificateOf() {
	b, err := os.ReadFile(filepath.Join("testdata", "hybrid", "allowed_signers"))
	if err != nil {
		panic(err)
	}
	allowed, err := allowedsigners.ParseAll(bytes.NewReader(b), nil)
	if err != nil {
		panic(err)
	}

	// Certificates the CA revoked, by serial number.
	revokedSerials := map[uint64]bool{11: true}
	isRevoked := func(pub ssh.PublicKey) bool {
		cert, ok := sshsig.CertificateOf(pub)
		return ok && revokedSerials[cert.Serial]
	}

	for _, file := range []string{"hybrid-from-hybrid-ca.sig", "ed25519-from-hybrid-ca.sig"} {
		sig := readHybridSig(file)
		// A signature by a plain key holds no certificate.
		cert, ok := sshsig.CertificateOf(sig.PublicKey)
		if !ok {
			panic(file + " is not signed with a certificate")
		}
		_, isCert := sig.PublicKey.(*ssh.Certificate)
		_, err := sshsig.VerifyAllowed(bytes.NewReader(hybridMessage), sig, sshsig.VerifyOptions{
			AllowedSigners: allowed,
			IsRevoked:      isRevoked,
			Principal:      "alice",
			Namespace:      "file",
		})
		fmt.Printf("%s: serial %d, *ssh.Certificate: %t, error: %v\n", file, cert.Serial, isCert, err)
	}
	// Output:
	// hybrid-from-hybrid-ca.sig: serial 11, *ssh.Certificate: false, error: key is revoked
	// ed25519-from-hybrid-ca.sig: serial 13, *ssh.Certificate: true, error: <nil>
}

// This example refuses signatures that rely on a hybrid ML-DSA-44 and
// Ed25519 key, for an application that does not accept them yet. Checking
// the type of the signature's key is not enough: a certificate from a
// hybrid CA has the type of the key it certifies. Check the key of a
// signature from [sshsig.ParseSignature] or [sshsig.Unarmor] before
// verifying it: those parse the key, so [sshsig.CertificateOf] finds every
// certificate.
func ExampleCertificateOf_refuseHybrid() {
	const hybrid = "ssh-mldsa44-ed25519"
	usesHybridKey := func(pub ssh.PublicKey) bool {
		if cert, ok := sshsig.CertificateOf(pub); ok {
			return cert.Key.Type() == hybrid || cert.SignatureKey.Type() == hybrid
		}
		return pub.Type() == hybrid
	}

	for _, file := range []string{
		"mldsa44-ed25519.sig",
		"hybrid-from-hybrid-ca.sig",
		"hybrid-from-ed25519-ca.sig",
		"ed25519-from-hybrid-ca.sig",
	} {
		sig := readHybridSig(file)
		fmt.Printf("%s (%s): refused %t\n", file, sig.PublicKey.Type(), usesHybridKey(sig.PublicKey))
	}

	// An Ed25519 key is not refused.
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	pub, err := ssh.NewPublicKey(ed)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Ed25519 (%s): refused %t\n", pub.Type(), usesHybridKey(pub))
	// Output:
	// mldsa44-ed25519.sig (ssh-mldsa44-ed25519): refused true
	// hybrid-from-hybrid-ca.sig (ssh-mldsa44-ed25519-cert): refused true
	// hybrid-from-ed25519-ca.sig (ssh-mldsa44-ed25519-cert): refused true
	// ed25519-from-hybrid-ca.sig (ssh-ed25519-cert-v01@openssh.com): refused true
	// Ed25519 (ssh-ed25519): refused false
}

// This example verifies a signature against a hybrid ML-DSA-44 and Ed25519
// key the application trusts, held as a public key line such as in a
// ".pub" file. [golang.org/x/crypto/ssh] cannot parse such a key, so
// [ssh.ParseAuthorizedKey] refuses its line: make it an allowed signers
// entry by putting a principal in front, and parse that with
// [allowedsigners.Parse]. To honour the options of an allowed signers
// file, such as namespaces and validity periods, use
// [sshsig.VerifyAllowed] instead. Hybrid keys need Go 1.27, outside the FIPS 140-3 Go
// Cryptographic Module v1.0.0.
func ExampleVerify_hybrid() {
	line, err := os.ReadFile(filepath.Join("testdata", "hybrid", "bob.pub"))
	if err != nil {
		panic(err)
	}
	entry, _, err := allowedsigners.Parse(append([]byte("bob "), line...), nil)
	if err != nil {
		panic(err)
	}
	trusted := entry.Key

	sig := readHybridSig("mldsa44-ed25519.sig")
	if err := sshsig.Verify(bytes.NewReader(hybridMessage), sig, trusted, sig.HashAlgorithm, "file"); err != nil {
		panic(err)
	}
	fmt.Printf("good signature with %s key %s\n", trusted.Type(), ssh.FingerprintSHA256(trusted))
	// Output:
	// good signature with ssh-mldsa44-ed25519 key SHA256:7E4OxCKod+jY6zHLL0C+OlBeF8YOEK+7jxzdRYrm6Rg
}
