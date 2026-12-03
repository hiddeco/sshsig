// Package composite implements the public keys of the composite signature
// algorithms of [draft-ietf-sshm-composite-sigs], for verification only.
// Its one algorithm is "ssh-mldsa44-ed25519", which pairs ML-DSA-44 with
// Ed25519 and is enabled from OpenSSH 10.6.
//
// [golang.org/x/crypto/ssh] does not parse these keys, and Go has ML-DSA
// only from Go 1.27: before it, or with the FIPS 140-3 Go Cryptographic
// Module v1.0.0, [Supported] reports false and [ParsePublicKey] refuses
// every key.
//
// [draft-ietf-sshm-composite-sigs]: https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/
package composite

const (
	// KeyAlgoMLDSA44Ed25519 is the public key and signature algorithm
	// that pairs ML-DSA-44 with Ed25519.
	KeyAlgoMLDSA44Ed25519 = "ssh-mldsa44-ed25519"
	// CertAlgoMLDSA44Ed25519 is the certificate type of
	// [KeyAlgoMLDSA44Ed25519] keys: the certificate format of
	// PROTOCOL.certkeys under this name, with the key encoded as in
	// draft-ietf-sshm-composite-sigs. [golang.org/x/crypto/ssh] parses
	// none; [github.com/hiddeco/sshsig/internal/sshcert] parses and
	// encodes them.
	CertAlgoMLDSA44Ed25519 = "ssh-mldsa44-ed25519-cert"
)
