// Package sshcert checks, parses and encodes OpenSSH certificates where
// [ssh.ParsePublicKey] and [ssh.Certificate.Marshal] fall short: it
// verifies CA signatures over the encoding the CA signed, and handles
// certificates of and from hybrid ML-DSA-44 and Ed25519 keys.
package sshcert

import (
	"bytes"
	"crypto/fips140"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// ErrFIPSAlgorithm is wrapped by the error of [VerifySignature] for an
// "ssh-rsa" (SHA-1) signature by an RSA CA that does not verify in FIPS
// 140-3 mode ([fips140.Enabled]), where [ssh] refuses to verify such
// signatures. It says nothing about whether the certificate is authentic:
// the signature cannot be checked.
var ErrFIPSAlgorithm = errors.New(`sshcert: "ssh-rsa" (SHA-1) CA signature unsupported in FIPS 140-3 mode`)

// VerifySignature verifies cert's CA signature over its original wire
// encoding. The caller must pass the same blob used to parse cert with
// [ssh.ParsePublicKey].
//
// The CA signs the bytes preceding the signature field. Verification uses
// blob because [ssh.Certificate.Marshal] can encode those bytes differently.
//
// In FIPS 140-3 mode, the error for an "ssh-rsa" signature by an RSA CA
// that does not verify wraps [ErrFIPSAlgorithm], and holds the text but
// not the value of the error of [ssh.PublicKey.Verify].
func VerifySignature(cert *ssh.Certificate, blob []byte) error {
	if cert.SignatureKey == nil || cert.Signature == nil {
		return errors.New("sshcert: certificate is not signed")
	}
	sig := ssh.Marshal(cert.Signature)
	n := 4 + len(sig)
	if n > len(blob) {
		return errors.New("sshcert: certificate blob is too short")
	}
	tail := blob[len(blob)-n:]
	if binary.BigEndian.Uint32(tail) != uint32(len(sig)) || !bytes.Equal(tail[4:], sig) {
		return errors.New("sshcert: certificate blob does not end in its signature")
	}
	if err := cert.SignatureKey.Verify(blob[:len(blob)-n], cert.Signature); err != nil {
		if fips140.Enabled() && cert.SignatureKey.Type() == ssh.KeyAlgoRSA && cert.Signature.Format == ssh.KeyAlgoRSA {
			return fmt.Errorf("%w: %v", ErrFIPSAlgorithm, err)
		}
		return fmt.Errorf("sshcert: CA signature: %w", err)
	}
	return nil
}
