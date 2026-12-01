// Package sshcert holds checks on OpenSSH certificates that
// [ssh.ParsePublicKey] does not make when it parses one.
package sshcert

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// VerifySignature verifies cert's CA signature over its original wire
// encoding. The caller must pass the same blob used to parse cert with
// [ssh.ParsePublicKey].
//
// The CA signs the bytes preceding the signature field. Verification uses
// blob because [ssh.Certificate.Marshal] can encode those bytes differently.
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
		return fmt.Errorf("sshcert: CA signature: %w", err)
	}
	return nil
}
