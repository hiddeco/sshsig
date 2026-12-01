package sshsig

import (
	"encoding/pem"
	"errors"
	"fmt"
)

// PEMType is the PEM type of an armored SSH signature.
const PEMType = "SSH SIGNATURE"

// ErrInvalidPEM is returned when the input holds no PEM block, or its first
// block is not of type [PEMType].
var ErrInvalidPEM = errors.New("invalid PEM")

// Armor returns a PEM-encoded [Signature]. It does not perform any
// validation.
func Armor(s *Signature) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  PEMType,
		Bytes: s.Marshal(),
	})
}

// Unarmor decodes a PEM-encoded signature into a [Signature]. It returns an
// error wrapping [ErrInvalidPEM] if the PEM block is missing or of the wrong
// type, or the error from [ParseSignature] if parsing the signature fails.
//
// Like [ParseSignature], Unarmor does not limit the size of b.
func Unarmor(b []byte) (*Signature, error) {
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, fmt.Errorf("%w: no block found", ErrInvalidPEM)
	}
	if p.Type != PEMType {
		return nil, fmt.Errorf("%w type %q: expected %q", ErrInvalidPEM, p.Type, PEMType)
	}
	return ParseSignature(p.Bytes)
}
