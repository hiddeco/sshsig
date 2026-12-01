package sshsig

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_signedData_Marshal(t *testing.T) {
	t.Run("has magic preamble", func(t *testing.T) {
		s := signedData{}
		m := s.Marshal()
		assert.Equal(t, magicPreamble[:], m[:6])
	})
}

func Test_blob_Valid(t *testing.T) {
	t.Run("unsupported version", func(t *testing.T) {
		b := blob{
			Version:       0,
			MagicPreamble: magicPreamble,
		}
		assert.ErrorIs(t, b.Validate(), ErrUnsupportedSignatureVersion)
	})

	t.Run("invalid magic preamble before version", func(t *testing.T) {
		b := blob{
			Version:       0,
			MagicPreamble: [6]byte{'a', 'b', 'c', 'd', 'e', 'f'},
		}
		err := b.Validate()
		assert.ErrorIs(t, err, ErrInvalidMagicPreamble)
		assert.ErrorIs(t, err, ErrMalformedSignature)
	})

	t.Run("invalid magic preamble", func(t *testing.T) {
		b := blob{
			Version:       sigVersion,
			MagicPreamble: [6]byte{'a', 'b', 'c', 'd', 'e', 'f'},
		}
		assert.ErrorIs(t, b.Validate(), ErrInvalidMagicPreamble)
	})

	t.Run("unsupported hash algorithm", func(t *testing.T) {
		b := blob{
			Version:       sigVersion,
			MagicPreamble: magicPreamble,
			HashAlgorithm: "foo",
		}
		assert.ErrorIs(t, b.Validate(), ErrUnsupportedHashAlgorithm)
	})

	t.Run("namespace with NUL byte", func(t *testing.T) {
		b := blob{
			Version:       sigVersion,
			MagicPreamble: magicPreamble,
			Namespace:     "file\x00other",
			HashAlgorithm: "sha256",
		}
		err := b.Validate()
		assert.ErrorIs(t, err, ErrInvalidNamespace)
		assert.ErrorIs(t, err, ErrMalformedSignature)
	})

	t.Run("valid", func(t *testing.T) {
		b := blob{
			Version:       sigVersion,
			MagicPreamble: magicPreamble,
			Namespace:     "file",
			HashAlgorithm: "sha256",
		}
		assert.NoError(t, b.Validate())
	})
}

func Test_blob_Marshal(t *testing.T) {
	t.Run("has magic preamble", func(t *testing.T) {
		b := blob{
			Version: 1,
		}
		m := b.Marshal()
		assert.Equal(t, magicPreamble[:], m[:6])
	})
}
