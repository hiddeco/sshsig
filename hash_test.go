package sshsig_test

import (
	"crypto/sha256"
	"crypto/sha512"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/hiddeco/sshsig"
)

func TestHashAlgorithm_New(t *testing.T) {
	t.Run("supported", func(t *testing.T) {
		for _, tt := range []struct {
			algo sshsig.HashAlgorithm
			size int
		}{
			{sshsig.HashSHA256, sha256.Size},
			{sshsig.HashSHA512, sha512.Size},
		} {
			h, err := tt.algo.New()
			assert.NoError(t, err)
			if assert.NotNil(t, h) {
				assert.Equal(t, tt.size, h.Size())
			}
		}
	})

	t.Run("unsupported", func(t *testing.T) {
		h, err := sshsig.HashAlgorithm("md5").New()
		assert.ErrorIs(t, err, sshsig.ErrUnsupportedHashAlgorithm)
		assert.Nil(t, h)
	})

	t.Run("empty", func(t *testing.T) {
		h, err := sshsig.HashAlgorithm("").New()
		assert.ErrorIs(t, err, sshsig.ErrUnsupportedHashAlgorithm)
		assert.Nil(t, h)
	})
}

func TestHashAlgorithm_Hash(t *testing.T) {
	assert.NotNil(t, sshsig.HashSHA256.Hash())
	assert.Panics(t, func() { sshsig.HashAlgorithm("md5").Hash() })
}

func TestHashAlgorithm_Supported(t *testing.T) {
	assert.NoError(t, sshsig.HashSHA256.Supported())
	err := sshsig.HashAlgorithm("md5").Supported()
	assert.ErrorIs(t, err, sshsig.ErrUnsupportedHashAlgorithm)
	assert.ErrorContains(t, err, `must be one of ["sha256" "sha512"]`)
}

func TestSupportedHashAlgorithms(t *testing.T) {
	got := sshsig.SupportedHashAlgorithms()
	assert.Equal(t, []sshsig.HashAlgorithm{sshsig.HashSHA256, sshsig.HashSHA512}, got)
}
