package krl

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/hiddeco/sshsig/internal/sshkeygen"
)

func TestIsRevoked_WrappedKey(t *testing.T) {
	cert := readKey(t, "user-cert.pub")
	wrapped := &agent.Key{Format: cert.Type(), Blob: cert.Marshal()}
	for _, name := range []string{"serial-list", "key-id", "ca-key", "key"} {
		k, err := ParseBinary(readTestdata(t, name+".krl"))
		require.NoError(t, err)
		require.True(t, k.IsRevoked(wrapped), name)
		require.False(t, k.IsRevoked(&agent.Key{Format: wrapped.Format, Blob: readKey(t, "other.pub").Marshal()}))
	}
	var empty KRL
	require.False(t, empty.IsRevoked(wrapped))
	require.True(t, empty.IsRevoked(&agent.Key{Format: ssh.KeyAlgoED25519, Blob: []byte("invalid")}))
	require.True(t, empty.IsRevoked(&ssh.Certificate{}))
}

func TestIsRevoked_InvalidCertificateID(t *testing.T) {
	var k KRL
	c := *readKey(t, "user-cert.pub").(*ssh.Certificate)
	for _, id := range []string{"a\x00b", "a\x00\x00"} {
		c.KeyId = id
		require.True(t, k.IsRevoked(&c))
	}
	c.KeyId = "a\x00"
	require.False(t, k.IsRevoked(&c))
}

// OpenSSH normalizes the subject when loading it, even though explicit
// revocation entries are matched byte-for-byte.
func TestIsRevoked_WrappedRSA(t *testing.T) {
	canonical := readKey(t, "ca-rsa.pub").Marshal()
	padded := nonMinimalE(t)(canonical)
	query := &agent.Key{Format: ssh.KeyAlgoRSA, Blob: padded}
	for _, tc := range []struct {
		name string
		blob []byte
		want bool
	}{
		{"canonical entry", canonical, true}, {"padded entry", padded, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := cat(hdr, sec(0x02, str(tc.blob)))
			k, err := ParseBinary(wire)
			require.NoError(t, err)
			require.Equal(t, tc.want, k.IsRevoked(query))
			t.Run("ssh-keygen", func(t *testing.T) {
				r := sshkeygen.New(t)
				_, stderr, code := r.Run(nil, "-Q", "-f", r.WriteFile("list.krl", wire), r.WriteFile("query.pub", ssh.MarshalAuthorizedKey(query)))
				want := 0
				if tc.want {
					want = 1
				}
				require.Equal(t, want, code, stderr)
			})
		})
	}
}

// TestIsRevoked_UnparsedRSA checks what makes skipping an RSA key with an
// exponent x/crypto cannot parse safe: IsRevoked reports such a key, and
// any certificate of it or from it, as revoked, listed or not.
func TestIsRevoked_UnparsedRSA(t *testing.T) {
	listed := newRawRSA(2048, []byte{4})
	k, err := ParseKeyList([]byte(pubLine(listed) + "\n"))
	require.NoError(t, err)

	unlisted := newRawRSA(2048, []byte{2, 0, 0, 1})
	sig := &ssh.Signature{Format: ssh.KeyAlgoRSASHA512, Blob: make([]byte, 256)}
	certOf := certTemplate(unlisted)
	certOf.SignatureKey, certOf.Signature = readKey(t, "ca.pub"), sig
	certFrom := certTemplate(readKey(t, "other.pub"))
	certFrom.SignatureKey, certFrom.Signature = unlisted, sig

	for name, key := range map[string]ssh.PublicKey{
		"listed key":                listed,
		"unlisted key":              unlisted,
		"certificate of it":         &agent.Key{Format: certOf.Type(), Blob: certOf.Marshal()},
		"certificate from it":       &agent.Key{Format: certFrom.Type(), Blob: certFrom.Marshal()},
		"certificate value from it": certFrom,
		"certificate value of it":   certOf,
	} {
		require.True(t, k.IsRevoked(key), name)
	}
	require.False(t, k.IsRevoked(readKey(t, "user.pub")))
}
