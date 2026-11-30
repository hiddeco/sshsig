package krl

import (
	"bytes"
	"crypto/ed25519"
	"math"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/sshkeygen"
)

type scopeQuery struct {
	name    string
	key     *ssh.Certificate
	revoked bool
}

// scopeFixture interleaves sections for one CA with wildcard sections.
// Expected answers use the literal serials and IDs below. The fixed seeds,
// nonce and Ed25519 signatures make every certificate reproducible.
func scopeFixture(t testing.TB) ([]byte, []scopeQuery) {
	t.Helper()
	signer := func(n byte) ssh.Signer {
		s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize)))
		require.NoError(t, err)
		return s
	}
	a, b, c := signer(1), signer(2), signer(3)
	key := readKey(t, "user.pub")
	// Set only bit 16383, with the required mpint sign padding.
	highBit := cat([]byte{0, 0x80}, make([]byte, 2047))
	wire := cat(hdr,
		certSec(a.PublicKey().Marshal(), sec(0x20, u64(math.MaxUint64))),
		certSec(b.PublicKey().Marshal(), sec(0x21, u64(math.MaxUint64-1), u64(math.MaxUint64))),
		certSec(c.PublicKey().Marshal(), sec(0x22, u64(math.MaxUint64-2), str([]byte{5}))),
		certSec(c.PublicKey().Marshal(), sec(0x22, u64(100), str(highBit))),
		certSec(a.PublicKey().Marshal(), sec(0x22, u64(math.MaxUint64-4), str([]byte{3}))),
		certSec(nil, sec(0x23, str([]byte("retired")))),
		certSec(a.PublicKey().Marshal(), sec(0x21, u64(20), u64(22))),
		certSec(nil, sec(0x22, u64(0), str([]byte{1, 2}))),
		certSec(a.PublicKey().Marshal(), sec(0x23, str([]byte("old")))),
	)
	var cases []scopeQuery
	for _, tc := range []struct {
		name    string
		ca      ssh.Signer
		serial  uint64
		id      string
		revoked bool
	}{
		{"maximum", a, math.MaxUint64, "", true},
		{"below maximum", a, math.MaxUint64 - 1, "", false},
		{"range maximum", b, math.MaxUint64, "", true},
		{"upper range start", b, math.MaxUint64 - 1, "", true},
		{"below upper range", b, math.MaxUint64 - 2, "", false},
		{"bitmap maximum", c, math.MaxUint64, "", true},
		{"upper bitmap hole", c, math.MaxUint64 - 1, "", false},
		{"highest bitmap bit", c, 16483, "", true},
		{"below highest bitmap bit", c, 16482, "", false},
		{"above highest bitmap bit", c, 16484, "", false},
		{"upper bitmap boundary", a, math.MaxUint64 - 3, "", true},
		{"above upper bitmap", a, math.MaxUint64 - 2, "", false},
		{"range start", a, 20, "", true}, {"range end", a, 22, "", true},
		{"before range", a, 19, "", false}, {"after range", a, 23, "", false},
		{"other issuer range", b, 21, "", false},
		{"wildcard bitmap first byte", b, 8, "", true},
		{"wildcard bitmap last byte", a, 1, "", true},
		{"bitmap hole", b, 7, "", false},
		{"serial zero", a, 0, "", false},
		{"zero with named ID", a, 0, "old", true},
		{"terminated certificate ID", a, 0, "old\x00", true},
		{"other issuer named ID", b, 0, "old", false},
		{"zero with wildcard ID", b, 0, "retired", true},
	} {
		c := certTemplate(key)
		c.Serial, c.KeyId = tc.serial, tc.id
		blob := signedCertBlob(t, c, tc.ca, nil)
		pub, err := ssh.ParsePublicKey(blob)
		require.NoError(t, err)
		cases = append(cases, scopeQuery{tc.name, pub.(*ssh.Certificate), tc.revoked})
	}
	return wire, cases
}

func TestCertificateScopes(t *testing.T) {
	wire, cases := scopeFixture(t)
	k, err := ParseBinary(wire)
	require.NoError(t, err)
	clear(wire)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.revoked, k.IsRevoked(tc.key))
		})
	}
}

func TestCertificateScopesMatchSSHKeygen(t *testing.T) {
	r := sshkeygen.New(t)
	wire, cases := scopeFixture(t)
	path := r.WriteFile("scopes.krl", wire)
	for _, tc := range cases {
		cert := r.WriteFile("query.pub", ssh.MarshalAuthorizedKey(tc.key))
		_, stderr, code := r.Run(nil, "-Q", "-f", path, cert)
		want := 0
		if tc.revoked {
			want = 1
		}
		require.Equal(t, want, code, "%s: %s", tc.name, stderr)
	}
}

// A prefix that ends between complete sections is a valid, shorter KRL.
// Every other truncation must discard all earlier revocations.
func TestBinaryTruncation(t *testing.T) {
	for _, f := range fixtures {
		wire := readTestdata(t, f.name+".krl")
		for n := 0; n < len(wire); n++ {
			// These ssh-keygen fixtures have empty reserved and comment
			// fields followed by exactly one section.
			if n == len(hdr) {
				k, err := ParseBinary(wire[:n])
				require.NoError(t, err)
				require.False(t, k.IsRevoked(readKey(t, "user.pub")))
				continue
			}
			k, err := ParseBinary(wire[:n])
			require.ErrorIs(t, err, ErrMalformed, "%s truncated at %d", f.name, n)
			require.Nil(t, k)
		}
	}
}

// Overwriting the caller's input cannot change any parsed lookup result.
func TestBinaryOwnsInput(t *testing.T) {
	for _, f := range fixtures {
		wire := readTestdata(t, f.name+".krl")
		k, err := Parse(wire)
		require.NoError(t, err)
		clear(wire)
		for _, name := range subjects {
			require.Equal(t, slices.Contains(f.revoked, name), k.IsRevoked(readKey(t, name)), "%s: %s", f.name, name)
		}
	}
}
