package krl

import (
	"bytes"
	"cmp"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/hiddeco/sshsig/internal/sshkeygen"
)

var updateFixtures = flag.Bool("update-fixtures", false, "regenerate krl/testdata with ssh-keygen")

// Subjects in testdata. user-cert.pub is issued by ca (serial 5, key ID
// "alice-cert"), other-cert.pub by ca (serial 2000000, key ID "bob") and
// user2-cert.pub by ca2 (serial 5, key ID "alice-cert") and user3-cert.pub
// by the RSA CA ca-rsa (serial 5, key ID "carol").
var subjects = []string{
	"user.pub", "user-cert.pub", "other.pub", "other-cert.pub", "user2-cert.pub", "user3-cert.pub",
}

// fixtures are KRLs written by ssh-keygen -k, one per revocation kind.
var fixtures = []struct {
	name       string
	spec       func(k fixtureKeys) []string
	useCA      bool
	section    byte
	subsection byte // 0 when the section has no subsections
	revoked    []string
}{
	{
		name:       "key",
		spec:       func(k fixtureKeys) []string { return []string{"key: " + k.user} },
		useCA:      false,
		section:    0x02,
		subsection: 0,
		revoked:    []string{"user.pub", "user-cert.pub"},
	},
	{
		name:       "sha1",
		spec:       func(k fixtureKeys) []string { return []string{"sha1: " + k.user} },
		useCA:      false,
		section:    0x03,
		subsection: 0,
		revoked:    []string{"user.pub", "user-cert.pub"},
	},
	{
		name:       "sha256",
		spec:       func(k fixtureKeys) []string { return []string{"sha256: " + k.user} },
		useCA:      false,
		section:    0x05,
		subsection: 0,
		revoked:    []string{"user.pub", "user-cert.pub"},
	},
	{
		name:       "hash",
		spec:       func(k fixtureKeys) []string { return []string{"hash: " + k.userFP} },
		useCA:      false,
		section:    0x05,
		subsection: 0,
		revoked:    []string{"user.pub", "user-cert.pub"},
	},
	{
		name:       "ca-key",
		spec:       func(k fixtureKeys) []string { return []string{"key: " + k.ca} },
		useCA:      false,
		section:    0x02,
		subsection: 0,
		revoked:    []string{"user-cert.pub", "other-cert.pub"},
	},
	{
		name:       "serial-list",
		spec:       func(fixtureKeys) []string { return []string{"serial: 5"} },
		useCA:      true,
		section:    0x01,
		subsection: 0x20,
		revoked:    []string{"user-cert.pub"},
	},
	{
		name:       "serial-range",
		spec:       func(fixtureKeys) []string { return []string{"serial: 1-1000000"} },
		useCA:      true,
		section:    0x01,
		subsection: 0x21,
		revoked:    []string{"user-cert.pub"},
	},
	{
		name:       "serial-bitmap",
		spec:       func(fixtureKeys) []string { return []string{"serial: 3-7"} },
		useCA:      true,
		section:    0x01,
		subsection: 0x22,
		revoked:    []string{"user-cert.pub"},
	},
	{
		name:       "key-id",
		spec:       func(fixtureKeys) []string { return []string{"id: alice-cert"} },
		useCA:      true,
		section:    0x01,
		subsection: 0x23,
		revoked:    []string{"user-cert.pub"},
	},
}

type fixtureKeys struct{ user, userFP, ca string }

func authorizedKey(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

// TestGenerateFixtures rewrites testdata. Run it with -update-fixtures.
func TestGenerateFixtures(t *testing.T) {
	if !*updateFixtures {
		t.Skip("run with -update-fixtures to regenerate testdata")
	}
	r := sshkeygen.New(t)
	const validity = "20260101:20271231"

	caPriv, caPub := r.GenerateKey("ca", "ed25519")
	ca2Priv, _ := r.GenerateKey("ca2", "ed25519")
	userPriv, userPub := r.GenerateKey("user", "ed25519")
	otherPriv, _ := r.GenerateKey("other", "ed25519")
	user2Priv, _ := r.GenerateKey("user2", "ed25519")
	caRSAPriv, _ := r.GenerateKey("ca-rsa", "rsa")
	user3Priv, _ := r.GenerateKey("user3", "ed25519")
	r.SignCert(caPriv, userPriv+".pub", "alice-cert", []string{"alice"}, 5, validity)
	r.SignCert(caPriv, otherPriv+".pub", "bob", []string{"bob"}, 2000000, validity)
	r.SignCert(ca2Priv, user2Priv+".pub", "alice-cert", []string{"alice"}, 5, validity)
	r.SignCert(caRSAPriv, user3Priv+".pub", "carol", []string{"carol"}, 5, validity)

	keys := fixtureKeys{
		user:   authorizedKey(userPub),
		userFP: ssh.FingerprintSHA256(userPub),
		ca:     authorizedKey(caPub),
	}

	copyFile := func(src, dst string) {
		t.Helper()
		b, err := os.ReadFile(src)
		require.NoError(t, err)
		if strings.HasSuffix(dst, "-cert.pub") {
			// ssh-keygen adds the temporary subject path as a comment.
			fields := bytes.Fields(b)
			require.GreaterOrEqual(t, len(fields), 2)
			b = append(bytes.Join(fields[:2], []byte{' '}), '\n')
		}
		require.NoError(t, os.WriteFile(filepath.Join("testdata", dst), b, 0o644))
	}
	require.NoError(t, os.MkdirAll("testdata", 0o755))
	for _, name := range []string{
		"ca.pub", "ca2.pub", "user.pub", "user-cert.pub", "other.pub", "other-cert.pub",
		"user2-cert.pub", "ca-rsa.pub", "user3-cert.pub",
	} {
		copyFile(filepath.Join(r.Dir, name), name)
	}
	for _, f := range fixtures {
		ca := ""
		if f.useCA {
			ca = caPriv + ".pub"
		}
		path := r.GenerateKRL(f.name, f.spec(keys), ca)
		copyFile(path, f.name+".krl")
		copyFile(path+".spec", f.name+".spec")
	}
}

func readTestdata(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return b
}

func readKey(t testing.TB, name string) ssh.PublicKey {
	t.Helper()
	k, _, _, _, err := ssh.ParseAuthorizedKey(readTestdata(t, name))
	require.NoError(t, err)
	return k
}

// sectionTypes walks the section layout of PROTOCOL.krl and returns the
// section and certificate subsection type bytes in file order.
func sectionTypes(t *testing.T, b []byte) (sections, subsections []byte) {
	t.Helper()
	str := func(b []byte) ([]byte, []byte) {
		require.GreaterOrEqual(t, len(b), 4)
		n := binary.BigEndian.Uint32(b)
		require.LessOrEqual(t, uint64(n), uint64(len(b)-4))
		return b[4 : 4+n], b[4+n:]
	}
	b = b[8+4+8+8+8:]
	_, b = str(b) // reserved
	_, b = str(b) // comment
	for len(b) > 0 {
		typ := b[0]
		var data []byte
		data, b = str(b[1:])
		sections = append(sections, typ)
		if typ != 0x01 {
			continue
		}
		_, data = str(data) // ca_key
		_, data = str(data) // reserved
		for len(data) > 0 {
			subsections = append(subsections, data[0])
			_, data = str(data[1:])
		}
	}
	return sections, subsections
}

func TestParseBinary_Fixtures(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.name, func(t *testing.T) {
			b := readTestdata(t, f.name+".krl")
			sections, subsections := sectionTypes(t, b)
			assert.Equal(t, []byte{f.section}, sections)
			if f.subsection != 0 {
				assert.Equal(t, []byte{f.subsection}, subsections)
			}

			k, err := ParseBinary(b)
			require.NoError(t, err)
			// Overwriting the input cannot change a lookup result.
			clear(b)
			for _, s := range subjects {
				want := false
				for _, r := range f.revoked {
					want = want || r == s
				}
				assert.Equal(t, want, k.IsRevoked(readKey(t, s)), s)
			}
		})
	}
}

// TestParseBinary_FixturesMatchSSHKeygen checks the expectations of
// TestParseBinary_Fixtures against ssh-keygen -Q.
func TestParseBinary_FixturesMatchSSHKeygen(t *testing.T) {
	r := sshkeygen.New(t)
	for _, f := range fixtures {
		krlPath, err := filepath.Abs(filepath.Join("testdata", f.name+".krl"))
		require.NoError(t, err)
		for _, s := range subjects {
			subject, err := filepath.Abs(filepath.Join("testdata", s))
			require.NoError(t, err)
			want := 0
			for _, rv := range f.revoked {
				if rv == s {
					want = 1
				}
			}
			_, stderr, code := r.Run(nil, "-Q", "-f", krlPath, subject)
			assert.Equal(t, want, code, "%s %s: %s", f.name, s, stderr)
		}
	}
}

// Wire builders for hand-built KRLs.

func u32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
func u64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

func cat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func str(b []byte) []byte { return cat(u32(uint32(len(b))), b) }

func mpint(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return str(b)
}

func header(version uint32, flags uint64, reserved, comment string) []byte {
	return cat(u64(0x5353484b524c0a00), u32(version), u64(0), u64(1), u64(flags),
		str([]byte(reserved)), str([]byte(comment)))
}

var hdr = header(1, 0, "", "")

func sec(typ byte, data ...[]byte) []byte { return cat([]byte{typ}, str(cat(data...))) }

func certSec(ca []byte, subs ...[]byte) []byte { return sec(0x01, str(ca), str(nil), cat(subs...)) }

func ext(name string, critical byte, contents string) []byte {
	return cat(str([]byte(name)), []byte{critical}, str([]byte(contents)))
}

func rsaBlob(bits int) []byte {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Or(n, big.NewInt(12345))
	return cat(str([]byte("ssh-rsa")), mpint(big.NewInt(65537)), mpint(n))
}

type handBuiltCase struct {
	name    string
	krl     []byte
	wantErr error
	// For KRLs that parse: whether the certificate in testdata named by
	// cert (user-cert.pub if empty) and user.pub are revoked. certKey, if
	// set, is a certificate built by the test that replaces cert.
	cert                      string
	certKey                   ssh.PublicKey
	certRevoked, plainRevoked bool
	// stricter is set where ssh-keygen loads a KRL this package refuses;
	// each such case is listed under "Stricter than ssh-keygen".
	stricter bool
}

// handBuilt returns KRLs built from PROTOCOL.krl. Their expected results
// were observed with ssh-keygen -Q; see TestParseBinary_HandBuiltMatchSSHKeygen.
func handBuilt(t testing.TB) []handBuiltCase {
	ca := readKey(t, "ca.pub").Marshal()
	user := readKey(t, "user.pub").Marshal()
	userCert := readKey(t, "user-cert.pub").Marshal()
	other := readKey(t, "other.pub").Marshal()
	h1, h2 := sha256.Sum256(user), sha256.Sum256(other)
	if string(h1[:]) > string(h2[:]) {
		h1, h2 = h2, h1
	}
	userSHA256 := sha256.Sum256(user)
	caSHA1, caSHA256 := sha1.Sum(ca), sha256.Sum256(ca)
	certSHA1, certSHA256 := sha1.Sum(userCert), sha256.Sum256(userCert)
	// The RSA CA key with e encoded as a non-minimal mpint (00 01 00 01).
	caRSA := readKey(t, "ca-rsa.pub").(ssh.CryptoPublicKey).CryptoPublicKey().(*rsa.PublicKey)
	caRSANonCanonical := cat(str([]byte("ssh-rsa")),
		str(cat([]byte{0}, big.NewInt(int64(caRSA.E)).Bytes())), mpint(caRSA.N))
	serial5 := sec(0x20, u64(5))
	// Certificates of user.pub with serial 5 from security-key CAs, which
	// ssh-keygen cannot create without hardware.
	skECDSA, skEd25519 := newCASigner(t, ssh.KeyAlgoSKECDSA256), newCASigner(t, ssh.KeyAlgoSKED25519)
	skECDSACert := skCert(t, readKey(t, "user.pub"), skECDSA)
	skEd25519Cert := skCert(t, readKey(t, "user.pub"), skEd25519)

	bitmap := func(mp []byte) []byte {
		return cat(hdr, certSec(ca, sec(0x22, u64(5), str(mp))))
	}

	return []handBuiltCase{
		// Malformed.
		{name: "comment with embedded NUL", krl: header(1, 0, "", "a\x00b"), wantErr: ErrMalformed},
		{
			name:    "key ID with embedded NUL",
			krl:     cat(hdr, certSec(ca, sec(0x23, str([]byte("alice\x00-cert"))))),
			wantErr: ErrMalformed,
		},
		{
			name:    "key ID with two trailing NULs",
			krl:     cat(hdr, certSec(ca, sec(0x23, str([]byte("alice-cert\x00\x00"))))),
			wantErr: ErrMalformed,
		},
		{
			name:    "extension name with embedded NUL",
			krl:     cat(hdr, sec(0xff, ext("a\x00b", 0, ""))),
			wantErr: ErrMalformed,
		},
		{
			name:    "certificate extension name with embedded NUL",
			krl:     cat(hdr, certSec(ca, sec(0x39, ext("a\x00b", 1, "")))),
			wantErr: ErrMalformed,
		},
		{
			name:    "bitmap 2049 byte magnitude",
			krl:     bitmap(bytes.Repeat([]byte{1}, 2049)),
			wantErr: ErrMalformed,
		},
		{
			name:    "bitmap 2050 byte padded wire value",
			krl:     bitmap(cat(make([]byte, 2049), []byte{1})),
			wantErr: ErrMalformed,
		},
		{name: "bitmap 2050 zero bytes", krl: bitmap(make([]byte, 2050)), wantErr: ErrMalformed},
		{name: "bad magic", krl: append([]byte("SSHKRL\n\x01"), hdr[8:]...), wantErr: ErrMalformed},
		{name: "truncated header", krl: hdr[:20], wantErr: ErrMalformed},
		{
			name:    "last 3 bytes cut",
			krl:     cat(hdr, certSec(ca, serial5))[:len(hdr)+len(certSec(ca, serial5))-3],
			wantErr: ErrMalformed,
		},
		{
			name:    "trailing zero byte",
			krl:     cat(hdr, certSec(ca, serial5), []byte{0}),
			wantErr: ErrMalformed,
		},
		{name: "section type only", krl: cat(hdr, []byte{0x02}), wantErr: ErrMalformed},
		{
			name:    "reserved length 0xFFFFFFFF",
			krl:     cat(hdr[:36], u32(0xFFFFFFFF), make([]byte, 8)),
			wantErr: ErrMalformed,
		},
		{
			name:    "section length past end",
			krl:     cat(hdr, []byte{0x02}, u32(100), str(user)),
			wantErr: ErrMalformed,
		},
		{
			name:    "explicit key trailing bytes",
			krl:     cat(hdr, sec(0x02, str(user), []byte{0, 0})),
			wantErr: ErrMalformed,
		},
		{
			name:    "sha1 hash of 21 bytes",
			krl:     cat(hdr, sec(0x03, str(make([]byte, 21)))),
			wantErr: ErrMalformed,
		},
		{
			name:    "sha256 hash of 33 bytes",
			krl:     cat(hdr, sec(0x05, str(make([]byte, 33)))),
			wantErr: ErrMalformed,
		},
		{
			name:    "sha1 hash of 19 bytes",
			krl:     cat(hdr, sec(0x03, str(make([]byte, 19)))),
			wantErr: ErrMalformed,
		},
		{
			name:    "sha256 hash of 31 bytes",
			krl:     cat(hdr, sec(0x05, str(make([]byte, 31)))),
			wantErr: ErrMalformed,
		},
		{
			name:    "extension without contents",
			krl:     cat(hdr, sec(0xff, str([]byte("x@example.org")), []byte{0})),
			wantErr: ErrMalformed,
		},
		{
			name:    "extension trailing data",
			krl:     cat(hdr, sec(0xff, ext("x@example.org", 0, ""), []byte("z"))),
			wantErr: ErrMalformed,
		},
		{
			name:    "certificate section without reserved",
			krl:     cat(hdr, sec(0x01, str(ca))),
			wantErr: ErrMalformed,
		},
		{
			name:    "subsection truncated",
			krl:     cat(hdr, certSec(ca, serial5, []byte{0x20, 0})),
			wantErr: ErrMalformed,
		},
		{
			name:    "CA key garbage",
			krl:     cat(hdr, certSec([]byte("abc"), serial5)),
			wantErr: ErrMalformed,
		},
		{
			name:    "CA key trailing byte",
			krl:     cat(hdr, certSec(cat(ca, []byte{0}), serial5)),
			wantErr: ErrMalformed,
		},
		{
			name:    "CA key RSA negative modulus",
			krl:     cat(hdr, certSec(negativeRSABlob, serial5)),
			wantErr: ErrMalformed,
		},
		{
			name:    "CA key RSA negative one modulus",
			krl:     cat(hdr, certSec(rsaModulusBlob([]byte{0xff}), serial5)),
			wantErr: ErrMalformed,
		},
		{
			name:    "CA key short ed25519",
			krl:     cat(hdr, certSec(cat(str([]byte("ssh-ed25519")), str(make([]byte, 31))), serial5)),
			wantErr: ErrMalformed,
		},
		{
			name:    "serial list holding 0",
			krl:     cat(hdr, certSec(ca, sec(0x20, u64(5), u64(0)))),
			wantErr: ErrMalformed,
		},
		{
			name:    "serial list of 12 bytes",
			krl:     cat(hdr, certSec(ca, sec(0x20, u64(5), u32(0)))),
			wantErr: ErrMalformed,
		},
		{
			name:    "serial range min 0",
			krl:     cat(hdr, certSec(ca, sec(0x21, u64(0), u64(9)))),
			wantErr: ErrMalformed,
		},
		{
			name:    "serial range min > max",
			krl:     cat(hdr, certSec(ca, sec(0x21, u64(9), u64(5)))),
			wantErr: ErrMalformed,
		},
		{
			name:    "serial range trailing data",
			krl:     cat(hdr, certSec(ca, sec(0x21, u64(1), u64(9), u64(3)))),
			wantErr: ErrMalformed,
		},
		{
			name:    "bitmap trailing data",
			krl:     cat(hdr, certSec(ca, sec(0x22, u64(3), str([]byte{0x07}), []byte{0}))),
			wantErr: ErrMalformed,
		},
		{
			name:    "bitmap negative",
			krl:     cat(hdr, certSec(ca, sec(0x22, u64(3), str([]byte{0x87})))),
			wantErr: ErrMalformed,
		},
		{
			name:    "bitmap revokes serial 0",
			krl:     cat(hdr, certSec(ca, sec(0x22, u64(0), str([]byte{0x21})))),
			wantErr: ErrMalformed,
		},
		{
			name:    "bitmap wraps",
			krl:     cat(hdr, certSec(ca, sec(0x22, u64(0xfffffffffffffffe), str([]byte{0x07})))),
			wantErr: ErrMalformed,
		},
		{
			name:    "bitmap wraps high bit",
			krl:     cat(hdr, certSec(ca, sec(0x22, u64(0xfffffffffffffff9), str([]byte{0x01, 0x00})))),
			wantErr: ErrMalformed,
		},
		{
			name:    "key ID trailing byte",
			krl:     cat(hdr, certSec(ca, sec(0x23, str([]byte("alice-cert")), []byte{0}))),
			wantErr: ErrMalformed,
		},
		{
			name:    "certificate extension trailing data",
			krl:     cat(hdr, certSec(ca, sec(0x39, ext("x@example.org", 0, ""), []byte("z")), serial5)),
			wantErr: ErrMalformed,
		},

		// Unsupported.
		{name: "format version 2", krl: header(2, 0, "", ""), wantErr: ErrUnsupported},
		{name: "unknown section 99", krl: cat(hdr, sec(99)), wantErr: ErrUnsupported},
		{
			name:    "critical extension",
			krl:     cat(hdr, sec(0xff, ext("x@example.org", 1, ""))),
			wantErr: ErrUnsupported,
		},
		{
			name:    "extension critical byte 2",
			krl:     cat(hdr, sec(0xff, ext("x@example.org", 2, ""))),
			wantErr: ErrUnsupported,
		},
		{
			name:    "unknown subsection 0x40",
			krl:     cat(hdr, certSec(ca, sec(0x40))),
			wantErr: ErrUnsupported,
		},
		{
			name:    "critical certificate extension",
			krl:     cat(hdr, certSec(ca, sec(0x39, ext("x@example.org", 1, "")), serial5)),
			wantErr: ErrUnsupported,
		},
		{
			name: "CA key DSA",
			krl: cat(hdr, certSec(cat(
				str([]byte("ssh-dss")),
				mpint(big.NewInt(23)), mpint(big.NewInt(11)),
				mpint(big.NewInt(4)), mpint(big.NewInt(8)),
			), serial5)),
			wantErr: ErrUnsupported,
		},
		{
			name:    "CA key unknown type",
			krl:     cat(hdr, certSec(cat(str([]byte("ssh-foo")), str(make([]byte, 32))), serial5)),
			wantErr: ErrUnsupported,
		},
		{
			name:    "CA key ML-DSA-44",
			krl:     cat(hdr, certSec(mldsaBlob(t, ssh.KeyAlgoMLDSA44), serial5)),
			wantErr: ErrUnsupported,
		},
		{
			name:    "CA key RSA zero modulus",
			krl:     cat(hdr, certSec(rsaModulusBlob(nil), serial5)),
			wantErr: ErrUnsupported,
		},
		{
			name:    "CA key RSA 1023 bits",
			krl:     cat(hdr, certSec(rsaBlob(1023), serial5)),
			wantErr: ErrUnsupported,
		},
		{
			name:    "CA key RSA 16385 bits",
			krl:     cat(hdr, certSec(rsaBlob(16385), serial5)),
			wantErr: ErrMalformed,
		},
		{
			name:     "signature section",
			krl:      cat(hdr, sec(0x02, str(other)), []byte{0x04}, str(ca), str(make([]byte, 64))),
			wantErr:  ErrUnsupported,
			stricter: true,
		},
		{
			name:    "signature section cut short",
			krl:     cat(hdr, []byte{0x04}, str(ca)),
			wantErr: ErrUnsupported,
		},
		{
			name:     "CA key is a certificate",
			krl:      cat(hdr, certSec(userCert, serial5)),
			wantErr:  ErrUnsupported,
			stricter: true,
		},
		{
			name:    "RSA CA key with negative exponent",
			krl:     cat(hdr, certSec(rsaBlobE(2048, []byte{0x80, 0, 1}), serial5)),
			wantErr: ErrMalformed,
		},
		{
			name:    "RSA CA key with exponent 4 and serial 0",
			krl:     cat(hdr, certSec(rsaBlobE(2048, []byte{4}), sec(0x20, u64(0)))),
			wantErr: ErrMalformed,
		},
		{
			name:    "RSA CA key with exponent 4 and 1023 bits",
			krl:     cat(hdr, certSec(rsaBlobE(1023, []byte{4}), serial5)),
			wantErr: ErrUnsupported,
		},
		{
			name:    "RSA CA key with exponent 4 and unknown subsection",
			krl:     cat(hdr, certSec(rsaBlobE(2048, []byte{4}), sec(0x40))),
			wantErr: ErrUnsupported,
		},

		// Accepted.
		{
			name:        "terminated key ID",
			krl:         cat(hdr, certSec(ca, sec(0x23, str([]byte("alice-cert\x00"))))),
			certRevoked: true,
		},
		{
			name: "terminated comment and binary reserved",
			krl:  header(1, 0, "a\x00b", "comment\x00"),
		},
		{
			name: "terminated extension name and binary contents",
			krl:  cat(hdr, sec(0xff, ext("name\x00", 0, "a\x00b"))),
		},
		{
			name:        "bitmap 2048 byte magnitude",
			krl:         bitmap(bytes.Repeat([]byte{1}, 2048)),
			certRevoked: true,
		},
		{
			name:        "bitmap 2048 byte magnitude with sign padding",
			krl:         bitmap(cat([]byte{0}, bytes.Repeat([]byte{0x81}, 2048))),
			certRevoked: true,
		},
		{
			name:        "bitmap 2049 byte padded wire value",
			krl:         bitmap(cat(make([]byte, 2048), []byte{1})),
			certRevoked: true,
		},
		{name: "header only", krl: hdr},
		{name: "non-zero flags", krl: header(1, 7, "", "")},
		{
			name:         "reserved and comment",
			krl:          cat(header(1, 0, "r", "c"), sec(0x02, str(user))),
			certRevoked:  true,
			plainRevoked: true,
		},
		{
			name:         "non-critical extension",
			krl:          cat(hdr, sec(0xff, ext("x@example.org", 0, "body")), sec(0x02, str(user))),
			certRevoked:  true,
			plainRevoked: true,
		},
		{
			name:        "non-critical certificate extension",
			krl:         cat(hdr, certSec(ca, sec(0x39, ext("x@example.org", 0, "")), serial5)),
			certRevoked: true,
		},
		{name: "empty explicit key section", krl: cat(hdr, sec(0x02))},
		{name: "empty explicit key blob", krl: cat(hdr, sec(0x02, str(nil)))},
		{name: "garbage explicit key blob", krl: cat(hdr, sec(0x02, str([]byte("abc"))))},
		{
			name: "explicit key of unknown type",
			krl:  cat(hdr, sec(0x02, str(cat(str([]byte("ssh-foo")), str(make([]byte, 32)))))),
		},
		{name: "explicit key holding a certificate", krl: cat(hdr, sec(0x02, str(userCert)))},
		{name: "explicit key differs by one bit", krl: cat(hdr, sec(0x02, str(flip(user, -1, 1))))},
		{
			name: "sha256 differs by one bit",
			krl:  cat(hdr, sec(0x05, str(flip(userSHA256[:], 0, 1)))),
		},
		{
			name: "key ID differs by one byte",
			krl:  cat(hdr, certSec(ca, sec(0x23, str([]byte("Alice-cert"))))),
		},
		{
			name:         "duplicate explicit key",
			krl:          cat(hdr, sec(0x02, str(user), str(user))),
			certRevoked:  true,
			plainRevoked: true,
		},
		{name: "empty sha256 section", krl: cat(hdr, sec(0x05))},
		{
			name:         "sha256 hashes out of order",
			krl:          cat(hdr, sec(0x05, str(h2[:]), str(h1[:]))),
			certRevoked:  true,
			plainRevoked: true,
		},
		{
			name:         "sha256 duplicate hash",
			krl:          cat(hdr, sec(0x05, str(h1[:]), str(h1[:]), str(h2[:]))),
			certRevoked:  true,
			plainRevoked: true,
		},
		{name: "sha1 of CA key", krl: cat(hdr, sec(0x03, str(caSHA1[:]))), certRevoked: true},
		{name: "sha256 of CA key", krl: cat(hdr, sec(0x05, str(caSHA256[:]))), certRevoked: true},
		{name: "sha1 of certificate blob", krl: cat(hdr, sec(0x03, str(certSHA1[:])))},
		{name: "sha256 of certificate blob", krl: cat(hdr, sec(0x05, str(certSHA256[:])))},
		{
			name:        "RSA CA key with non-minimal exponent",
			krl:         cat(hdr, certSec(caRSANonCanonical, serial5)),
			cert:        "user3-cert.pub",
			certRevoked: true,
		},
		{
			name: "explicit RSA CA key with non-minimal exponent",
			krl:  cat(hdr, sec(0x02, str(caRSANonCanonical))),
			cert: "user3-cert.pub",
		},
		{name: "certificate section without subsections", krl: cat(hdr, certSec(ca))},
		// x/crypto cannot parse these CA keys; IsRevoked revokes every
		// certificate from them, so the sections are checked and skipped.
		{
			name: "RSA CA key with exponent 4",
			krl:  cat(hdr, certSec(rsaBlobE(2048, []byte{4}), serial5)),
		},
		{
			name: "RSA CA key with exponent 2^25+1",
			krl:  cat(hdr, certSec(rsaBlobE(2048, []byte{2, 0, 0, 1}), serial5)),
		},
		{
			name: "RSA CA key with empty exponent",
			krl:  cat(hdr, certSec(rsaBlobE(2048, nil), serial5)),
		},
		{
			name:         "RSA CA key with exponent 4 and a revoked key",
			krl:          cat(hdr, certSec(rsaBlobE(2048, []byte{4}), serial5), sec(0x02, str(user))),
			certRevoked:  true,
			plainRevoked: true,
		},
		{
			name:        "certificate section reserved non-empty",
			krl:         cat(hdr, sec(0x01, str(ca), str([]byte("junk")), serial5)),
			certRevoked: true,
		},
		{
			name:        "two certificate sections for one CA",
			krl:         cat(hdr, certSec(ca, sec(0x20, u64(7))), certSec(ca, serial5)),
			certRevoked: true,
		},
		{name: "empty serial list", krl: cat(hdr, certSec(ca, sec(0x20)))},
		{
			name:        "serial list duplicate",
			krl:         cat(hdr, certSec(ca, sec(0x20, u64(5), u64(5)))),
			certRevoked: true,
		},
		{
			name:        "serial list unsorted",
			krl:         cat(hdr, certSec(ca, sec(0x20, u64(9), u64(5)))),
			certRevoked: true,
		},
		{
			name:        "serial range of one",
			krl:         cat(hdr, certSec(ca, sec(0x21, u64(5), u64(5)))),
			certRevoked: true,
		},
		{
			name:        "serial range to max",
			krl:         cat(hdr, certSec(ca, sec(0x21, u64(1), u64(1<<64-1)))),
			certRevoked: true,
		},
		{
			name:        "serial ranges overlap",
			krl:         cat(hdr, certSec(ca, sec(0x21, u64(1), u64(9)), sec(0x21, u64(3), u64(20)))),
			certRevoked: true,
		},
		{
			name:        "bitmap non-minimal",
			krl:         cat(hdr, certSec(ca, sec(0x22, u64(3), str([]byte{0x00, 0x07})))),
			certRevoked: true,
		},
		{name: "bitmap zero", krl: cat(hdr, certSec(ca, sec(0x22, u64(3), str(nil))))},
		{
			name: "bitmap ends at max serial",
			krl:  cat(hdr, certSec(ca, sec(0x22, u64(0xfffffffffffffffd), str([]byte{0x07})))),
		},
		{
			name: "bitmap offset 0 without serial 0",
			krl:  cat(hdr, certSec(ca, sec(0x22, u64(0), str([]byte{0x02})))),
		},
		{
			name: "bitmap misses serial",
			krl:  cat(hdr, certSec(ca, sec(0x22, u64(3), str([]byte{0x0b})))),
		},
		{name: "empty key ID subsection", krl: cat(hdr, certSec(ca, sec(0x23)))},
		{name: "empty key ID", krl: cat(hdr, certSec(ca, sec(0x23, str(nil))))},
		{
			name:        "duplicate key ID",
			krl:         cat(hdr, certSec(ca, sec(0x23, str([]byte("alice-cert")), str([]byte("alice-cert"))))),
			certRevoked: true,
		},
		{name: "CA key RSA 1024 bits", krl: cat(hdr, certSec(rsaBlob(1024), serial5))},
		{name: "CA key RSA 16384 bits", krl: cat(hdr, certSec(rsaBlob(16384), serial5))},
		{
			name:        "CA key sk-ecdsa",
			krl:         cat(hdr, certSec(skECDSA.PublicKey().Marshal(), serial5)),
			certKey:     skECDSACert,
			certRevoked: true,
		},
		{
			name:        "CA key sk-ed25519",
			krl:         cat(hdr, certSec(skEd25519.PublicKey().Marshal(), serial5)),
			certKey:     skEd25519Cert,
			certRevoked: true,
		},
		{
			name:    "CA key sk-ecdsa, other CA's certificate",
			krl:     cat(hdr, certSec(skECDSA.PublicKey().Marshal(), serial5)),
			certKey: skEd25519Cert,
		},
		{
			name:        "CA key sk-ed25519, key ID",
			krl:         cat(hdr, certSec(skEd25519.PublicKey().Marshal(), sec(0x23, str([]byte("alice-cert"))))),
			certKey:     skEd25519Cert,
			certRevoked: true,
		},
	}
}

func TestParseBinary_HandBuilt(t *testing.T) {
	plain := readKey(t, "user.pub")
	for _, tc := range handBuilt(t) {
		t.Run(tc.name, func(t *testing.T) {
			cert := tc.certKey
			if cert == nil {
				cert = readKey(t, cmp.Or(tc.cert, "user-cert.pub"))
			}
			k, err := ParseBinary(tc.krl)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				if tc.wantErr == ErrMalformed {
					assert.NotErrorIs(t, err, ErrUnsupported)
				} else {
					assert.NotErrorIs(t, err, ErrMalformed)
				}
				assert.Nil(t, k)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.certRevoked, k.IsRevoked(cert), "certificate")
			assert.Equal(t, tc.plainRevoked, k.IsRevoked(plain), "plain key")
		})
	}
}

// TestParseBinary_HandBuiltMatchSSHKeygen checks the expectations of
// TestParseBinary_HandBuilt against ssh-keygen -Q, which exits 0 for a
// key that is not revoked, 1 for a revoked key and 255 for a KRL it
// refuses. Cases run in parallel, each with its own Runner.
func TestParseBinary_HandBuiltMatchSSHKeygen(t *testing.T) {
	plain, err := filepath.Abs(filepath.Join("testdata", "user.pub"))
	require.NoError(t, err)
	code := func(revoked bool) int {
		if revoked {
			return 1
		}
		return 0
	}
	for _, tc := range handBuilt(t) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := sshkeygen.New(t)
			path := r.WriteFile("revocations.krl", tc.krl)
			cert, err := filepath.Abs(filepath.Join("testdata", cmp.Or(tc.cert, "user-cert.pub")))
			require.NoError(t, err)
			if tc.certKey != nil {
				cert = r.WriteFile("cert.pub", ssh.MarshalAuthorizedKey(tc.certKey))
			}
			_, stderr, gotCert := r.Run(nil, "-Q", "-f", path, cert)
			_, _, gotPlain := r.Run(nil, "-Q", "-f", path, plain)
			switch {
			case tc.stricter:
				assert.NotEqual(t, 255, gotCert, "ssh-keygen refused it: %s", stderr)
			case tc.wantErr != nil:
				assert.Equal(t, 255, gotCert, "ssh-keygen loaded it")
			default:
				assert.Equal(t, code(tc.certRevoked), gotCert, "certificate: %s", stderr)
				assert.Equal(t, code(tc.plainRevoked), gotPlain, "plain key: %s", stderr)
			}
		})
	}
}

// TestParseBinary_NoCASection covers a certificate section with an
// empty CA key applies to certificates from any CA. ssh-keygen -k cannot
// write one, so the KRLs are built from PROTOCOL.krl.
func TestParseBinary_NoCASection(t *testing.T) {
	userCert := readKey(t, "user-cert.pub")   // ca, serial 5, "alice-cert"
	user2Cert := readKey(t, "user2-cert.pub") // ca2, serial 5, "alice-cert"
	otherCert := readKey(t, "other-cert.pub") // ca, serial 2000000, "bob"
	user := readKey(t, "user.pub")

	for _, tc := range []struct {
		name string
		sub  []byte
	}{
		{"serial", sec(0x20, u64(5))},
		{"key ID", sec(0x23, str([]byte("alice-cert")))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, err := ParseBinary(cat(hdr, certSec(nil, tc.sub)))
			require.NoError(t, err)
			assert.True(t, k.IsRevoked(userCert), "certificate from ca")
			assert.True(t, k.IsRevoked(user2Cert), "certificate from ca2")
			assert.False(t, k.IsRevoked(otherCert), "certificate with other serial and key ID")
			assert.False(t, k.IsRevoked(user), "plain key")
		})
	}
}

func TestParseBinary_BoundedAlloc(t *testing.T) {
	pad := func(b []byte) []byte { return append(b, make([]byte, 100-len(b))...) }
	// The head of a certificate section of 51 bytes with an empty CA key.
	certHead := cat(hdr, []byte{0x01}, u32(51), str(nil), str(nil))
	for _, tc := range []struct {
		name string
		krl  []byte
	}{
		// A truthful certificate section whose serial list subsection
		// claims 2^31-8 bytes, about 2^28 serials.
		{name: "serial list", krl: pad(cat(certHead, []byte{0x20}, u32(0x7FFFFFF8)))},
		// A key ID subsection whose first string claims 2^31 bytes.
		{name: "key ID", krl: pad(cat(certHead, []byte{0x23}, u32(38), u32(0x80000000)))},
		// An explicit key section claiming 2^31 bytes of blobs.
		{name: "explicit key", krl: pad(cat(hdr, []byte{0x02}, u32(0x80000000)))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Len(t, tc.krl, 100)
			_, err := ParseBinary(tc.krl)
			require.Error(t, err)

			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			const runs = 10
			allocs := testing.AllocsPerRun(runs, func() { _, _ = ParseBinary(tc.krl) })
			runtime.ReadMemStats(&after)
			perRun := (after.TotalAlloc - before.TotalAlloc) / (runs + 1) // AllocsPerRun warms up once
			assert.Less(t, perRun, uint64(1<<20), "bytes per parse")
			t.Logf("%.0f allocs, %d bytes per parse", allocs, perRun)
		})
	}
}

func TestIsRevoked_ZeroValue(t *testing.T) {
	var k KRL
	assert.False(t, k.IsRevoked(readKey(t, "user.pub")))
	assert.False(t, k.IsRevoked(readKey(t, "user-cert.pub")))
}
