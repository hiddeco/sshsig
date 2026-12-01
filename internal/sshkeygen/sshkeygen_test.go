package sshkeygen

import (
	"fmt"
	"os/exec"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestRunner_SignVerify(t *testing.T) {
	r := New(t)
	msg := []byte("hello")

	priv, pub := r.GenerateKey("id", "ed25519")
	sig := r.Sign(priv, "file", msg)

	signers := r.WriteFile("allowed_signers",
		[]byte("a@example.com "+string(ssh.MarshalAuthorizedKey(pub))))

	stdout, stderr, code := r.Run(msg, "-Y", "verify", "-f", signers,
		"-I", "a@example.com", "-n", "file", "-s", sig)
	assert.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, `Good "file" signature`)

	stdout, stderr, code = r.Run(msg, "-Y", "verify", "-f", signers,
		"-I", "b@example.com", "-n", "file", "-s", sig)
	assert.NotEqual(t, 0, code)
	// ssh-keygen 10.3 reports the failure on stdout, not stderr.
	assert.NotEmpty(t, stdout+stderr)
}

func TestParseVersion(t *testing.T) {
	major, minor, err := parseVersion("OpenSSH_10.3p1, LibreSSL 3.3.6")
	require.NoError(t, err)
	assert.Equal(t, [2]int{10, 3}, [2]int{major, minor})

	major, minor, err = parseVersion("OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2")
	require.NoError(t, err)
	assert.Equal(t, [2]int{9, 5}, [2]int{major, minor})

	_, _, err = parseVersion("garbage")
	assert.Error(t, err)
}

// recorder is a testing.TB that records Skipf and Fatalf and then stops
// its goroutine as they do, without marking the real test skipped or
// failed.
type recorder struct {
	testing.TB
	skipped, failed bool
	msg             string
}

func (*recorder) Helper() {}

func (r *recorder) Skipf(format string, args ...any) {
	r.skipped, r.msg = true, fmt.Sprintf(format, args...)
	runtime.Goexit()
}

func (r *recorder) Fatalf(format string, args ...any) {
	r.failed, r.msg = true, fmt.Sprintf(format, args...)
	runtime.Goexit()
}

// run calls newRunner on its own goroutine, as Skipf and Fatalf end the
// goroutine they are called on.
func (r *recorder) run(env environment) (runner *Runner) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runner = newRunner(r, env)
	}()
	<-done
	return runner
}

func TestNewRunner(t *testing.T) {
	const bin = "/opt/openssh/bin/ssh-keygen"
	found := func(string) (string, error) { return bin, nil }
	missing := func(string) (string, error) { return "", exec.ErrNotFound }

	cases := []struct {
		name     string
		lookPath func(string) (string, error)
		version  string // ssh -V output
		required bool   // SSHSIG_OPENSSH_REQUIRED=1
		want     string // "skip", "fail" or "ok"
		msg      string
	}{
		{"missing", missing, "", false, "skip", "ssh-keygen not found"},
		{"missing, required", missing, "", true, "fail", "ssh-keygen not found"},
		{"unparseable version", found, "garbage", false, "skip", "cannot determine OpenSSH version"},
		{"unparseable version, required", found, "garbage", true, "fail", "cannot determine OpenSSH version"},
		{"older", found, "OpenSSH_10.2p1, LibreSSL 3.3.6", false, "skip", "OpenSSH 10.2 is older than " + ParityVersion},
		{"older major, required", found, "OpenSSH_9.9p2, OpenSSL 3.5.0", true, "fail", "OpenSSH 9.9 is older than " + ParityVersion},
		{"parity version, required", found, "OpenSSH_" + ParityVersion + "p1, LibreSSL 3.3.6", true, "ok", ""},
		{"newer", found, "OpenSSH_11.0p1, OpenSSL 3.6.0", false, "ok", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := &recorder{TB: t}
			var versionOf string
			r := rec.run(environment{
				lookPath: c.lookPath,
				getenv: func(key string) string {
					if c.required && key == "SSHSIG_OPENSSH_REQUIRED" {
						return "1"
					}
					return ""
				},
				version: func(keygen string) string {
					versionOf = keygen
					return c.version
				},
			})
			if c.want != "ok" {
				assert.Nil(t, r)
				assert.Equal(t, c.want == "skip", rec.skipped, "skipped")
				assert.Equal(t, c.want == "fail", rec.failed, "failed")
				assert.Contains(t, rec.msg, c.msg)
				return
			}
			require.NotNil(t, r)
			assert.False(t, rec.skipped || rec.failed, rec.msg)
			assert.Equal(t, bin, versionOf)
			assert.Equal(t, bin, r.bin)
			assert.DirExists(t, r.Dir)
			assert.Equal(t, "UTC", r.TZ)
			wantMajor, wantMinor, err := parseVersion(c.version)
			require.NoError(t, err)
			major, minor := r.Version()
			assert.Equal(t, [2]int{wantMajor, wantMinor}, [2]int{major, minor})
		})
	}
}
