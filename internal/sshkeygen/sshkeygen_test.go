package sshkeygen

import (
	"fmt"
	"os/exec"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
		// For "ok", the version Runner.Version reports.
		major, minor int
	}{
		{
			name:     "missing",
			lookPath: missing,
			want:     "skip",
			msg:      "ssh-keygen not found",
		},
		{
			name:     "missing, required",
			lookPath: missing,
			required: true,
			want:     "fail",
			msg:      "ssh-keygen not found",
		},
		{
			name:     "unparseable version",
			lookPath: found,
			version:  "garbage",
			want:     "skip",
			msg:      "cannot determine OpenSSH version",
		},
		{
			name:     "unparseable version, required",
			lookPath: found,
			version:  "garbage",
			required: true,
			want:     "fail",
			msg:      "cannot determine OpenSSH version",
		},
		{
			name:     "older",
			lookPath: found,
			version:  "OpenSSH_10.2p1, LibreSSL 3.3.6",
			want:     "skip",
			msg:      "OpenSSH 10.2 is older than " + ParityVersion,
		},
		{
			name:     "older major, required",
			lookPath: found,
			version:  "OpenSSH_9.9p2, OpenSSL 3.5.0",
			required: true,
			want:     "fail",
			msg:      "OpenSSH 9.9 is older than " + ParityVersion,
		},
		{
			name:     "older Windows build",
			lookPath: found,
			version:  "OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2",
			want:     "skip",
			msg:      "OpenSSH 9.5 is older than " + ParityVersion,
		},
		{
			name:     "older Windows build, required",
			lookPath: found,
			version:  "OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2",
			required: true,
			want:     "fail",
			msg:      "OpenSSH 9.5 is older than " + ParityVersion,
		},
		{
			name:     "parity version, required",
			lookPath: found,
			version:  "OpenSSH_" + ParityVersion + "p1, LibreSSL 3.3.6",
			required: true,
			want:     "ok",
			major:    10,
			minor:    3,
		},
		{
			name:     "newer",
			lookPath: found,
			version:  "OpenSSH_11.0p1, OpenSSL 3.6.0",
			want:     "ok",
			major:    11,
			minor:    0,
		},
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
			major, minor := r.Version()
			assert.Equal(t, [2]int{c.major, c.minor}, [2]int{major, minor})
		})
	}
}
