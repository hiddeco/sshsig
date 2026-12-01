package allowedsigners

import (
	"archive/zip"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// zoneinfoZip returns the path of Go's zoneinfo.zip. It asks the go
// command for GOROOT: runtime.GOROOT is deprecated, and empty in a test
// binary built with -trimpath.
var zoneinfoZip = sync.OnceValues(func() (string, error) {
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return "", fmt.Errorf("go env GOROOT: %w", err)
	}
	return filepath.Join(strings.TrimSpace(string(out)), "lib", "time", "zoneinfo.zip"), nil
})

// loadEmbeddedLocation loads name from Go's own zoneinfo.zip, the data
// time/tzdata embeds and Windows and slim systems use. Its zones end in
// a rule string sooner than most system data, which is where
// Time.ZoneBounds can report a bound before the time it was asked about.
//
// It skips t, naming what it tried, only when the go command or the zip
// is missing, as for a test binary run on its own.
func loadEmbeddedLocation(t *testing.T, name string) *time.Location {
	t.Helper()
	path, err := zoneinfoZip()
	if err != nil {
		t.Skipf("cannot locate Go's zoneinfo.zip: %v", err)
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Skipf("Go's zoneinfo.zip is not available at %s: %v", path, err)
	}
	defer zr.Close()
	f, err := zr.Open(name)
	if err != nil {
		t.Skipf("%s is not in %s: %v", name, path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	require.NoError(t, err)
	loc, err := time.LoadLocationFromTZData(name, data)
	require.NoError(t, err)
	return loc
}

// TestParseTimestamp_RuleBasedYears covers years in which the zone data
// gives offsets by rule. ssh-keygen reads 14:00 on 1 July as 04:00Z
// in Sydney (+10:00) and 02:00Z in Auckland (+12:00), in 2025 and 2041.
func TestParseTimestamp_RuleBasedYears(t *testing.T) {
	cases := []struct {
		zone, in      string
		after, before string
	}{
		{"Australia/Sydney", "204107011400", "2041-07-01T04:00:00Z", "2041-07-01T03:00:00Z"},
		{"Australia/Sydney", "202507011400", "2025-07-01T04:00:00Z", "2025-07-01T03:00:00Z"},
		{"Australia/Sydney", "202101011400", "2021-01-01T04:00:00Z", "2021-01-01T03:00:00Z"},
		{"Pacific/Auckland", "204107011400", "2041-07-01T02:00:00Z", "2041-07-01T01:00:00Z"},
		{"Pacific/Auckland", "202507011400", "2025-07-01T02:00:00Z", "2025-07-01T01:00:00Z"},
	}
	for _, src := range []struct {
		name string
		load func(*testing.T, string) *time.Location
	}{
		{"system", loadLocation},
		{"embedded", loadEmbeddedLocation},
	} {
		for _, c := range cases {
			t.Run(src.name+"/"+c.zone+"/"+c.in, func(t *testing.T) {
				loc := src.load(t, c.zone)
				ts, err := parseTimestamp(c.in, loc)
				require.NoError(t, err)
				assert.True(t, mustUTC(t, c.after).Equal(ts.bound(false)), "valid-after %v, want %s", ts.bound(false), c.after)
				assert.True(t, mustUTC(t, c.before).Equal(ts.bound(true)), "valid-before %v, want %s", ts.bound(true), c.before)
			})
		}
	}

	t.Run("open order is kept", func(t *testing.T) {
		_, k := testKey(t)
		loc := loadLocation(t, "Australia/Sydney")
		_, _, err := Parse([]byte(`a@x valid-after="204107010330Z",valid-before="204107011430" `+k),
			&ParseOptions{Location: loc})
		assert.NoError(t, err)
	})
}
