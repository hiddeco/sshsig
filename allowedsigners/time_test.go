package allowedsigners

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadLocation(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Skipf("time zone %s not available: %v", name, err)
	}
	return loc
}

func mustUTC(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse("2006-01-02T15:04:05Z", s)
	require.NoError(t, err)
	return v
}

func TestParseTimestamp(t *testing.T) {
	amsterdam := loadLocation(t, "Europe/Amsterdam")
	sydney := loadLocation(t, "Australia/Sydney")
	dublin := loadLocation(t, "Europe/Dublin")
	casablanca := loadLocation(t, "Africa/Casablanca")

	cases := []struct {
		in    string
		loc   *time.Location
		after string // the valid-after instant
		// before is the valid-before instant; empty means the same as after.
		before string
	}{
		// Date only is 00:00:00.
		{
			in:     "20240601",
			loc:    time.UTC,
			after:  "2024-06-01T00:00:00Z",
			before: "",
		},
		{
			in:     "202406011400",
			loc:    time.UTC,
			after:  "2024-06-01T14:00:00Z",
			before: "",
		},
		{
			in:     "20240601140005",
			loc:    time.UTC,
			after:  "2024-06-01T14:00:05Z",
			before: "",
		},
		{
			in:     "20240601Z",
			loc:    amsterdam,
			after:  "2024-06-01T00:00:00Z",
			before: "",
		},
		{
			in:     "20240601z",
			loc:    amsterdam,
			after:  "2024-06-01T00:00:00Z",
			before: "",
		},
		{
			in:     "202406011400Z",
			loc:    sydney,
			after:  "2024-06-01T14:00:00Z",
			before: "",
		},
		// valid-after uses the smallest offset of the year, which is
		// ssh-keygen's standard offset; valid-before the largest
		// (stricter by the daylight saving shift).
		{
			in:     "202406011400",
			loc:    amsterdam,
			after:  "2024-06-01T13:00:00Z",
			before: "2024-06-01T12:00:00Z",
		},
		{
			in:     "202401011400",
			loc:    amsterdam,
			after:  "2024-01-01T13:00:00Z",
			before: "2024-01-01T12:00:00Z",
		},
		{
			in:     "20240101",
			loc:    amsterdam,
			after:  "2023-12-31T23:00:00Z",
			before: "2023-12-31T22:00:00Z",
		},
		{
			in:     "202407011400",
			loc:    sydney,
			after:  "2024-07-01T04:00:00Z",
			before: "2024-07-01T03:00:00Z",
		},
		{
			in:     "202401011400",
			loc:    sydney,
			after:  "2024-01-01T04:00:00Z",
			before: "2024-01-01T03:00:00Z",
		},
		// Zones whose winter time is flagged as daylight saving.
		// ssh-keygen reads 14:00 as 14:00Z all year.
		{
			in:     "202401011400",
			loc:    dublin,
			after:  "2024-01-01T14:00:00Z",
			before: "2024-01-01T13:00:00Z",
		},
		{
			in:     "202407011400",
			loc:    dublin,
			after:  "2024-07-01T14:00:00Z",
			before: "2024-07-01T13:00:00Z",
		},
		{
			in:     "202001011400",
			loc:    dublin,
			after:  "2020-01-01T14:00:00Z",
			before: "2020-01-01T13:00:00Z",
		},
		{
			in:     "202401011400",
			loc:    casablanca,
			after:  "2024-01-01T14:00:00Z",
			before: "2024-01-01T13:00:00Z",
		},
		{
			in:     "202407011400",
			loc:    casablanca,
			after:  "2024-07-01T14:00:00Z",
			before: "2024-07-01T13:00:00Z",
		},
		{
			in:     "202007011400",
			loc:    casablanca,
			after:  "2020-07-01T14:00:00Z",
			before: "2020-07-01T13:00:00Z",
		},
		// Normalised values ssh-keygen accepts.
		{
			in:     "20240230",
			loc:    time.UTC,
			after:  "2024-03-01T00:00:00Z",
			before: "",
		},
		{
			in:     "20240600",
			loc:    time.UTC,
			after:  "2024-05-31T00:00:00Z",
			before: "",
		},
		{
			in:     "20240300",
			loc:    time.UTC,
			after:  "2024-02-29T00:00:00Z",
			before: "",
		},
		{
			in:     "20240100",
			loc:    time.UTC,
			after:  "2023-12-31T00:00:00Z",
			before: "",
		},
		{
			in:     "20230300",
			loc:    time.UTC,
			after:  "2023-02-28T00:00:00Z",
			before: "",
		},
		{
			in:     "20240601120060",
			loc:    time.UTC,
			after:  "2024-06-01T12:01:00Z",
			before: "",
		},
		{
			in:     "99991231",
			loc:    time.UTC,
			after:  "9999-12-31T00:00:00Z",
			before: "",
		},
		{
			in:     "19700102",
			loc:    time.UTC,
			after:  "1970-01-02T00:00:00Z",
			before: "",
		},
		{
			in:     "19700101000001Z",
			loc:    time.UTC,
			after:  "1970-01-01T00:00:01Z",
			before: "",
		},
		{
			in:     "197001010001Z",
			loc:    time.UTC,
			after:  "1970-01-01T00:01:00Z",
			before: "",
		},
	}
	for _, c := range cases {
		t.Run(c.in+"@"+c.loc.String(), func(t *testing.T) {
			ts, err := parseTimestamp(c.in, c.loc)
			require.NoError(t, err)
			after := mustUTC(t, c.after)
			before := after
			if c.before != "" {
				before = mustUTC(t, c.before)
			}
			assert.True(t, after.Equal(ts.bound(false)), "valid-after %v, want %v", ts.bound(false), after)
			assert.True(t, before.Equal(ts.bound(true)), "valid-before %v, want %v", ts.bound(true), before)
		})
	}
}

func TestParseTimestamp_Invalid(t *testing.T) {
	amsterdam := loadLocation(t, "Europe/Amsterdam")
	for _, in := range []string{
		"", "Z", "2024", "2024060", "2024060100", "202406011", "202406010000000",
		"20240601T1200", "2024-06-01", "now", "1700000000", "20240601 1200",
		" 20240601", "20240601 ", "+2024060", "20240601ZZ", "20240601X",
		"20241301", "20240001", "20240132", "20240199", "202406012400",
		"202406011260", "20240601235961", "20240601235999",
		// At or before the epoch.
		"19700101", "19691231", "19000101", "19700101000000Z", "19700101Z",
		"00000000", "00010101Z", "1970010100Z", "197001010000Z",
	} {
		t.Run(in, func(t *testing.T) {
			_, err := parseTimestamp(in, time.UTC)
			assert.Error(t, err)
		})
	}
	t.Run("epoch under one offset only", func(t *testing.T) {
		// New York was -05:00 and -04:00 in 1969: 19:30 on 31 December
		// is 00:30Z or 23:30Z the day before, so only one reading is at
		// or before the epoch and the value is kept.
		ny := loadLocation(t, "America/New_York")
		ts, err := parseTimestamp("196912311930", ny)
		require.NoError(t, err)
		assert.True(t, ts.bound(false).Equal(mustUTC(t, "1970-01-01T00:30:00Z")))
		assert.True(t, ts.bound(true).Equal(mustUTC(t, "1969-12-31T23:30:00Z")))
		_, err = parseTimestamp("196912311900", ny)
		assert.Error(t, err)
	})
	t.Run("epoch in local time", func(t *testing.T) {
		// 1970-01-01T01:00 in Amsterdam (+01:00 all of 1970) is the epoch.
		_, err := parseTimestamp("197001010100", amsterdam)
		assert.Error(t, err)
		_, err = parseTimestamp("197001010101", amsterdam)
		assert.NoError(t, err)
	})
}

func TestParse_Location(t *testing.T) {
	amsterdam := loadLocation(t, "Europe/Amsterdam")
	_, k := testKey(t)
	in := []byte(`a@x valid-after="202406011400",valid-before="202406011430" ` + k)

	e, _, err := Parse(in, &ParseOptions{Location: amsterdam})
	require.NoError(t, err)
	assert.True(t, e.ValidAfter.Equal(mustUTC(t, "2024-06-01T13:00:00Z")), e.ValidAfter.String())
	assert.True(t, e.ValidBefore.Equal(mustUTC(t, "2024-06-01T12:30:00Z")), e.ValidBefore.String())

	e, _, err = Parse(in, &ParseOptions{})
	require.NoError(t, err)
	ts, err := parseTimestamp("202406011400", time.Local)
	require.NoError(t, err)
	assert.True(t, e.ValidAfter.Equal(ts.bound(false)))
}

func TestParse_BoundOrder(t *testing.T) {
	amsterdam := loadLocation(t, "Europe/Amsterdam")
	opts := &ParseOptions{Location: amsterdam}
	_, k := testKey(t)
	cases := []struct {
		name    string
		options string
		ok      bool
	}{
		{"local, same year", `valid-after="202406011400",valid-before="202406011401"`, true},
		{"local, equal", `valid-after="202406011400",valid-before="202406011400"`, false},
		{"UTC, equal", `valid-after="202406011400Z",valid-before="202406011400Z"`, false},
		{"mixed, apart", `valid-after="202406011400Z",valid-before="202406011700"`, true},
		// 14:30 local is 13:30Z at the standard offset, after 13:00Z, but
		// 12:30Z at the summer one; ssh-keygen may accept the line, so it
		// is kept (TestEntryValidity covers the lookup).
		{"mixed, order open", `valid-after="202406011300Z",valid-before="202406011430"`, true},
		{"mixed, before first", `valid-after="202406011400Z",valid-before="202406011400"`, false},
		{"local, years apart", `valid-after="20231231",valid-before="20240102"`, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := Parse([]byte("a@x "+c.options+" "+k), opts)
			if c.ok {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, ErrMalformedEntry)
			}
		})
	}
}

func TestEntryValidity(t *testing.T) {
	amsterdam := loadLocation(t, "Europe/Amsterdam")
	ny := loadLocation(t, "America/New_York")
	_, k := testKey(t)
	type check struct {
		at                   string
		definitely, possibly bool
	}
	cases := []struct {
		name    string
		options string
		loc     *time.Location
		checks  []check
	}{
		// valid-before 14:00 in Amsterdam is 12:00Z (summer offset) or
		// 13:00Z (ssh-keygen's standard offset).
		{
			name:    "Amsterdam summer valid-before",
			options: `valid-before="202406011400"`,
			loc:     amsterdam,
			checks: []check{
				{"2024-06-01T11:59:00Z", true, true},
				{"2024-06-01T12:00:00Z", true, true},
				{"2024-06-01T12:30:00Z", false, true},
				{"2024-06-01T13:00:00Z", false, true},
				{"2024-06-01T13:01:00Z", false, false},
			},
		},
		// valid-after 14:00 is 13:00Z (strict) or 12:00Z (lenient).
		{
			name:    "Amsterdam summer valid-after",
			options: `valid-after="202406011400"`,
			loc:     amsterdam,
			checks: []check{
				{"2024-06-01T11:59:00Z", false, false},
				{"2024-06-01T12:30:00Z", false, true},
				{"2024-06-01T13:00:00Z", true, true},
			},
		},
		{
			name:    "Z bounds are never ambiguous",
			options: `valid-after="202406011200Z",valid-before="202406011400Z"`,
			loc:     amsterdam,
			checks: []check{
				{"2024-06-01T11:59:59Z", false, false},
				{"2024-06-01T12:00:00Z", true, true},
				{"2024-06-01T14:00:00Z", true, true},
				{"2024-06-01T14:00:01Z", false, false},
			},
		},
		{
			name:    "single offset all year",
			options: `valid-before="202406011400"`,
			loc:     time.UTC,
			checks: []check{
				{"2024-06-01T14:00:00Z", true, true},
				{"2024-06-01T14:00:01Z", false, false},
			},
		},
		// The order is open: the strict window is empty.
		{
			name:    "open order",
			options: `valid-after="202406011300Z",valid-before="202406011430"`,
			loc:     amsterdam,
			checks: []check{
				{"2024-06-01T13:15:00Z", false, true},
				{"2024-06-01T13:31:00Z", false, false},
			},
		},
		// ssh-keygen may refuse the line as at the epoch.
		{
			name:    "epoch under one offset",
			options: `valid-after="196912311930"`,
			loc:     ny,
			checks: []check{
				{"2026-06-01T00:00:00Z", false, true},
			},
		},
		{
			name:    "valid-before epoch under one offset",
			options: `valid-before="196912311930"`,
			loc:     ny,
			checks: []check{
				{"1969-12-31T23:00:00Z", false, true},
			},
		},
		{
			name:    "unbounded",
			options: "",
			loc:     time.UTC,
			checks: []check{
				{"2026-06-01T00:00:00Z", true, true},
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, _, err := Parse([]byte("a@x "+c.options+" "+k), &ParseOptions{Location: c.loc})
			require.NoError(t, err)
			for _, ch := range c.checks {
				d, p := e.validity(mustUTC(t, ch.at))
				assert.Equal(t, ch.definitely, d, "definitelyValid at %s", ch.at)
				assert.Equal(t, ch.possibly, p, "possiblyValid at %s", ch.at)
			}
		})
	}

	t.Run("hand-built entry uses its bounds", func(t *testing.T) {
		e := &Entry{ValidBefore: mustUTC(t, "2024-06-01T12:00:00Z")}
		d, p := e.validity(mustUTC(t, "2024-06-01T12:00:00Z"))
		assert.True(t, d)
		assert.True(t, p)
		d, p = e.validity(mustUTC(t, "2024-06-01T12:00:01Z"))
		assert.False(t, d)
		assert.False(t, p)
	})
}

func TestYearOffsets_Cache(t *testing.T) {
	var locs []*time.Location
	for _, name := range []string{
		"Europe/Amsterdam", "Australia/Sydney", "Europe/Dublin",
		"Africa/Casablanca", "America/New_York", "Pacific/Auckland",
	} {
		locs = append(locs, loadLocation(t, name))
	}
	locs = append(locs, time.UTC, time.Local, time.FixedZone("x", 5*3600))
	years := []int{1, 1970, 2024, 2041, 9999}

	t.Run("size is bounded", func(t *testing.T) {
		// Fill the cache with made-up entries; the next miss empties it.
		offsetCache.Lock()
		if offsetCache.m == nil {
			offsetCache.m = make(map[offsetKey][2]int)
		}
		for i := len(offsetCache.m); i < maxCachedOffsets; i++ {
			offsetCache.m[offsetKey{time.UTC, -i}] = [2]int{1, 1}
		}
		offsetCache.Unlock()
		// Each FixedZone is a location of its own, so a key of its own.
		minOff, maxOff := yearOffsets(2024, time.FixedZone("x", 7))
		assert.Equal(t, 7, minOff)
		assert.Equal(t, 7, maxOff)
		offsetCache.Lock()
		n := len(offsetCache.m)
		offsetCache.Unlock()
		assert.Equal(t, 1, n)
	})
	t.Run("concurrent use", func(t *testing.T) {
		var wg sync.WaitGroup
		for i := range 4 {
			wg.Go(func() {
				for j, y := range years {
					loc := locs[(i+j)%len(locs)]
					wantMin, wantMax := sampleYearOffsets(y, loc)
					minOff, maxOff := yearOffsets(y, loc)
					if minOff != wantMin || maxOff != wantMax {
						t.Errorf("%s %d: %d, %d; want %d, %d", loc, y, minOff, maxOff, wantMin, wantMax)
					}
				}
			})
		}
		wg.Wait()
	})
}

func BenchmarkYearOffsets(b *testing.B) {
	loc, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		b.Skip(err)
	}
	b.Run("sampled", func(b *testing.B) {
		for b.Loop() {
			sampleYearOffsets(2024, loc)
		}
	})
	b.Run("cached", func(b *testing.B) {
		yearOffsets(2024, loc)
		for b.Loop() {
			yearOffsets(2024, loc)
		}
	})
}

func BenchmarkParseTimestamp_Local(b *testing.B) {
	loc, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		b.Skip(err)
	}
	for b.Loop() {
		if _, err := parseTimestamp("202406011400", loc); err != nil {
			b.Fatal(err)
		}
	}
}
