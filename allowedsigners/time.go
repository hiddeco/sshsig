package allowedsigners

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// offsetSampleStep is the interval at which yearOffsets samples a
// location's UTC offset.
const offsetSampleStep = 30 * time.Minute

// timestamp is a parsed valid-after or valid-before value.
type timestamp struct {
	// wall holds the written fields, normalised, as if in UTC.
	wall time.Time
	// utc reports a "Z" suffix: wall is then the instant itself.
	utc bool
	// year is the written year, which picks the location's offsets.
	year int
	// earliest and latest are the instants the value stands for under
	// the location's largest and smallest UTC offset around its year
	// (see yearOffsets). They are equal for a "Z" value.
	earliest, latest time.Time
}

// bound returns the strict reading of ts as a valid-before (before
// true) or valid-after bound: the instant that makes the window
// narrowest.
//
// A value with "Z" is UTC. Without it, ssh-keygen uses the location's
// standard offset, which platforms and zones disagree on (Europe/Dublin
// and Africa/Casablanca flag their winter time as daylight saving). So
// that no bound is wider than ssh-keygen's on any platform, valid-after
// uses the smallest offset the location has around that year (the latest
// instant) and valid-before the largest (the earliest instant).
func (ts timestamp) bound(before bool) time.Time {
	if before {
		return ts.earliest
	}
	return ts.latest
}

// lenientBound returns the widest reading of ts as a bound: the window
// ssh-keygen could use on some platform.
func (ts timestamp) lenientBound(before bool) time.Time {
	return ts.bound(!before)
}

// parseTimestamp parses YYYYMMDD, YYYYMMDDHHMM or YYYYMMDDHHMMSS, with an
// optional "Z" or "z" for UTC.
//
// Fields are range checked (month 1-12, day 0-31, hour 0-23, minute 0-59,
// second 0-60) and then normalised as ssh-keygen does: day 00 is the last
// day of the previous month, 20240230 is 2024-03-01 and a second of 60 is
// the next minute. Values that stand for an instant at or before the
// Unix epoch under every offset around the year are refused.
func parseTimestamp(s string, loc *time.Location) (timestamp, error) {
	digits := s
	utc := false
	if n := len(digits); n > 0 && (digits[n-1] == 'Z' || digits[n-1] == 'z') {
		digits, utc = digits[:n-1], true
	}
	switch len(digits) {
	case 8, 12, 14:
	default:
		return timestamp{}, fmt.Errorf("invalid time %q", s)
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return timestamp{}, fmt.Errorf("invalid time %q", s)
		}
	}
	num := func(i, n int) int {
		v := 0
		for _, c := range digits[i : i+n] {
			v = v*10 + int(c-'0')
		}
		return v
	}
	year, month, day := num(0, 4), num(4, 2), num(6, 2)
	var hour, minute, sec int
	if len(digits) >= 12 {
		hour, minute = num(8, 2), num(10, 2)
	}
	if len(digits) == 14 {
		sec = num(12, 2)
	}
	if month < 1 || month > 12 || day > 31 || hour > 23 || minute > 59 || sec > 60 {
		return timestamp{}, fmt.Errorf("invalid time %q", s)
	}

	ts := timestamp{
		wall: time.Date(year, time.Month(month), day, hour, minute, sec, 0, time.UTC),
		utc:  utc,
		year: year,
	}
	ts.earliest, ts.latest = ts.wall, ts.wall
	if !utc {
		minOff, maxOff := yearOffsets(year, loc)
		ts.earliest = ts.wall.Add(-time.Duration(maxOff) * time.Second)
		ts.latest = ts.wall.Add(-time.Duration(minOff) * time.Second)
	}
	if ts.latest.Unix() <= 0 {
		return timestamp{}, errors.New("time at or before the Unix epoch")
	}
	return ts, nil
}

// maxCachedOffsets bounds the number of (location, year) pairs whose
// offsets yearOffsets keeps.
const maxCachedOffsets = 1024

// offsetKey identifies a cached result of sampleYearOffsets. Locations
// are compared by pointer: a [*time.Location] never changes, but two
// loaded separately (each [time.LoadLocation] call returns a new one) are
// cached
// separately.
type offsetKey struct {
	loc  *time.Location
	year int
}

// offsetCache holds the results of sampleYearOffsets, which takes up to
// a millisecond each. When it reaches maxCachedOffsets entries it is
// emptied, so a caller loading a new location for every parse cannot
// grow it without bound; the entries keep their locations alive until
// then. A workload cycling through more than maxCachedOffsets distinct
// (location, year) pairs thrashes it: each reset sends every pair back
// to sampling, so the worst case is the uncached cost, never worse.
var offsetCache struct {
	sync.Mutex
	m map[offsetKey][2]int
}

// yearOffsets returns the smallest and largest UTC offset, in seconds,
// that loc (nil means [time.Local]) has at any instant from 1 December of
// the year before year to 1 February of the year after, which covers
// values that normalise into a neighbouring year (day 00, second 60).
// Results are cached per location and year; see offsetCache.
func yearOffsets(year int, loc *time.Location) (minOff, maxOff int) {
	if loc == nil {
		loc = time.Local
	}
	k := offsetKey{loc, year}
	offsetCache.Lock()
	v, ok := offsetCache.m[k]
	offsetCache.Unlock()
	if ok {
		return v[0], v[1]
	}
	// Sample without the lock; a concurrent miss on the same key
	// computes the same result.
	minOff, maxOff = sampleYearOffsets(year, loc)
	offsetCache.Lock()
	if offsetCache.m == nil || len(offsetCache.m) >= maxCachedOffsets {
		offsetCache.m = make(map[offsetKey][2]int)
	}
	offsetCache.m[k] = [2]int{minOff, maxOff}
	offsetCache.Unlock()
	return minOff, maxOff
}

// sampleYearOffsets computes yearOffsets for a non-nil loc.
//
// The offsets are sampled every half hour instead of walking
// Time.ZoneBounds, which can report a bound before the time it was asked
// about once a zone's offsets come from its rule string, and so miss
// offsets. Every offset period in the zone database lasts far longer.
func sampleYearOffsets(year int, loc *time.Location) (minOff, maxOff int) {
	t := time.Date(year-1, time.December, 1, 0, 0, 0, 0, time.UTC)
	end := time.Date(year+1, time.February, 1, 0, 0, 0, 0, time.UTC)
	_, minOff = t.In(loc).Zone()
	maxOff = minOff
	for ; !t.After(end); t = t.Add(offsetSampleStep) {
		_, off := t.In(loc).Zone()
		minOff, maxOff = min(minOff, off), max(maxOff, off)
	}
	return minOff, maxOff
}

// notAfter reports whether ssh-keygen refuses valid-before b as not
// after valid-after a, whatever offset it applies. Two UTC values
// compare exactly, and so do two local values in the same year, where
// ssh-keygen applies one offset to both. Otherwise the line is refused
// only when every reading puts b at or before a; when the readings
// leave the order open it is kept, and its strict window is empty
// whenever ssh-keygen's reading refuses it.
func notAfter(b, a timestamp) bool {
	if b.utc && a.utc || !b.utc && !a.utc && b.year == a.year {
		return !b.wall.After(a.wall)
	}
	return !b.latest.After(a.earliest)
}
