package allowedsigners

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// FuzzParse checks Parse on any input, seeded with every TestParse
// input.
func FuzzParse(f *testing.F) {
	key, k := testKey(f)
	for _, c := range parseCases(f, key) {
		f.Add([]byte(c.in + "\n"))
	}
	for _, in := range lineEndingInputs(k) {
		f.Add([]byte(in))
	}
	f.Add([]byte(parseAllInput(k)))
	f.Add([]byte(`a@x valid-after="202406011400",valid-before="20240602" ` + k))
	f.Add([]byte(`a@x valid-before="19700101" ` + k))

	f.Fuzz(func(t *testing.T, in []byte) {
		e, rest, err := Parse(in, nil)
		if err != io.EOF && (len(rest) >= len(in) || !bytes.HasSuffix(in, rest)) {
			t.Fatalf("rest %q is not a proper suffix of %q", rest, in)
		}
		if err != nil {
			if e != nil {
				t.Fatalf("entry with error %v", err)
			}
			if err != io.EOF && !errors.Is(err, ErrMalformedEntry) {
				t.Fatalf("error %v does not wrap ErrMalformedEntry", err)
			}
			if err != io.EOF && !strings.HasPrefix(err.Error(), "allowedsigners: ") {
				t.Fatalf("error %q lacks the package prefix", err)
			}
			return
		}
		// Principals keep empty elements; Namespaces may be
		// nil or any slice, including a non-nil empty one.
		if e.Key == nil || len(e.Principals) == 0 {
			t.Fatalf("entry without key or principals: %+v", e)
		}
		checkBounds(t, e)
	})
}

// checkBounds checks that each of e's bounds is set in both readings or
// in neither, that a set bound is after the epoch in at least one
// reading, and that the lenient window holds the strict one.
func checkBounds(t *testing.T, e *Entry) {
	t.Helper()
	for _, b := range []struct {
		name            string
		strict, lenient time.Time
		before          bool
	}{
		{"valid-after", e.ValidAfter, e.lenientAfter, false},
		{"valid-before", e.ValidBefore, e.lenientBefore, true},
	} {
		if b.strict.IsZero() != b.lenient.IsZero() {
			t.Fatalf("%s: strict %v, lenient %v", b.name, b.strict, b.lenient)
		}
		if b.strict.IsZero() {
			continue
		}
		if b.strict.Unix() <= 0 && b.lenient.Unix() <= 0 {
			t.Fatalf("%s at or before the epoch in both readings: %v, %v", b.name, b.strict, b.lenient)
		}
		if b.before && b.lenient.Before(b.strict) || !b.before && b.lenient.After(b.strict) {
			t.Fatalf("%s: lenient %v is inside strict %v", b.name, b.lenient, b.strict)
		}
	}
	// What is definitely valid is possibly valid.
	for _, at := range []time.Time{e.ValidAfter, e.ValidBefore, e.lenientAfter, e.lenientBefore} {
		if at.IsZero() {
			continue
		}
		for _, d := range []time.Duration{-time.Second, 0, time.Second} {
			if definitely, possibly := e.validity(at.Add(d)); definitely && !possibly {
				t.Fatalf("definitely but not possibly valid at %v", at.Add(d))
			}
		}
	}
}

// FuzzParseAll checks that ParseAll reads the same entries and refuses
// as many lines as repeated calls to Parse, with increasing line
// numbers.
func FuzzParseAll(f *testing.F) {
	key, k := testKey(f)
	f.Add([]byte(parseAllInput(k)))
	for _, in := range lineEndingInputs(k) {
		f.Add([]byte(in))
	}
	var all strings.Builder
	for _, c := range parseCases(f, key) {
		all.WriteString(c.in + "\n")
	}
	f.Add([]byte(all.String()))

	f.Fuzz(func(t *testing.T, in []byte) {
		l, err := ParseAll(bytes.NewReader(in), nil)
		var perrs []*ParseError
		if err != nil {
			joined, ok := err.(interface{ Unwrap() []error })
			if !ok {
				t.Fatalf("%T is not a joined error", err)
			}
			for _, e := range joined.Unwrap() {
				var pe *ParseError
				if !errors.As(e, &pe) || !errors.Is(pe, ErrMalformedEntry) {
					t.Fatalf("not a *ParseError wrapping ErrMalformedEntry: %v", e)
				}
				if len(pe.Text) > maxErrorText {
					t.Fatalf("text of %d bytes", len(pe.Text))
				}
				perrs = append(perrs, pe)
			}
		}

		var entries, refused int
		for rest := in; ; {
			e, r, err := Parse(rest, nil)
			if err == io.EOF {
				break
			}
			rest = r
			if err != nil {
				refused++
				continue
			}
			if entries >= len(l) {
				t.Fatalf("Parse finds more than %d entries", len(l))
			}
			got := l[entries]
			if !bytes.Equal(got.Key.Marshal(), e.Key.Marshal()) || !slices.Equal(got.Principals, e.Principals) {
				t.Fatalf("entry %d: %+v, Parse gives %+v", entries, got, e)
			}
			entries++
		}
		if entries != len(l) || refused != len(perrs) {
			t.Fatalf("ParseAll: %d entries, %d refused; Parse: %d, %d", len(l), len(perrs), entries, refused)
		}

		// Entries and refused lines interleave in strictly increasing
		// line order, within the input.
		prev, lines := 0, bytes.Count(in, []byte{'\n'})+1
		for i, j := 0, 0; i < len(l) || j < len(perrs); {
			var n int
			if j == len(perrs) || i < len(l) && l[i].Line < perrs[j].Line {
				n = l[i].Line
				i++
			} else {
				n = perrs[j].Line
				j++
			}
			if n <= prev || n > lines {
				t.Fatalf("line %d after %d, of %d", n, prev, lines)
			}
			prev = n
		}
	})
}
