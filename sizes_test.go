package octets_test

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	octets "ltr8.io/bytes"
)

// The sizes that no case of the hub's suite can hold, as the hub's docs/adding-a-port.md and its
// cases' README, The options, state them. Each is asked in each of the four formats, through each
// read and each write this port has: of a text, of a range of one, of octets and into an array,
// the quiet reads, the value function, the text as given, the count and the checks. The value is
// that many octets each 0, and the text the one the format writes for it. Each is read and written,
// or each refusal is held to its constraint, its bound and its count:
//
//   - with no option, 16,777,216 octets, read and written; 16,777,217, refused for MaxLength with
//     a bound of 16,777,216 and a count of 16,777,217;
//   - with a MaxLength of 134,217,728, 134,217,728 octets, read and written; 134,217,729, refused
//     for MaxLength with a bound of 134,217,728 and a count of 134,217,729;
//   - with a Length of 10 and no MaxLength, 134,217,728 octets, refused for Length with a bound of
//     10 and a count of 134,217,728; 134,217,729, refused for MaxLength with a bound of 134,217,728
//     and a count of 134,217,729.
func TestTheSizesTheHubStates(t *testing.T) {
	// The texts are up to 268 MB, of base16, and the test runs where an int has 32 bits too: the
	// heap is collected sooner, so that no more than a few of them are held at once.
	defer debug.SetGCPercent(debug.SetGCPercent(20))
	refused := func(c octets.Constraint, count, bound int64) *octets.ConstraintError {
		return &octets.ConstraintError{Constraint: c, Count: count, Bound: bound}
	}
	for _, encoding := range octets.Encodings() {
		for _, tc := range []struct {
			name    string
			options octets.Options
			sizes   map[int]*octets.ConstraintError // nil where the size is read and written.
		}{
			{"no option", octets.Options{}, map[int]*octets.ConstraintError{
				defMax:     nil,
				defMax + 1: refused(octets.ConstraintMaxLength, defMax+1, defMax),
			}},
			{"a MaxLength of 128 MiB", octets.Options{MaxLength: new(int64(topMax))}, map[int]*octets.ConstraintError{
				topMax:     nil,
				topMax + 1: refused(octets.ConstraintMaxLength, topMax+1, topMax),
			}},
			{"a Length of 10", octets.Options{Length: new(int64(10))}, map[int]*octets.ConstraintError{
				topMax:     refused(octets.ConstraintLength, topMax, 10),
				topMax + 1: refused(octets.ConstraintMaxLength, topMax+1, topMax),
			}},
		} {
			f, err := newFormat(encoding, tc.options)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range []int{defMax, defMax + 1, topMax, topMax + 1} {
				want, asked := tc.sizes[n]
				if !asked {
					continue
				}
				for _, problem := range holdTheSize(f, n, want) {
					t.Errorf("%v, %s, %d octets: %s", encoding, tc.name, n, problem)
				}
				runtime.GC()
			}
		}
	}
}

// holdTheSize asks every read and write of a format of n octets each 0, and of the text the format
// writes for them, and answers what was not as want says: nil where they are read and written.
func holdTheSize(f *octets.Format, n int, want *octets.ConstraintError) (problems []string) {
	fail := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	padded := "~" + textOfZeros(f.Encoding(), n) + "~" // A range of a larger text.
	text := padded[1 : len(padded)-1]
	from, to := 1, len(padded)-1
	// refusal holds what a read or a write answers to want, its octets or its text of n octets.
	refusal := func(name string, got int, err error) {
		if want == nil {
			if err != nil || got != n {
				fail("%s: %d, %v, and not the %d read or written", name, got, err, n)
			}
			return
		}
		var constraint *octets.ConstraintError
		if !errors.As(err, &constraint) || *constraint != *want {
			fail("%s: %v, want %+v", name, err, *want)
		}
	}
	quiet := func(name string, got int, ok bool) {
		if ok != (want == nil) || ok && got != n {
			fail("%s: %d, %v", name, got, ok)
		}
	}
	zero := func(name string, octets []byte) {
		if want == nil && bytes.Count(octets, []byte{0}) != n {
			fail("%s: the octets read are not %d each 0", name, n)
		}
	}
	length := func(o []byte) int { return len(o) }
	// whole is n where a read or a write answers the very text, and -1 where it answers another.
	whole := func(got, of string) int {
		if got != of {
			return -1
		}
		return n
	}
	wholeOf := func(got string, of []byte) int {
		if got != string(of) { // A comparison, which copies nothing.
			return -1
		}
		return n
	}

	// The reads of a text and of a range of one.
	for name, read := range map[string]func() ([]byte, error){
		"Parse":      func() ([]byte, error) { return f.Parse(text) },
		"ParseRange": func() ([]byte, error) { return f.ParseRange(padded, from, to) },
	} {
		got, err := read()
		refusal(name, len(got), err)
		zero(name, got)
		runtime.GC()
	}
	if want != nil {
		// A text of the size that is not of the format is refused for the size, which is judged
		// first.
		_, err := f.Parse("$" + text[1:])
		refusal("Parse of a text not of the format", 0, err)
		runtime.GC()
	}
	for name, read := range map[string]func() ([]byte, bool){
		"TryParse":      func() ([]byte, bool) { return f.TryParse(text) },
		"TryParseRange": func() ([]byte, bool) { return f.TryParseRange(padded, from, to) },
	} {
		got, ok := read()
		quiet(name, len(got), ok)
		runtime.GC()
	}
	for name, read := range map[string]func() (string, error){
		"ParseString":      func() (string, error) { return f.ParseString(text) },
		"ParseStringRange": func() (string, error) { return f.ParseStringRange(padded, from, to) },
	} {
		got, err := read()
		refusal(name, whole(got, text), err)
	}
	for name, read := range map[string]func() (string, bool){
		"TryParseString":      func() (string, bool) { return f.TryParseString(text) },
		"TryParseStringRange": func() (string, bool) { return f.TryParseStringRange(padded, from, to) },
	} {
		got, ok := read()
		quiet(name, whole(got, text), ok)
	}
	for name, valid := range map[string]bool{"Valid": f.Valid(text), "ValidRange": f.ValidRange(padded, from, to),
		"WritableString": f.WritableString(text)} {
		if valid != (want == nil) {
			fail("%s: %v", name, valid)
		}
	}
	for name, count := range map[string]func() (int, bool){
		"Count":      func() (int, bool) { return f.Count(text) },
		"CountRange": func() (int, bool) { return f.CountRange(padded, from, to) },
	} {
		// Count judges no option: it answers the octets of every text of the format.
		if got, ok := count(); !ok || got != n {
			fail("%s: %d, %v", name, got, ok)
		}
	}
	var dst []byte
	if want == nil {
		dst = make([]byte, n)
	}
	for name, read := range map[string]func() (int, error){
		"ParseInto":      func() (int, error) { return f.ParseInto(dst, text) },
		"ParseIntoRange": func() (int, error) { return f.ParseIntoRange(dst, padded, from, to) },
		"ParseValue":     func() (int, error) { return octets.ParseValue(f, text, length) },
		"ParseValueRange": func() (int, error) {
			return octets.ParseValueRange(f, padded, from, to, length)
		},
	} {
		clear(dst)
		got, err := read()
		refusal(name, got, err)
		if strings.HasPrefix(name, "ParseInto") {
			zero(name, dst)
		}
		runtime.GC()
	}
	for name, read := range map[string]func() (int, bool){
		"TryParseInto":      func() (int, bool) { return f.TryParseInto(dst, text) },
		"TryParseIntoRange": func() (int, bool) { return f.TryParseIntoRange(dst, padded, from, to) },
		"TryParseValue":     func() (int, bool) { return octets.TryParseValue(f, text, length) },
		"TryParseValueRange": func() (int, bool) {
			return octets.TryParseValueRange(f, padded, from, to, length)
		},
	} {
		got, ok := read()
		quiet(name, got, ok)
		runtime.GC()
	}

	// The writes: of the text as given, and of the octets.
	written, err := f.AppendString(nil, text)
	if refusal("AppendString", whole(string(written), text), err); want != nil && written != nil {
		fail("AppendString: a refused write appended")
	}
	written = nil
	runtime.GC()
	zeros := make([]byte, n)
	written, err = f.Append(nil, zeros)
	if refusal("Append", whole(string(written), text), err); want != nil && written != nil {
		fail("Append: a refused write appended")
	}
	if f.Writable(zeros) != (want == nil) {
		fail("Writable: %v", !(want == nil))
	}
	written, dst = nil, nil
	runtime.GC()

	// The reads of octets, of a range of an array that holds the text.
	array := []byte(padded)
	padded, text = "", ""
	runtime.GC()
	got, err := f.ParseBytes(array, from, to)
	refusal("ParseBytes", len(got), err)
	zero("ParseBytes", got)
	got = nil
	runtime.GC()
	got, ok := f.TryParseBytes(array, from, to)
	quiet("TryParseBytes", len(got), ok)
	got = nil
	runtime.GC()
	s, err := f.ParseStringBytes(array, from, to)
	refusal("ParseStringBytes", wholeOf(s, array[from:to]), err)
	s = ""
	runtime.GC()
	s, ok = f.TryParseStringBytes(array, from, to)
	quiet("TryParseStringBytes", wholeOf(s, array[from:to]), ok)
	s = ""
	runtime.GC()
	if f.ValidBytes(array, from, to) != (want == nil) {
		fail("ValidBytes: %v", want != nil)
	}
	if got, ok := f.CountBytes(array, from, to); !ok || got != n {
		fail("CountBytes: %d, %v", got, ok)
	}
	if want == nil {
		dst = make([]byte, n)
	}
	read, err := f.ParseIntoBytes(dst, array, from, to)
	refusal("ParseIntoBytes", read, err)
	if want == nil {
		zero("ParseIntoBytes", dst)
		clear(dst)
	}
	read, ok = f.TryParseIntoBytes(dst, array, from, to)
	quiet("TryParseIntoBytes", read, ok)
	dst = nil
	runtime.GC()
	read, err = octets.ParseValueBytes(f, array, from, to, length)
	refusal("ParseValueBytes", read, err)
	runtime.GC()
	read, ok = octets.TryParseValueBytes(f, array, from, to, length)
	quiet("TryParseValueBytes", read, ok)
	return problems
}
