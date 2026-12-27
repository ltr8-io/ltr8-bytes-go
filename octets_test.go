package octets_test

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	octets "ltr8.io/bytes"
)

const (
	mib     = 1 << 20
	defMax  = 16 * mib
	topMax  = 128 * mib
	rfcText = "Zm9vYmFy"
)

// standard answers the format of an encoding of no other option.
func standard(e octets.Encoding) *octets.Format {
	switch e {
	case octets.Base64URL:
		return octets.StandardBase64URL
	case octets.Base32:
		return octets.StandardBase32
	case octets.Base16:
		return octets.StandardBase16
	}
	return octets.Standard
}

// newFormat makes the format of an encoding and options.
func newFormat(e octets.Encoding, o octets.Options) (*octets.Format, error) {
	o.Encoding = e
	return octets.NewFormat(o)
}

// widest is the format of an encoding of the greatest maximum, which writes any octets a test
// makes.
func widest(e octets.Encoding) *octets.Format {
	f, err := newFormat(e, octets.Options{MaxLength: new(int64(topMax))})
	if err != nil {
		panic(err)
	}
	return f
}

// textOf is the text of octets as the encoding writes it, by the format of the greatest maximum.
func textOf(e octets.Encoding, raw []byte) string {
	text, err := widest(e).Append(nil, raw)
	if err != nil {
		panic(err)
	}
	return string(text)
}

// violation answers the option that a number of octets breaks, as a write of them refuses it, and
// holds Writable to that write.
func violation(f *octets.Format, raw []byte) (octets.Constraint, bool) {
	_, err := f.Append(nil, raw)
	if f.Writable(raw) != (err == nil) {
		panic("Writable and Append part")
	}
	if refused, ok := err.(*octets.ConstraintError); ok {
		return refused.Constraint, true
	}
	if err != nil {
		panic(err)
	}
	return "", false
}

// refusal reads text and answers the reason and the index of its refusal, and fails where the read
// is anything else. The error is asserted to be the *SyntaxError itself, not wrapped.
func refusal(t *testing.T, encoding octets.Encoding, text string) (octets.Reason, int) {
	t.Helper()
	got, err := standard(encoding).Parse(text)
	refused, ok := err.(*octets.SyntaxError)
	if !ok {
		t.Fatalf("%q: %v is no *SyntaxError", text, err)
	}
	if got != nil {
		t.Errorf("%q: octets %x beside a refusal", text, got)
	}
	return refused.Reason, refused.Index
}

// textOfZeros is the text of n octets that are 0, for any n, made without the octets: whole
// quanta of the character for 0, and the end that n leaves.
func textOfZeros(encoding octets.Encoding, n int) string {
	switch encoding {
	case octets.Base64, octets.Base64URL:
		return strings.Repeat("A", n/3*4) + []string{"", "AA==", "AAA="}[n%3]
	case octets.Base32:
		return strings.Repeat("A", n/5*8) + []string{"", "AA======", "AAAA====", "AAAAA===", "AAAAAAA="}[n%5]
	}
	return strings.Repeat("0", 2*n)
}

func TestTheHelperThatMakesALongText(t *testing.T) {
	for _, encoding := range octets.Encodings() {
		for n := range 40 {
			if got, want := textOfZeros(encoding, n), textOf(encoding, make([]byte, n)); got != want {
				t.Errorf("%d, %d octets: %q, want %q", encoding, n, got, want)
			}
		}
	}
}

// The default is 16 MiB of octets and the upper bound is 128 MiB, for each encoding, and a text
// of one octet more is refused where a text of the limit is read. A refused text is told apart
// from a malformed one by its type, and its count is the octets that its size holds.
func TestTheDefaultAndTheUpperBound(t *testing.T) {
	for _, encoding := range octets.Encodings() {
		for _, tc := range []struct {
			name  string
			limit int
			read  func(string) ([]byte, error)
			valid func(string) bool
		}{
			{"the default", defMax, standard(encoding).Parse, standard(encoding).Valid},
			{"a MaxLength of 128 MiB", topMax, func(text string) ([]byte, error) {
				parser, err := newFormat(encoding, octets.Options{MaxLength: new(int64(topMax))})
				if err != nil {
					t.Fatal(err)
				}
				return parser.Parse(text)
			}, nil},
			{"a Length of 128 MiB", topMax, func(text string) ([]byte, error) {
				parser, err := newFormat(encoding, octets.Options{Length: new(int64(topMax))})
				if err != nil {
					t.Fatal(err)
				}
				return parser.Parse(text)
			}, nil},
		} {
			at := textOfZeros(encoding, tc.limit)
			got, err := tc.read(at)
			if err != nil || len(got) != tc.limit || cap(got) != tc.limit || got[0] != 0 || got[len(got)-1] != 0 ||
				bytes.Count(got, []byte{0}) != tc.limit {
				t.Fatalf("%d, %s: %d octets, %v", encoding, tc.name, len(got), err)
			}
			if tc.valid != nil && !tc.valid(at) {
				t.Errorf("%d, %s: a text of the limit is not valid", encoding, tc.name)
			}
			at, got = "", nil
			over := textOfZeros(encoding, tc.limit+1)
			if got, err = tc.read(over); got != nil {
				t.Errorf("%d, %s: octets beside a refusal", encoding, tc.name)
			}
			// Over a Length of 128 MiB the text is over the MaxLength too, which is 128 MiB where a
			// Length is set, and is judged first: ltr8-io/ltr8-bytes#58.
			want := &octets.ConstraintError{Constraint: octets.ConstraintMaxLength, Count: int64(tc.limit + 1),
				Bound: int64(tc.limit)}
			if refused, ok := err.(*octets.ConstraintError); !ok || *refused != *want {
				t.Errorf("%d, %s: %v, want %v", encoding, tc.name, err, want)
			}
			if tc.valid != nil && tc.valid(over) {
				t.Errorf("%d, %s: a text over the limit is valid", encoding, tc.name)
			}
			// A text that is over the limit and malformed is refused for the limit.
			if _, err := tc.read("$" + over[1:]); !errors.As(err, new(*octets.ConstraintError)) {
				t.Errorf("%d, %s: a malformed text over the limit is refused for %v", encoding, tc.name, err)
			}
			over = ""
			runtime.GC()
		}
	}
}

// A Length set and a MaxLength not admit up to 128 MiB of octets, the most that any option admits,
// and no more: a text of 128 MiB is refused for its Length, and one of an octet more for the
// MaxLength, of 128 MiB, which the refusal is handed. 1.0.0 refused both for the Length:
// ltr8-io/ltr8-bytes#58. A write is judged alike.
func TestALengthAloneAdmitsUpTo128MiB(t *testing.T) {
	f, err := newFormat(octets.Base64, octets.Options{Length: new(int64(5))})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		n    int
		want octets.ConstraintError
	}{
		{topMax, octets.ConstraintError{Constraint: octets.ConstraintLength, Count: topMax, Bound: 5}},
		{topMax + 1, octets.ConstraintError{Constraint: octets.ConstraintMaxLength, Count: topMax + 1, Bound: topMax}},
	} {
		text := textOfZeros(octets.Base64, tc.n)
		_, err := f.Parse(text)
		if refused, ok := err.(*octets.ConstraintError); !ok || *refused != tc.want {
			t.Errorf("%d octets: %v, want %+v", tc.n, err, tc.want)
		}
		if f.Valid(text) {
			t.Errorf("%d octets: valid", tc.n)
		}
		if constraint, ok := violation(f, make([]byte, tc.n)); !ok || constraint != tc.want.Constraint {
			t.Errorf("a write of %d octets: %q, %v", tc.n, constraint, ok)
		}
		text = ""
		runtime.GC()
	}
}

// Under AllowMissingPadding a base64 text's last quantum may be short of its padding, and only
// there: "TQ" and "TQ=" read as "TQ==", "TWE" as "TWE=", a quantum of one character is refused for
// the length, or at its "=", and a write pads. The table is the hub's, of ltr8-io/ltr8-bytes#55;
// the hub's suite holds it too, and this holds it of the ranges, of the octets and of base64url.
func TestMissingPadding(t *testing.T) {
	for _, encoding := range []octets.Encoding{octets.Base64, octets.Base64URL} {
		f, err := newFormat(encoding, octets.Options{AllowMissingPadding: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			text   string
			octets string // In base16, or "" beside a refusal.
			reason octets.Reason
			index  int
		}{
			{"TWFu", "4d616e", "", 0}, {"TWFu=", "", octets.ReasonPadding, 4}, {"TWFu==", "", octets.ReasonPadding, 4},
			{"TWFu===", "", octets.ReasonPadding, 4}, {"TWFuT", "", octets.ReasonLength, -1},
			{"TWFuT=", "", octets.ReasonPadding, 5}, {"TWFuT==", "", octets.ReasonPadding, 5},
			{"TWFuT===", "", octets.ReasonPadding, 5}, {"TWFuTQ", "4d616e4d", "", 0}, {"TWFuTQ=", "4d616e4d", "", 0},
			{"TWFuTQ==", "4d616e4d", "", 0}, {"TWFuTQ===", "", octets.ReasonTrailing, 8},
			{"TWFuTR", "4d616e4d", "", 0}, {"TWFuTWE", "4d616e4d61", "", 0}, {"TWFuTWE=", "4d616e4d61", "", 0},
			{"TWFuTWE==", "", octets.ReasonTrailing, 8}, {"TWFuTWE===", "", octets.ReasonTrailing, 8},
			{"TWFuTQ=A", "", octets.ReasonPadding, 6}, {"TWFuTQ=$", "", octets.ReasonPadding, 6},
			{"TWFuTWE=TWFu", "", octets.ReasonTrailing, 8}, {"TWFu$", "", octets.ReasonLength, -1},
			{"TWFu$=", "", octets.ReasonCharacter, 4}, {"TWFuT$", "", octets.ReasonCharacter, 5},
			{"$WFuT", "", octets.ReasonLength, -1}, {"$WFuTQ", "", octets.ReasonCharacter, 0},
			{"", "", "", 0}, {"TQ", "4d", "", 0}, {"T", "", octets.ReasonLength, -1}, {"=", "", octets.ReasonPadding, 0},
			{"TQ=é", "", octets.ReasonPadding, 2}, {"Té", "", octets.ReasonCharacter, 1},
		} {
			for name, read := range map[string]func() ([]byte, error){
				"Parse":      func() ([]byte, error) { return f.Parse(tc.text) },
				"ParseRange": func() ([]byte, error) { return f.ParseRange("=="+tc.text+"$", 2, 2+len(tc.text)) },
				"ParseBytes": func() ([]byte, error) { return f.ParseBytes([]byte("=="+tc.text+"$"), 2, 2+len(tc.text)) },
			} {
				shift := 0
				if name != "Parse" && tc.index >= 0 {
					shift = 2
				}
				got, err := read()
				if tc.reason == "" {
					if err != nil || fmt.Sprintf("%x", got) != tc.octets {
						t.Errorf("%v %s %q: %x, %v, want %s", encoding, name, tc.text, got, err, tc.octets)
					}
					continue
				}
				if refused, ok := err.(*octets.SyntaxError); !ok || refused.Reason != tc.reason || refused.Index != tc.index+shift {
					t.Errorf("%v %s %q: %v, want %s at %d", encoding, name, tc.text, err, tc.reason, tc.index+shift)
				}
			}
			if f.Valid(tc.text) != (tc.reason == "") {
				t.Errorf("%v %q: Valid is %v", encoding, tc.text, !(tc.reason == ""))
			}
			if tc.reason == "" {
				raw, _ := f.Parse(tc.text)
				padded, err := f.Append(nil, raw)
				if err != nil || string(padded) != textOf(encoding, raw) {
					t.Errorf("%v %q: written %q, %v", encoding, tc.text, padded, err)
				}
			}
		}
	}
	// A format without the option refuses every text short of its padding, for its length.
	for _, text := range []string{"TQ", "TQ=", "TWE", "TWFuTQ"} {
		if _, err := octets.Standard.Parse(text); err == nil || err.(*octets.SyntaxError).Reason != octets.ReasonLength {
			t.Errorf("%q without the option: %v", text, err)
		}
	}
}

// A MaxLength above the default is not needed for a Length, which is the choice of one size, and
// a text of the default and one more is read under it. The default is no limit of a parser that
// has a Length, and is one that has a MinLength alone.
func TestALengthNeedsNoMaxLength(t *testing.T) {
	size := defMax + 5
	parser, err := newFormat(octets.Base64, octets.Options{Length: new(int64(size))})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := parser.Parse(textOfZeros(octets.Base64, size)); err != nil || len(got) != size {
		t.Errorf("%d octets, %v", len(got), err)
	}
	parser, err = newFormat(octets.Base64, octets.Options{MinLength: new(int64(1))})
	if err != nil {
		t.Fatal(err)
	}
	_, err = parser.Parse(textOfZeros(octets.Base64, size))
	if refused, ok := err.(*octets.ConstraintError); !ok || refused.Constraint != octets.ConstraintMaxLength {
		t.Errorf("a MinLength alone leaves the default: %v", err)
	}
}

// RFC 4648 section 3.3: a text holds the alphabet and the padding and nothing else. The standard
// library's decoders and encoding/json take each of these, which the test says by asking them, so
// that the README's statement is one that was run.
func TestTheStandardLibraryReadsWhatThisRefuses(t *testing.T) {
	type jsonBytes struct{ B []byte }
	fromJSON := func(text string) ([]byte, error) {
		quoted, _ := json.Marshal(text)
		var value jsonBytes
		err := json.Unmarshal([]byte(`{"B":`+string(quoted)+`}`), &value)
		return value.B, err
	}
	for _, tc := range []struct {
		name     string
		encoding octets.Encoding
		text     string
		host     func(string) ([]byte, error)
		want     []byte
		reason   octets.Reason
		index    int
	}{
		{"base64 skips a line feed", octets.Base64, "TW\nFu", base64.StdEncoding.DecodeString, []byte("Man"), octets.ReasonLength, -1},
		{"base64 skips four of them", octets.Base64, "TWFu\n\n\n\n", base64.StdEncoding.DecodeString, []byte("Man"), octets.ReasonCharacter, 4},
		{"base64 skips a carriage return and a line feed", octets.Base64, "TWFu\r\n", base64.StdEncoding.DecodeString, []byte("Man"), octets.ReasonLength, -1},
		{"base64 skips them before the padding", octets.Base64, "TQ\r\n==", base64.StdEncoding.DecodeString, []byte("M"), octets.ReasonLength, -1},
		{"base64 skips them after the padding", octets.Base64, "TQ==\n\n\n\n", base64.StdEncoding.DecodeString, []byte("M"), octets.ReasonTrailing, 4},
		{"base64url skips them", octets.Base64URL, "-_-\n_", base64.URLEncoding.DecodeString, []byte{0xfb, 0xff, 0xbf}, octets.ReasonLength, -1},
		{"base64 takes bits beyond the last octet", octets.Base64, "TR==", base64.StdEncoding.DecodeString, []byte("M"), "", 0},
		{"base32 skips a line feed", octets.Base32, "MZXW6===\n", base32.StdEncoding.DecodeString, []byte("foo"), octets.ReasonLength, -1},
		{"base32 skips a carriage return and a line feed", octets.Base32, "MZXW\r\n6===", base32.StdEncoding.DecodeString, []byte("foo"), octets.ReasonLength, -1},
		{"base32 skips eight of them", octets.Base32, "MZXW6===\n\n\n\n\n\n\n\n", base32.StdEncoding.DecodeString, []byte("foo"), octets.ReasonCharacter, 5},
		{"base32 takes a character after the padding", octets.Base32, "AAAAAAA=A", base32.StdEncoding.DecodeString, make([]byte, 4), octets.ReasonLength, -1},
		{"encoding/json skips a line feed of a []byte", octets.Base64, "TW\nFu", fromJSON, []byte("Man"), octets.ReasonLength, -1},
		{"encoding/json skips four of them", octets.Base64, "TWFu\n\n\n\n", fromJSON, []byte("Man"), octets.ReasonCharacter, 4},
		{"encoding/json takes bits beyond the last octet", octets.Base64, "TR==", fromJSON, []byte("M"), "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.host(tc.text)
			if err != nil || !bytes.Equal(got, tc.want) {
				t.Fatalf("the standard library reads %q as %q, %v; the test says it takes it", tc.text, got, err)
			}
			if tc.reason == "" {
				// A choice of the library, which RFC 4648 section 3.5 allows: it takes them too.
				if ours, err := standard(tc.encoding).Parse(tc.text); err != nil || !bytes.Equal(ours, tc.want) {
					t.Errorf("%q: %q, %v", tc.text, ours, err)
				}
				return
			}
			if reason, index := refusal(t, tc.encoding, tc.text); reason != tc.reason || index != tc.index {
				t.Errorf("%q is refused for %s at %d, want %s at %d", tc.text, reason, index, tc.reason, tc.index)
			}
		})
	}
	// Where the standard library refuses a text, it answers the octets it had read beside the
	// error.
	if got, err := base64.StdEncoding.DecodeString("TQ==TQ=="); err == nil || len(got) == 0 {
		t.Errorf("the standard library answers %q, %v for a text it refuses; the README says it keeps some", got, err)
	}
	// And hex is right, and refuses in its own words and with the octets it had read.
	if got, err := hex.DecodeString("6f 6f"); err == nil || string(got) != "o" {
		t.Errorf("hex: %q, %v", got, err)
	}
	if _, err := octets.StandardBase16.Parse("6f 6f"); err == nil {
		t.Error("a space in base16 is read")
	}
}

// The text of the contract's own sentence: LENGTH counts code points and is judged before a
// character, so "\u00e9AAA" is refused for its first character, and an index counts bytes.
func TestLengthCountsCodePointsAndAnIndexCountsBytes(t *testing.T) {
	for _, tc := range []struct {
		encoding octets.Encoding
		text     string
		reason   octets.Reason
		index    int
	}{
		{octets.Base64, "\u00e9AAA", octets.ReasonCharacter, 0},
		{octets.Base64, "AAA\u00e9", octets.ReasonCharacter, 3},
		{octets.Base64, "A\U0001F600AA", octets.ReasonCharacter, 1},
		{octets.Base64, "AA\U0001F600\U0001F600", octets.ReasonCharacter, 2},
		{octets.Base64, "AAAAA\u00e9AA", octets.ReasonCharacter, 5},
		{octets.Base64, "AAAA\u20ac\u20acAA", octets.ReasonCharacter, 4},
		{octets.Base64, "AAAA\u20acAA", octets.ReasonLength, -1}, // 7 characters in 9 bytes.
		{octets.Base64, "\u00e9AA", octets.ReasonLength, -1},     // 3 characters in 4 bytes.
		{octets.Base64, "\u00e9\u00e9\u00e9", octets.ReasonLength, -1},
		{octets.Base64, "\U0001F600AAAAAAA", octets.ReasonCharacter, 0},
		{octets.Base64, "AA=\u00e9", octets.ReasonPadding, 2},
		{octets.Base64, "AA==\u00e9AAA", octets.ReasonTrailing, 4},
		{octets.Base64, "AAA=\U0001F600AAA", octets.ReasonTrailing, 4},
		{octets.Base64, "AAAA=AAA", octets.ReasonPadding, 4},
		{octets.Base64URL, "A_\u00e9=", octets.ReasonCharacter, 2},
		{octets.Base32, "AAAAAAA\u00e9", octets.ReasonCharacter, 7},
		{octets.Base32, "\u00e9AAAAAAA", octets.ReasonCharacter, 0},
		{octets.Base32, "AAAAAA\u00e9", octets.ReasonLength, -1},
		{octets.Base32, "AAAAA\u00e9=", octets.ReasonLength, -1},
		{octets.Base32, "AAAA\u00e9===", octets.ReasonCharacter, 4},
		{octets.Base32, "AAAA\u00e9==\u00e9", octets.ReasonCharacter, 4},
		{octets.Base32, "AA=\u00e9====", octets.ReasonCharacter, 2},
		{octets.Base16, "\u00e9", octets.ReasonLength, -1},
		{octets.Base16, "\u00e9\u00e9", octets.ReasonCharacter, 0},
		{octets.Base16, "0\u00e9", octets.ReasonCharacter, 1},
		{octets.Base16, "0\U0001F600", octets.ReasonCharacter, 1},
		{octets.Base16, "00\U0001F600\u00e9", octets.ReasonCharacter, 2},
	} {
		if reason, index := refusal(t, tc.encoding, tc.text); reason != tc.reason || index != tc.index {
			t.Errorf("%d, %q: %s at %d, want %s at %d", tc.encoding, tc.text, reason, index, tc.reason, tc.index)
		}
	}
}

// A text may hold bytes that are no UTF-8, since a string holds any, and each maximal subpart of an
// ill-formed sequence (Unicode section 3.9) is one character in the count. Each byte of one is
// outside every alphabet, and an index counts bytes.
func TestBytesThatAreNoUTF8(t *testing.T) {
	for _, tc := range []struct {
		encoding octets.Encoding
		text     string
		reason   octets.Reason
		index    int
	}{
		{octets.Base64, "\x80AAAA", octets.ReasonLength, -1}, // 5 characters: BF alone is one.
		{octets.Base64, "\x80AAA", octets.ReasonCharacter, 0},
		{octets.Base64, "AAAA\x80", octets.ReasonLength, -1},
		{octets.Base64, "AAAAAAAA\xbf", octets.ReasonLength, -1},
		{octets.Base64, "AAAA\xff", octets.ReasonLength, -1}, // 0xFF is one.
		{octets.Base64, "AAA\xff", octets.ReasonCharacter, 3},
		{octets.Base64, "AAA\xc3", octets.ReasonCharacter, 3},         // A lead byte with no continuation is one.
		{octets.Base64, "AAA\xf0\x9f\x98", octets.ReasonCharacter, 3}, // So is a sequence cut short: one subpart.
		{octets.Base64, "AAA\xe2\x82", octets.ReasonCharacter, 3},     // E2 82 is one.
		{octets.Base64, "AA\xe2\x82", octets.ReasonLength, -1},
		{octets.Base64, "AAA\xc0\x80", octets.ReasonLength, -1},     // C0 and 80 are each one: 5.
		{octets.Base64, "AAA\xed\xa0\x80", octets.ReasonLength, -1}, // The encoded surrogate is three: 6.
		{octets.Base64, "AA\xed\xa0\x80", octets.ReasonLength, -1},
		{octets.Base64, "A\xed\xa0\x80", octets.ReasonCharacter, 1}, // 4.
		{octets.Base64, "AAA\x00", octets.ReasonCharacter, 3},
		{octets.Base64, "AA==\x80\x80\x80\x80", octets.ReasonTrailing, 4},
		{octets.Base64, "AA==\x80AAA", octets.ReasonTrailing, 4},
		{octets.Base64, "AA=\x80", octets.ReasonPadding, 2},
		{octets.Base64, "AA=\xc3\x80", octets.ReasonPadding, 2},
		{octets.Base64, "A=\x80\x80", octets.ReasonPadding, 1},
		{octets.Base32, "AAAAAAA\x80A", octets.ReasonLength, -1},
		{octets.Base32, "AAAAAAA\x80", octets.ReasonCharacter, 7},
		{octets.Base32, "AAAAAAAA\xbf", octets.ReasonLength, -1},
		{octets.Base32, "AAAAAA\xc3\xa9=", octets.ReasonCharacter, 6},
		{octets.Base32, "AAAAA\u00e9==", octets.ReasonPadding, 7},
		{octets.Base16, "0\x80", octets.ReasonCharacter, 1},
		{octets.Base16, "00\x80", octets.ReasonLength, -1},
		{octets.Base16, "\x8000", octets.ReasonLength, -1},
		{octets.Base16, "\xe2\x820", octets.ReasonCharacter, 0},
		{octets.Base16, "\xff\xff", octets.ReasonCharacter, 0},
	} {
		if reason, index := refusal(t, tc.encoding, tc.text); reason != tc.reason || index != tc.index {
			t.Errorf("%d, %q: %s at %d, want %s at %d", tc.encoding, tc.text, reason, index, tc.reason, tc.index)
		}
	}
}

// A byte that continues a character, after whole quanta of base64, is the character that the
// scan of whole quanta stops before, and is a refusal and not the end of the text.
func TestAByteAfterWholeQuantaIsNotTheEnd(t *testing.T) {
	for _, tc := range []string{"QTpU\x80", "QTpUQTpU\xbf", "QQ==\x80", "AAAA\x80\x80", "AAAAAAAA\x80"} {
		for _, encoding := range []octets.Encoding{octets.Base64, octets.Base64URL} {
			if standard(encoding).Valid(tc) {
				t.Errorf("%q is valid", tc)
			}
			if _, err := standard(encoding).Parse(tc); err == nil {
				t.Errorf("%q is read", tc)
			}
		}
	}
}

// A refusal makes the one allocation of its error, over a text of any length: a read that copied
// the text, or made the octets before it knew the text was of the encoding, would make more.
func TestARefusalOverALongTextAllocatesItsErrorAlone(t *testing.T) {
	size := 20 * mib
	parser, err := newFormat(octets.Base64, octets.Options{MaxLength: new(int64(topMax))})
	if err != nil {
		t.Fatal(err)
	}
	long := textOfZeros(octets.Base64, size-size%3) // Whole quanta, with no padding.
	endsBad := long[:len(long)-4] + "AAA$"
	startsBad := "$" + long[1:]
	oddLength := long + "A"
	padInside := long[:len(long)-4] + "A=AA"
	afterPad := long + "AA==A"
	overDefault := textOfZeros(octets.Base64, defMax+1)
	allPad := strings.Repeat("=", 4*size)
	faultAtTheEnd := strings.Repeat("0", 2*size) + "g0"
	for name, f := range map[string]func() error{
		"a character at the start":        func() error { _, err := parser.Parse(startsBad); return err },
		"a character at the end":          func() error { _, err := parser.Parse(endsBad); return err },
		"a length that is not whole":      func() error { _, err := parser.Parse(oddLength); return err },
		"padding inside the last quantum": func() error { _, err := parser.Parse(padInside); return err },
		"a character after the padding":   func() error { _, err := parser.Parse(afterPad); return err },
		"a text over the default":         func() error { _, err := octets.Standard.Parse(overDefault); return err },
		"a text of padding alone":         func() error { _, err := octets.StandardBase32.Parse(allPad); return err },
		"a fault at the end of base16":    func() error { _, err := octets.StandardBase16.Parse(faultAtTheEnd); return err },
	} {
		if err := f(); err == nil {
			t.Fatalf("%s is read", name)
		}
		if n := testing.AllocsPerRun(5, func() { _ = f() }); n != 1 {
			t.Errorf("%s allocates %v times, want 1", name, n)
		}
	}
}

// A read of a text of the encoding makes the octets alone, and the questions that answer whether,
// or which option, make nothing.
func TestNoReadAllocatesWhereItNeedNot(t *testing.T) {
	text := textOfZeros(octets.Base64, 3000)
	oddText := text + "A"
	parser, err := newFormat(octets.Base64, octets.Options{MinLength: new(int64(1)), Length: new(int64(3000))})
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 3000)
	room := make([]byte, 0, 4000)
	for name, tc := range map[string]struct {
		f    func()
		want float64
	}{
		"Parse":                   {func() { _, _ = octets.Standard.Parse(text) }, 1},
		"Parser.Parse":            {func() { _, _ = parser.Parse(text) }, 1},
		"Parse of the empty text": {func() { _, _ = octets.Standard.Parse("") }, 0},
		"Valid":                   {func() { octets.Standard.Valid(text) }, 0},
		"Valid of a refusal":      {func() { octets.Standard.Valid(oddText) }, 0},
		"Valid of a limit":        {func() { parser.Valid(text[:100]) }, 0},
		"Parser.Valid":            {func() { parser.Valid(text) }, 0},
		"Writable":                {func() { parser.Writable(raw) }, 0},
		"Writable of a refusal":   {func() { parser.Writable(raw[:5]) }, 0},
		"Count":                   {func() { parser.Count(text) }, 0},
		"ParseInto":               {func() { _, _ = parser.ParseInto(raw, text) }, 0},
		"TryParseInto":            {func() { parser.TryParseInto(raw, text) }, 0},
		"ParseString":             {func() { _, _ = parser.ParseString(text) }, 0},
		"AppendString into room":  {func() { _, _ = parser.AppendString(room[:0], text) }, 0},
		"Append into room":        {func() { _, _ = parser.Append(room[:0], raw) }, 0},
	} {
		if n := testing.AllocsPerRun(50, tc.f); n != tc.want {
			t.Errorf("%s allocates %v times, want %v", name, n, tc.want)
		}
	}
}

// The octets are exactly their number: no capacity beyond them, which a figure of the README
// states, and the text is not kept, since the octets are a copy that the caller owns.
func TestTheOctetsAreAnExactCopy(t *testing.T) {
	for _, encoding := range octets.Encodings() {
		for _, n := range []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 100, 4096} {
			raw := make([]byte, n)
			for i := range raw {
				raw[i] = byte(i*7 + 1)
			}
			text := textOf(encoding, raw)
			got, err := standard(encoding).Parse(text)
			if err != nil || len(got) != n || cap(got) != n || got == nil || !bytes.Equal(got, raw) {
				t.Fatalf("%d, %d octets: %d, %d, %v", encoding, n, len(got), cap(got), err)
			}
			again, _ := standard(encoding).Parse(text)
			if n > 0 && &again[0] == &got[0] {
				t.Errorf("%d, %d octets: two reads share their octets", encoding, n)
			}
			if n > 0 {
				got[0]++
				if again[0] != raw[0] {
					t.Errorf("%d, %d octets: a change of one result changes another", encoding, n)
				}
			}
		}
	}
}

// Every message of a text's refusal is compared whole, for each reason and each constraint, over
// texts with a character beyond ASCII in each place, and none quotes any of the text. A range of a
// larger text that starts past 0 has the index of the range.
func TestMessages(t *testing.T) {
	character := "octets: no character of the alphabet at index %d"
	padding := "octets: padding that cannot end the text, at index %d"
	trailing := "octets: a character after the padding, at index %d"
	length := "octets: the text's length, %d code points, is not a whole number of quanta"
	at := func(format string, i int) string { return strings.Replace(format, "%d", strconv.Itoa(i), 1) }
	for _, tc := range []struct {
		encoding   octets.Encoding
		text, want string
	}{
		{octets.Base64, "A", at(length, 1)},
		{octets.Base64, "\u00e9AA", at(length, 3)},
		{octets.Base64, "$AAA", at(character, 0)},
		{octets.Base64, "AA\u00e9A", at(character, 2)},
		{octets.Base64, "AAA\U0001F600", at(character, 3)},
		{octets.Base64, "AAAA\u20acAAA", at(character, 4)},
		{octets.Base64URL, "A+AA", at(character, 1)},
		{octets.Base64, "=AAA", at(padding, 0)},
		{octets.Base64, "A=AA", at(padding, 1)},
		{octets.Base64, "AAAAAA=A", at(padding, 6)},
		{octets.Base64, "AAAA=\u00e9AA", at(padding, 4)},
		{octets.Base64, "AA==AAAA", at(trailing, 4)},
		{octets.Base64, "AAAAAA==\u00e9AAA", at(trailing, 8)},
		{octets.Base64, "AAA=\U0001F600AAA", at(trailing, 4)},
		{octets.Base32, "AAAAAAA", at(length, 7)},
		{octets.Base32, "AAAAAAA\u00e9", at(character, 7)},
		{octets.Base32, "AAAAAAA=AAAAAAAA", at(character, 7)},
		{octets.Base32, "\U0001F600AAAAAAA", at(character, 0)},
		{octets.Base32, "AAAAAAAAA=======", at(padding, 9)},
		{octets.Base32, "AAAAAAAA========", at(padding, 8)},
		{octets.Base32, "A=======", at(padding, 1)},
		{octets.Base16, "0", at(length, 1)},
		{octets.Base16, "\u00e9", at(length, 1)},
		{octets.Base16, "0g", at(character, 1)},
		{octets.Base16, "00\u00e9\u00e9", at(character, 2)},
	} {
		_, err := standard(tc.encoding).Parse(tc.text)
		if err == nil || err.Error() != tc.want {
			t.Errorf("%d, %q: %v, want %q", tc.encoding, tc.text, err, tc.want)
			continue
		}
		// The same text within a larger one, as a slice that starts past 0.
		larger := "ab\u00e9" + tc.text + "cd"
		slice := larger[4 : 4+len(tc.text)]
		if _, err := standard(tc.encoding).Parse(slice); err == nil || err.Error() != tc.want {
			t.Errorf("%d, a slice of %q: %v", tc.encoding, larger, err)
		}
	}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{&octets.SyntaxError{Reason: octets.ReasonLength, Index: -1}, "octets: the text's length is not a whole number of quanta"},
		{&octets.SyntaxError{Reason: octets.ReasonLength, Index: 7}, "octets: the text's length is not a whole number of quanta"},
		{&octets.SyntaxError{Reason: octets.ReasonCharacter, Index: 3}, at(character, 3)},
		{&octets.SyntaxError{Reason: octets.ReasonPadding, Index: 12}, at(padding, 12)},
		{&octets.SyntaxError{Reason: octets.ReasonTrailing, Index: 0}, at(trailing, 0)},
		{&octets.SyntaxError{Reason: "NEW", Index: 2}, "octets: NEW at index 2"},
		{&octets.SyntaxError{}, "octets:  at index 0"},
		{&octets.ConstraintError{Constraint: octets.ConstraintMinLength, Count: 2},
			"octets: the text holds 2 octets, which MinLength refuses"},
		{&octets.ConstraintError{Constraint: octets.ConstraintMaxLength, Count: 16777217},
			"octets: the text holds 16777217 octets, which MaxLength refuses"},
		{&octets.ConstraintError{Constraint: octets.ConstraintLength, Count: 0},
			"octets: the text holds 0 octets, which Length refuses"},
	} {
		if got := tc.err.Error(); got != tc.want {
			t.Errorf("%T %+v: %q, want %q", tc.err, tc.err, got, tc.want)
		}
	}
	// A refusal for a number of octets, by an option, from a text of any content.
	for _, tc := range []struct {
		options    octets.Options
		text, want string
	}{
		{octets.Options{MinLength: new(int64(4))}, "TWFu", "octets: the text holds 3 octets, which MinLength refuses"},
		{octets.Options{MaxLength: new(int64(1))}, "TW$=", "octets: the text holds 2 octets, which MaxLength refuses"},
		{octets.Options{Length: new(int64(4))}, "\u00e9\u00e9", "octets: the text holds 1 octets, which Length refuses"},
		{octets.Options{Length: new(int64(4))}, "\U0001F600\U0001F600\U0001F600\U0001F600", "octets: the text holds 3 octets, which Length refuses"},
		{octets.Options{MaxLength: new(int64(0))}, "TQ==", "octets: the text holds 1 octets, which MaxLength refuses"},
	} {
		parser, err := newFormat(octets.Base64, tc.options)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parser.Parse(tc.text); err == nil || err.Error() != tc.want {
			t.Errorf("%q: %v, want %q", tc.text, err, tc.want)
		}
	}
}

// An error holds no text and its message quotes none, so its message is safe to log, and so is
// the error: the two types hold a name, a number and a number.
func TestErrorsHoldNoText(t *testing.T) {
	secret := "secret" + strings.Repeat("s", 40)
	parser, _ := newFormat(octets.Base64, octets.Options{MaxLength: new(int64(0))})
	for _, text := range []string{secret, "AAAA" + secret, "AA==" + secret, "=" + secret, secret + "\u00e9"} {
		for _, err := range []error{
			func() error { _, err := octets.Standard.Parse(text); return err }(),
			func() error { _, err := parser.Parse(text); return err }(),
		} {
			if strings.Contains(err.Error(), "secret") || strings.Contains(fmt.Sprintf("%+v %#v", err, err), "secret") {
				t.Errorf("%q: %v", text, err)
			}
		}
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[octets.SyntaxError](), reflect.TypeFor[octets.ConstraintError]()} {
		for i := range typ.NumField() {
			if kind := typ.Field(i).Type.Kind(); kind != reflect.String && kind != reflect.Int && kind != reflect.Int64 &&
				kind != reflect.Bool {
				t.Errorf("%v.%s is a %v, which may hold the text", typ, typ.Field(i).Name, kind)
			}
		}
		// The exported fields: two in a SyntaxError, which holds an unexported int for the length
		// that its message states, and three in a ConstraintError, which holds an unexported bool
		// for whether a write was refused, which its message states.
		exported := 0
		for i := range typ.NumField() {
			if typ.Field(i).IsExported() {
				exported++
			}
		}
		wantExported, wantFields := 2, 3
		if typ == reflect.TypeFor[octets.ConstraintError]() {
			wantExported, wantFields = 3, 3
		}
		if exported != wantExported || typ.NumField() != wantFields {
			t.Errorf("%v has %d fields, %d exported", typ, typ.NumField(), exported)
		}
	}
}

// The error that a read answers is the *SyntaxError or the *ConstraintError itself, and never
// wrapped: a caller who asserts the type finds it, as errors.As does.
func TestErrorsAreFoundByType(t *testing.T) {
	_, err := octets.StandardBase16.Parse("0")
	refused, ok := err.(*octets.SyntaxError)
	if !ok || errors.Unwrap(err) != nil {
		t.Fatalf("%T %v", err, err)
	}
	if found := new(*octets.SyntaxError); !errors.As(err, found) || *found != refused {
		t.Error("errors.As does not find it")
	}
	parser, _ := newFormat(octets.Base16, octets.Options{Length: new(int64(2))})
	_, err = parser.Parse("00")
	limit, ok := err.(*octets.ConstraintError)
	if !ok || errors.Unwrap(err) != nil || limit.Constraint != octets.ConstraintLength || limit.Count != 1 {
		t.Fatalf("%T %v", err, err)
	}
	if errors.As(err, new(*octets.SyntaxError)) || errors.As(refused, new(*octets.ConstraintError)) {
		t.Error("one error is found as the other")
	}
}

// A check of a short text that a caller holds as bytes allocates nothing: the text does not escape
// to the heap, which a call through a field of the spec would make it do.
func TestValidOfShortBytesAllocatesNothing(t *testing.T) {
	raw := []byte("AAAAAAAAAAAAAAAA")
	for _, encoding := range octets.Encodings() {
		var ok bool
		if got := testing.AllocsPerRun(50, func() { ok = standard(encoding).Valid(string(raw)) }); got != 0 {
			t.Errorf("%v: %v allocations", encoding, got)
		}
		// The reads of a []byte judge it where it lies, at any length.
		long := bytes.Repeat(raw, 1000)
		dst := make([]byte, len(long))
		for name, read := range map[string]func(){
			"ValidBytes":        func() { ok = standard(encoding).ValidBytes(long, 0, len(long)) },
			"TryParseIntoBytes": func() { _, ok = standard(encoding).TryParseIntoBytes(dst, long, 0, len(long)) },
			"CountBytes":        func() { _, ok = standard(encoding).CountBytes(long, 0, len(long)) },
		} {
			if got := testing.AllocsPerRun(20, read); got != 0 || !ok {
				t.Errorf("%v, %s: %v allocations, %v", encoding, name, got, ok)
			}
		}
		_ = ok
	}
}
