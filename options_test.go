package octets_test

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	octets "ltr8.io/bytes"
)

// Every refusal of options is compared whole, once for each rule, and each rule is broken alone.
// The Parser beside any of them is the zero one, which has no encoding, and the error is the
// library's own and neither of the errors of a text.
func TestOptions(t *testing.T) {
	const above = "octets: %s is %d, above 134217728"
	const below = "octets: %s is %d, below 0"
	for _, tc := range []struct {
		name     string
		encoding octets.Encoding
		options  octets.ParserOptions
		want     string // "" where the options make a parser.
	}{
		{"no encoding", 0, octets.ParserOptions{}, "octets: 0 is no encoding"},
		{"an encoding past the four", 5, octets.ParserOptions{}, "octets: 5 is no encoding"},
		{"an encoding of 255", 255, octets.ParserOptions{Length: new(1)}, "octets: 255 is no encoding"},
		{"MinLength below 0", octets.Base64, octets.ParserOptions{MinLength: new(-1)}, fmt.Sprintf(below, "MinLength", -1)},
		{"MaxLength below 0", octets.Base64, octets.ParserOptions{MaxLength: new(-1)}, fmt.Sprintf(below, "MaxLength", -1)},
		{"Length below 0", octets.Base64, octets.ParserOptions{Length: new(-5)}, fmt.Sprintf(below, "Length", -5)},
		{"MinLength above 128 MiB", octets.Base32, octets.ParserOptions{MinLength: new(topMax + 1)}, fmt.Sprintf(above, "MinLength", topMax+1)},
		{"MaxLength above 128 MiB", octets.Base32, octets.ParserOptions{MaxLength: new(topMax + 1)}, fmt.Sprintf(above, "MaxLength", topMax+1)},
		{"Length above 128 MiB", octets.Base16, octets.ParserOptions{Length: new(topMax + 1)}, fmt.Sprintf(above, "Length", topMax+1)},
		{"MinLength above MaxLength", octets.Base16, octets.ParserOptions{MinLength: new(5), MaxLength: new(4)},
			"octets: MinLength is 5, above MaxLength, 4"},
		{"MinLength above a MaxLength of 0", octets.Base16, octets.ParserOptions{MinLength: new(1), MaxLength: new(0)},
			"octets: MinLength is 1, above MaxLength, 0"},
		{"MinLength above the default", octets.Base64URL, octets.ParserOptions{MinLength: new(defMax + 1)},
			"octets: MinLength is 16777217, above the 16777216 that a text may hold where neither MaxLength nor Length is set"},
		{"Length below MinLength", octets.Base64, octets.ParserOptions{MinLength: new(3), Length: new(2)},
			"octets: Length is 2, below MinLength, 3"},
		{"Length above MaxLength", octets.Base64, octets.ParserOptions{MaxLength: new(3), Length: new(4)},
			"octets: Length is 4, above MaxLength, 3"},
		{"Length above a MaxLength of 0", octets.Base64, octets.ParserOptions{MaxLength: new(0), Length: new(1)},
			"octets: Length is 1, above MaxLength, 0"},
		{"the first fault is the encoding's", 9, octets.ParserOptions{MinLength: new(-1)}, "octets: 9 is no encoding"},
		{"the first fault of the options is MinLength's", octets.Base64, octets.ParserOptions{
			MinLength: new(-1), MaxLength: new(-2), Length: new(-3)}, fmt.Sprintf(below, "MinLength", -1)},
		{"then MaxLength's", octets.Base64, octets.ParserOptions{MaxLength: new(topMax + 1), Length: new(-3)},
			fmt.Sprintf(above, "MaxLength", topMax+1)},
		{"a range before the order of the options", octets.Base64, octets.ParserOptions{
			MinLength: new(9), MaxLength: new(8), Length: new(topMax + 1)}, fmt.Sprintf(above, "Length", topMax+1)},
		// What is admitted.
		{"nothing", octets.Base64, octets.ParserOptions{}, ""},
		{"a Length of 0", octets.Base16, octets.ParserOptions{Length: new(0)}, ""},
		{"a MaxLength of 0", octets.Base16, octets.ParserOptions{MaxLength: new(0)}, ""},
		{"a MinLength of 0", octets.Base16, octets.ParserOptions{MinLength: new(0)}, ""},
		{"all three at 0", octets.Base32, octets.ParserOptions{MinLength: new(0), MaxLength: new(0), Length: new(0)}, ""},
		{"the upper bound of each", octets.Base64, octets.ParserOptions{MinLength: new(topMax), MaxLength: new(topMax), Length: new(topMax)}, ""},
		{"a Length of 20 MiB alone", octets.Base64, octets.ParserOptions{Length: new(20 * mib)}, ""},
		{"a MinLength of 20 MiB with a MaxLength of as much", octets.Base64,
			octets.ParserOptions{MinLength: new(20 * mib), MaxLength: new(20 * mib)}, ""},
		{"a MinLength of 20 MiB with a Length of as much", octets.Base64,
			octets.ParserOptions{MinLength: new(20 * mib), Length: new(20 * mib)}, ""},
		{"a MinLength of the default", octets.Base64, octets.ParserOptions{MinLength: new(defMax)}, ""},
		{"a MinLength equal to the MaxLength", octets.Base64, octets.ParserOptions{MinLength: new(7), MaxLength: new(7)}, ""},
		{"a Length within both", octets.Base64, octets.ParserOptions{MinLength: new(2), MaxLength: new(9), Length: new(5)}, ""},
		{"a Length at each end", octets.Base64, octets.ParserOptions{MinLength: new(5), MaxLength: new(5), Length: new(5)}, ""},
	} {
		parser, err := octets.NewParser(tc.encoding, tc.options)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			if reflect.DeepEqual(parser, octets.Parser{}) {
				t.Errorf("%s: the parser is the zero one", tc.name)
			}
			continue
		}
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
		if _, ok := err.(*octets.SyntaxError); ok {
			t.Errorf("%s: the refusal of options is a SyntaxError", tc.name)
		}
		if _, ok := err.(*octets.ConstraintError); ok {
			t.Errorf("%s: the refusal of options is a ConstraintError", tc.name)
		}
		// The Parser beside an error is the zero one, which holds no encoding and so no options
		// of its own, and refuses to read.
		if !reflect.DeepEqual(parser, octets.Parser{}) {
			t.Errorf("%s: the parser beside the error is not the zero one", tc.name)
		}
	}
}

// Each option admits what it says, alone and together, at its edges and either side of them: the
// first of the three that a count breaks is the one named.
func TestWhichOptionRefuses(t *testing.T) {
	for _, tc := range []struct {
		options octets.ParserOptions
		count   int
		want    octets.Constraint
	}{
		{octets.ParserOptions{MinLength: new(3)}, 2, octets.ConstraintMinLength},
		{octets.ParserOptions{MinLength: new(3)}, 3, ""},
		{octets.ParserOptions{MaxLength: new(3)}, 3, ""},
		{octets.ParserOptions{MaxLength: new(3)}, 4, octets.ConstraintMaxLength},
		{octets.ParserOptions{MaxLength: new(0)}, 0, ""},
		{octets.ParserOptions{MaxLength: new(0)}, 1, octets.ConstraintMaxLength},
		{octets.ParserOptions{Length: new(3)}, 2, octets.ConstraintLength},
		{octets.ParserOptions{Length: new(3)}, 3, ""},
		{octets.ParserOptions{Length: new(3)}, 4, octets.ConstraintLength},
		{octets.ParserOptions{Length: new(0)}, 0, ""},
		{octets.ParserOptions{Length: new(0)}, 1, octets.ConstraintLength},
		{octets.ParserOptions{}, 0, ""},
		{octets.ParserOptions{}, defMax, ""},
		{octets.ParserOptions{}, defMax + 1, octets.ConstraintMaxLength},
		{octets.ParserOptions{MinLength: new(2), MaxLength: new(5)}, 1, octets.ConstraintMinLength},
		{octets.ParserOptions{MinLength: new(2), MaxLength: new(5)}, 6, octets.ConstraintMaxLength},
		{octets.ParserOptions{MinLength: new(2), MaxLength: new(5), Length: new(4)}, 3, octets.ConstraintLength},
		{octets.ParserOptions{MinLength: new(2), MaxLength: new(5), Length: new(4)}, 4, ""},
		{octets.ParserOptions{MinLength: new(2), MaxLength: new(5), Length: new(4)}, 1, octets.ConstraintMinLength},
		{octets.ParserOptions{MinLength: new(2), MaxLength: new(5), Length: new(4)}, 6, octets.ConstraintMaxLength},
		{octets.ParserOptions{MinLength: new(2), Length: new(4)}, defMax + 1, octets.ConstraintLength},
		{octets.ParserOptions{Length: new(defMax + 1)}, defMax + 1, ""},
		{octets.ParserOptions{MinLength: new(defMax + 2), MaxLength: new(topMax)}, defMax + 1, octets.ConstraintMinLength},
	} {
		parser, err := octets.NewParser(octets.Base16, tc.options)
		if err != nil {
			t.Fatalf("%s: %v", describe(tc.options), err)
		}
		raw := make([]byte, tc.count)
		got, ok := parser.Violation(raw)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s, %d octets: Violation is %q, %v, want %q", describe(tc.options), tc.count, got, ok, tc.want)
		}
		// The same count by a text of that many octets, which is judged from its size.
		_, err = parser.Parse(textOfZeros(octets.Base16, tc.count))
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s, %d octets: %v", describe(tc.options), tc.count, err)
			}
			continue
		}
		if refused, ok := err.(*octets.ConstraintError); !ok || refused.Constraint != tc.want || refused.Count != tc.count {
			t.Errorf("%s, %d octets: %v, want %s", describe(tc.options), tc.count, err, tc.want)
		}
	}
}

// A parser keeps none of the caller's pointers: a number changed after the parser was made, or a
// pointer made nil, changes no answer. And it changes none of the caller's octets.
func TestNothingOfTheCallerIsKept(t *testing.T) {
	min, max, length := 1, 6, 3
	parser, err := octets.NewParser(octets.Base16, octets.ParserOptions{MinLength: &min, MaxLength: &max, Length: &length})
	if err != nil {
		t.Fatal(err)
	}
	min, max, length = 0, 0, 0
	options := octets.ParserOptions{MinLength: &min}
	options.MinLength, options.MaxLength, options.Length = nil, nil, nil
	if _, err := parser.Parse("000000"); err != nil {
		t.Errorf("a number changed after the parser was made changes its answer: %v", err)
	}
	if _, err := parser.Parse("0000"); err == nil {
		t.Error("a Length of 3 admits 2 octets once the caller's number is 0")
	}
	raw := []byte{1, 2, 3}
	before := bytes.Clone(raw)
	parser.Violation(raw)
	for _, encoding := range octets.Encodings() {
		_ = encoding.Text(raw)
	}
	if !bytes.Equal(raw, before) {
		t.Errorf("the caller's octets are now %v", raw)
	}
	// The octets of a read are the caller's to change, and the next read gives the same.
	first, _ := parser.Parse("010203")
	first[0] = 9
	if second, _ := parser.Parse("010203"); !bytes.Equal(second, before) {
		t.Errorf("a read after a change of the first is %v", second)
	}
}

// The zero values: no encoding refuses to read and to write, by a panic whose text is compared, a
// zero Parser panics in each of its reads, and the parser of no option reads as the encoding does.
func TestZeroValues(t *testing.T) {
	panics := func(f func()) (message string) {
		defer func() { message = fmt.Sprint(recover()) }()
		f()
		return "no panic"
	}
	for _, tc := range []struct {
		name string
		f    func()
		want string
	}{
		{"Parse of no encoding", func() { _, _ = octets.Encoding(0).Parse("") }, "octets: 0 is no encoding"},
		{"Valid of no encoding", func() { octets.Encoding(0).Valid("") }, "octets: 0 is no encoding"},
		{"Text of no encoding", func() { octets.Encoding(0).Text(nil) }, "octets: 0 is no encoding"},
		{"Parse of the fifth", func() { _, _ = octets.Encoding(5).Parse("AAAA") }, "octets: 5 is no encoding"},
		{"Text of the 200th", func() { octets.Encoding(200).Text([]byte{1}) }, "octets: 200 is no encoding"},
		{"Parse of the zero Parser", func() { _, _ = octets.Parser{}.Parse("") }, "octets: 0 is no encoding"},
		{"Valid of the zero Parser", func() { octets.Parser{}.Valid("") }, "octets: 0 is no encoding"},
		{"Violation of the zero Parser", func() { octets.Parser{}.Violation(nil) }, "octets: 0 is no encoding"},
	} {
		if got := panics(tc.f); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	for _, encoding := range octets.Encodings() {
		parser, err := octets.NewParser(encoding, octets.ParserOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{"", textOfZeros(encoding, 1), textOfZeros(encoding, 7), "!", textOfZeros(encoding, 7) + "="} {
			want, wantErr := encoding.Parse(text)
			got, err := parser.Parse(text)
			if !bytes.Equal(got, want) || (got == nil) != (want == nil) || fmt.Sprint(err) != fmt.Sprint(wantErr) ||
				parser.Valid(text) != encoding.Valid(text) {
				t.Errorf("%d, %q: the parser of no option reads %x, %v, and the encoding %x, %v", encoding, text, got, err, want, wantErr)
			}
		}
	}
}

func TestTheEmptyTextIsNoOctets(t *testing.T) {
	for _, encoding := range octets.Encodings() {
		got, err := encoding.Parse("")
		if err != nil || got == nil || len(got) != 0 {
			t.Errorf("%d: %#v, %v", encoding, got, err)
		}
		if !encoding.Valid("") || encoding.Text(nil) != "" || encoding.Text([]byte{}) != "" {
			t.Errorf("%d: the empty text", encoding)
		}
		for _, tc := range []struct {
			options octets.ParserOptions
			want    octets.Constraint
		}{
			{octets.ParserOptions{MaxLength: new(0)}, ""},
			{octets.ParserOptions{Length: new(0)}, ""},
			{octets.ParserOptions{MinLength: new(0)}, ""},
			{octets.ParserOptions{MinLength: new(1)}, octets.ConstraintMinLength},
			{octets.ParserOptions{Length: new(1)}, octets.ConstraintLength},
		} {
			parser, err := octets.NewParser(encoding, tc.options)
			if err != nil {
				t.Fatal(err)
			}
			got, err := parser.Parse("")
			if tc.want == "" && (err != nil || got == nil) {
				t.Errorf("%d, %s: %v", encoding, describe(tc.options), err)
			}
			if tc.want != "" {
				if refused, ok := err.(*octets.ConstraintError); !ok || refused.Constraint != tc.want || refused.Count != 0 || got != nil {
					t.Errorf("%d, %s: %v", encoding, describe(tc.options), err)
				}
			}
		}
	}
}

func TestEncodings(t *testing.T) {
	all := octets.Encodings()
	if want := []octets.Encoding{octets.Base64, octets.Base64URL, octets.Base32, octets.Base16}; !reflect.DeepEqual(all, want) {
		t.Fatalf("%v, want %v", all, want)
	}
	for i, encoding := range all {
		if int(encoding) != i+1 {
			t.Errorf("%d is the encoding %d, and 0 is none", i, encoding)
		}
	}
	all[0] = octets.Base16
	if again := octets.Encodings(); again[0] != octets.Base64 {
		t.Error("the slice is shared")
	}
	if octets.Encoding(0) == octets.Base64 {
		t.Error("the zero value is an encoding")
	}
}

// RFC 4648 section 10 for each encoding, and the choices of writing: base16 in lower case, the
// padding always, base32 in upper case. Writing is not limited, and the text reads back under a
// limit that is raised.
func TestWriting(t *testing.T) {
	vectors := []string{"", "f", "fo", "foo", "foob", "fooba", "foobar"}
	want := map[octets.Encoding][]string{
		octets.Base64:    {"", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"},
		octets.Base64URL: {"", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"},
		octets.Base32:    {"", "MY======", "MZXQ====", "MZXW6===", "MZXW6YQ=", "MZXW6YTB", "MZXW6YTBOI======"},
		octets.Base16:    {"", "66", "666f", "666f6f", "666f6f62", "666f6f6261", "666f6f626172"},
	}
	for encoding, texts := range want {
		for i, vector := range vectors {
			if got := encoding.Text([]byte(vector)); got != texts[i] {
				t.Errorf("%d, %q: %q, want %q", encoding, vector, got, texts[i])
			}
			if back, err := encoding.Parse(texts[i]); err != nil || string(back) != vector {
				t.Errorf("%d, %q: %q, %v", encoding, texts[i], back, err)
			}
		}
	}
	if got := octets.Base64.Text([]byte{0xfb, 0xff, 0xbf}); got != "+/+/" {
		t.Errorf("base64: %q", got)
	}
	if got := octets.Base64URL.Text([]byte{0xfb, 0xff, 0xbf}); got != "-_-_" {
		t.Errorf("base64url: %q", got)
	}
	if got := octets.Base16.Text([]byte{0xab, 0xCD}); got != "abcd" {
		t.Errorf("base16: %q", got)
	}
	// Either case of base16 is read, mixed too, and base32 is upper case alone.
	for _, text := range []string{"abcd", "ABCD", "aBcD", "AbCd"} {
		if got, err := octets.Base16.Parse(text); err != nil || !bytes.Equal(got, []byte{0xab, 0xcd}) {
			t.Errorf("%q: %x, %v", text, got, err)
		}
	}
	if reason, index := refusal(t, octets.Base32, "mzxw6==="); reason != octets.ReasonCharacter || index != 0 {
		t.Errorf("lower case base32: %s at %d", reason, index)
	}
	// Writing is not limited: a text of more than the default is written, and read under a limit.
	raw := make([]byte, defMax+1)
	text := octets.Base64.Text(raw)
	if _, err := octets.Base64.Parse(text); err == nil {
		t.Error("a text of more than the default is read by default")
	}
	parser, err := octets.NewParser(octets.Base64, octets.ParserOptions{MaxLength: new(defMax + 1)})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := parser.Parse(text); err != nil || !bytes.Equal(got, raw) {
		t.Errorf("a text of more than the default is not read back: %v", err)
	}
}

// A read of a range of a larger text is a slice of it: what stands before and after the range
// changes no answer, and an index counts from the start of the slice.
func TestARangeOfALargerText(t *testing.T) {
	for _, tc := range []struct {
		encoding octets.Encoding
		text     string
	}{
		{octets.Base64, "Zm9vYmFy"}, {octets.Base64, "Zm9vYg=="}, {octets.Base64, "Zm9$Yg=="}, {octets.Base64, "Zm9vYg==Zm"},
		{octets.Base64, "A=AA"}, {octets.Base32, "MZXW6YQ="}, {octets.Base32, "MZXW6YQ=="}, {octets.Base16, "666g"},
		{octets.Base16, "0"}, {octets.Base64, "AAAA\U0001F600AAA"},
	} {
		want, wantErr := tc.encoding.Parse(tc.text)
		for _, around := range [][2]string{{"", ""}, {"=", "="}, {"AAAA", "AAAA"}, {"\U000000e9", "\U000000e9"}, {"\n", " "}} {
			larger := around[0] + tc.text + around[1]
			slice := larger[len(around[0]) : len(larger)-len(around[1])]
			got, err := tc.encoding.Parse(slice)
			if !bytes.Equal(got, want) || fmt.Sprint(err) != fmt.Sprint(wantErr) ||
				tc.encoding.Valid(slice) != (wantErr == nil) {
				t.Errorf("%q within %q: %x, %v, want %x, %v", tc.text, larger, got, err, want, wantErr)
			}
			if refused, ok := err.(*octets.SyntaxError); ok {
				plain := wantErr.(*octets.SyntaxError)
				if refused.Index != plain.Index {
					t.Errorf("%q within %q: the index is %d, want %d", tc.text, larger, refused.Index, plain.Index)
				}
			}
		}
	}
}

// A refusal's text is the reason that the contract names, and a Reason or a Constraint is a type of
// its own whose text is the suite's.
func TestTheNamesAreTheSuites(t *testing.T) {
	for got, want := range map[string]string{
		string(octets.ReasonLength): "LENGTH", string(octets.ReasonCharacter): "CHARACTER",
		string(octets.ReasonPadding): "PADDING", string(octets.ReasonTrailing): "TRAILING",
		string(octets.ConstraintMinLength): "MinLength", string(octets.ConstraintMaxLength): "MaxLength",
		string(octets.ConstraintLength): "Length",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	// The constraint's text is the option's field, so that a caller finds the field by it.
	fields := reflect.TypeFor[octets.ParserOptions]()
	for _, constraint := range []octets.Constraint{octets.ConstraintMinLength, octets.ConstraintMaxLength, octets.ConstraintLength} {
		if _, ok := fields.FieldByName(string(constraint)); !ok {
			t.Errorf("no field %s of ParserOptions", constraint)
		}
	}
	if strings.ToUpper(string(octets.ReasonLength)) != string(octets.ReasonLength) {
		t.Error("a reason is in upper case")
	}
}

func TestWhatCannotBeCompared(t *testing.T) {
	if reflect.TypeFor[octets.Parser]().Comparable() {
		t.Error("two Parsers can be compared with ==")
	}
}

// An encoding is named as the suite names it, and a value that is none by its number.
func TestEncodingNames(t *testing.T) {
	for encoding, want := range map[octets.Encoding]string{
		octets.Base64: "base64", octets.Base64URL: "base64url", octets.Base32: "base32", octets.Base16: "base16",
		0: "Encoding(0)", 5: "Encoding(5)", 255: "Encoding(255)",
	} {
		if got := encoding.String(); got != want {
			t.Errorf("%d: %q, want %q", uint8(encoding), got, want)
		}
		if got := fmt.Sprint(encoding); got != want {
			t.Errorf("%d printed as %q, want %q", uint8(encoding), got, want)
		}
	}
}

// The text written is the host's, for every length of octets to some thousands, and the octets
// that it reads back are the same.
func TestTextIsTheHostsForEveryLength(t *testing.T) {
	host := map[octets.Encoding]func([]byte) string{
		octets.Base64:    base64.StdEncoding.EncodeToString,
		octets.Base64URL: base64.URLEncoding.EncodeToString,
		octets.Base32:    base32.StdEncoding.EncodeToString,
		octets.Base16:    hex.EncodeToString,
	}
	raw := make([]byte, 5000)
	for i := range raw {
		raw[i] = byte(i*131 + i>>8)
	}
	for _, encoding := range octets.Encodings() {
		for n := range len(raw) + 1 {
			got := encoding.Text(raw[:n])
			if want := host[encoding](raw[:n]); got != want {
				t.Fatalf("%v, %d octets: %q, want %q", encoding, n, got, want)
			}
		}
	}
}

// A write makes the text once and nothing else: one allocation at every size, and none for no
// octets. A text that is grown by appending, cloned, or made from a copy of the octets costs more.
func TestTextAllocatesTheTextAlone(t *testing.T) {
	var sink string
	for _, encoding := range octets.Encodings() {
		for _, n := range []int{0, 1, 2, 3, 5, 100, 511, 512, 513, 639, 640, 641, 767, 768, 769, 1000, 5000, 100000} {
			raw := make([]byte, n)
			want := 1.0
			if n == 0 {
				want = 0
			}
			if got := testing.AllocsPerRun(20, func() { sink = encoding.Text(raw) }); got != want {
				t.Errorf("%v, %d octets: %v allocations, want %v", encoding, n, got, want)
			}
		}
	}
	_ = sink
}

// A ConstraintError holds the figure its count was held to, as Bound, and is a ParserError beside
// a SyntaxError.
func TestBoundAndParserError(t *testing.T) {
	both := octets.ParserOptions{MinLength: new(2), MaxLength: new(5), Length: new(4)}
	for _, tc := range []struct {
		options octets.ParserOptions
		count   int
		bound   int
	}{
		{both, 1, 2}, {both, 6, 5}, {both, 3, 4},
		{octets.ParserOptions{}, defMax + 1, defMax},
		{octets.ParserOptions{MaxLength: new(0)}, 1, 0},
	} {
		parser, err := octets.NewParser(octets.Base16, tc.options)
		if err != nil {
			t.Fatal(err)
		}
		_, err = parser.Parse(textOfZeros(octets.Base16, tc.count))
		var refusal octets.ParserError
		if !errors.As(err, &refusal) {
			t.Fatalf("%s, %d octets: %v is no ParserError", describe(tc.options), tc.count, err)
		}
		if c, ok := refusal.(*octets.ConstraintError); !ok || c.Bound != tc.bound {
			t.Errorf("%s, %d octets: %#v, want Bound %d", describe(tc.options), tc.count, refusal, tc.bound)
		}
	}
	_, err := octets.Base16.Parse("zz")
	var refusal octets.ParserError
	if !errors.As(err, &refusal) {
		t.Fatalf("%v", err)
	}
	if _, ok := refusal.(*octets.SyntaxError); !ok {
		t.Errorf("a %T", refusal)
	}
}
