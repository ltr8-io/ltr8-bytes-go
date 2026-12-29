package octets_test

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"regexp"
	"strconv"
	"strings"
	"testing"

	octets "ltr8.io/bytes"
	units "ltr8.io/unicode-units"
)

// This file holds the library to a second reading of RFC 4648 as the hub's README words it, which
// shares no code with the library: regular expressions for the form of a text and for how far a
// text can be read, and the octets worked out as a string of bits. A text is read by both, and
// the verdict, the reason, the index and the octets are compared. The octets that the library
// writes are compared with the standard library's encoders, and read back.

// second is what the second reading says of a text.
type second struct {
	ok     bool
	octets []byte
	reason string
	index  int // -1 where the reading names none.
}

// spelled is what the second reading knows of an encoding.
type spelled struct {
	alphabet string
	quantum  int
	width    int // The bits in a character.
	form     *regexp.Regexp
}

var spellings = map[octets.Encoding]spelled{
	octets.Base64: {"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", 4, 6,
		regexp.MustCompile(`^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$`)},
	octets.Base64URL: {"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", 4, 6,
		regexp.MustCompile(`^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-]{2}==|[A-Za-z0-9_-]{3}=)?$`)},
	octets.Base32: {"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 8, 5,
		regexp.MustCompile(`^(?:[A-Z2-7]{8})*(?:[A-Z2-7]{2}={6}|[A-Z2-7]{4}={4}|[A-Z2-7]{5}={3}|[A-Z2-7]{7}=)?$`)},
	octets.Base16: {"0123456789ABCDEFabcdef", 2, 4, regexp.MustCompile(`^(?:[0-9A-Fa-f]{2})*$`)},
}

// readSecond reads text as the hub's README says, without the options.
func readSecond(encoding octets.Encoding, text string) second {
	spelling := spellings[encoding]
	// The length is judged first, in code points, each maximal subpart of ill-formed octets one.
	if codePoints(text)%spelling.quantum != 0 {
		return second{reason: "LENGTH", index: -1}
	}
	if spelling.form.MatchString(text) {
		return second{ok: true, octets: bitsToOctets(text, spelling), index: -1}
	}
	reason, index := fault(encoding, text, spelling)
	return second{reason: reason, index: index}
}

// codePoints counts the code points of text by Unicode's Table 3-7: a sequence is a lead byte and
// the continuation bytes that its second byte's range and the rest of the table admit, and what
// stops short, or begins with a byte that is no lead, is a maximal subpart and one code point.
func codePoints(text string) int {
	type span struct{ low, high byte }
	n := 0
	for i := 0; i < len(text); n++ {
		lead := text[i]
		i++
		var rest []span
		cont := span{0x80, 0xbf}
		switch {
		case lead >= 0xc2 && lead <= 0xdf:
			rest = []span{cont}
		case lead == 0xe0:
			rest = []span{{0xa0, 0xbf}, cont}
		case lead == 0xed:
			rest = []span{{0x80, 0x9f}, cont}
		case lead >= 0xe1 && lead <= 0xef:
			rest = []span{cont, cont}
		case lead == 0xf0:
			rest = []span{{0x90, 0xbf}, cont, cont}
		case lead >= 0xf1 && lead <= 0xf3:
			rest = []span{cont, cont, cont}
		case lead == 0xf4:
			rest = []span{{0x80, 0x8f}, cont, cont}
		}
		for _, r := range rest {
			if i >= len(text) || text[i] < r.low || text[i] > r.high {
				break
			}
			i++
		}
	}
	return n
}

// bitsToOctets reads each character's value as a string of binary digits, joins them and takes
// the whole octets of it. It reads "=" as the end.
func bitsToOctets(text string, spelling spelled) []byte {
	var digits strings.Builder
	for _, c := range []byte(strings.TrimRight(text, "=")) {
		value := strings.IndexByte(spelling.alphabet, c)
		if value > 15 && spelling.width == 4 {
			value -= 6 // a to f follow A to F.
		}
		digits.WriteString(fmt.Sprintf("%0*b", spelling.width, value))
	}
	bits := digits.String()
	out := []byte{}
	for i := 0; i+8 <= len(bits); i += 8 {
		b, _ := strconv.ParseUint(bits[i:i+8], 2, 8)
		out = append(out, byte(b))
	}
	return out
}

// fault finds why a text of a whole number of characters is not of the form: by the longest prefix
// that some text of the form begins with, and what stands at its end.
func fault(encoding octets.Encoding, text string, spelling spelled) (string, int) {
	switch encoding {
	case octets.Base16:
		first := notBase16.FindStringIndex(text)
		return "CHARACTER", first[0]
	case octets.Base32:
		// The run that ends the text, judged before the characters.
		run := endingRun.FindStringIndex(text)
		switch run[1] - run[0] {
		case 0, 1, 3, 4, 6:
		default:
			return "PADDING", run[0]
		}
		first := notBase32.FindStringIndex(text[:run[0]])
		return "CHARACTER", first[0]
	}
	// Base64: the prefixes that some text of the form begins with.
	viable := viables[encoding]
	p := 0
	for p < len(text) && viable.MatchString(text[:p+1]) {
		p++
	}
	quantum := p - p%4 // Where the quantum of the first fault starts.
	switch {
	case p-quantum == 0 && p > 0 && strings.HasSuffix(text[:p], "=") && strings.Count(text[quantum-4:p], "=") > 0:
		return "TRAILING", p // A character after the padding of a quantum.
	case text[p] == '=':
		return "PADDING", p // A pad that begins a quantum, or follows its first character.
	case p-quantum == 3 && text[quantum+2] == '=':
		return "PADDING", quantum + 2 // A pad that follows the second without a second.
	}
	return "CHARACTER", p
}

var (
	notBase16 = regexp.MustCompile(`[^0-9A-Fa-f]`)
	notBase32 = regexp.MustCompile(`[^A-Z2-7]`)
	endingRun = regexp.MustCompile(`=*$`)
	viables   = map[octets.Encoding]*regexp.Regexp{
		octets.Base64:    viableOf(`[A-Za-z0-9+/]`),
		octets.Base64URL: viableOf(`[A-Za-z0-9_\-]`),
	}
)

// viableOf is the prefixes of the texts of base64 that use the class of characters: whole quanta,
// and then the characters of a last one, with a pad that has begun and may be finished.
func viableOf(set string) *regexp.Regexp {
	return regexp.MustCompile("^(?:" + set + "{4})*(?:" + set + "{0,3}|" + set + "{2}={1,2}|" + set + "{3}=)$")
}

var shapes = []octets.Encoding{octets.Base64, octets.Base64URL, octets.Base32, octets.Base16}

// compare reads text both ways and says where they differ.
func compare(encoding octets.Encoding, text string) error {
	want := readSecond(encoding, text)
	got, err := standard(encoding).Parse(text)
	if standard(encoding).Valid(text) != want.ok {
		return fmt.Errorf("Valid is %v, want %v", !want.ok, want.ok)
	}
	if want.ok {
		if err != nil || got == nil || !bytes.Equal(got, want.octets) {
			return fmt.Errorf("read %x, %v, want %x", got, err, want.octets)
		}
		return nil
	}
	refusal, ok := err.(*octets.SyntaxError)
	if !ok || got != nil {
		return fmt.Errorf("read %x, %v, want a refusal for %s at %d", got, err, want.reason, want.index)
	}
	if string(refusal.Reason) != want.reason || refusal.Index != want.index {
		return fmt.Errorf("refused for %s at %d, want %s at %d", refusal.Reason, refusal.Index, want.reason, want.index)
	}
	return nil
}

// A text is made of the pieces that a text could go wrong with, and of a valid text with one thing
// changed in it.
func randomText(r *rand.Rand, encoding octets.Encoding) string {
	spelling := spellings[encoding]
	pieces := []string{"=", "=", " ", "\n", "\r", "\u00e9", "\U0001F600", "\xff", "\x80", "\xed\xa0\x80", "-", "_", "+",
		"/", "a", "Z", "8", "\u0661", "\x00"}
	pick := func() string {
		if r.IntN(3) == 0 {
			return pieces[r.IntN(len(pieces))]
		}
		return string(spelling.alphabet[r.IntN(len(spelling.alphabet))])
	}
	var text string
	switch r.IntN(3) {
	case 0: // Any pieces.
		for range r.IntN(26) {
			text += pick()
		}
	default: // A text of octets, changed once or twice.
		raw := make([]byte, r.IntN(14))
		for i := range raw {
			raw[i] = byte(r.Uint32())
		}
		text = textOf(encoding, raw)
		for range 1 + r.IntN(2) {
			at := r.IntN(len(text) + 1)
			switch r.IntN(4) {
			case 0:
				text = text[:at] + pick() + text[at:]
			case 1:
				if at < len(text) {
					text = text[:at] + pick() + text[at+1:]
				}
			case 2:
				if at < len(text) {
					text = text[:at] + text[at+1:]
				}
			case 3:
				text += strings.Repeat("=", r.IntN(4))
			}
		}
	}
	return text
}

func TestRandomTextsAgainstASecondReading(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	accepted := 0
	for _, encoding := range shapes {
		for range 60000 {
			text := randomText(r, encoding)
			if err := compare(encoding, text); err != nil {
				t.Fatalf("%d, %q: %v", encoding, text, err)
			}
			if readSecond(encoding, text).ok {
				accepted++
			}
		}
	}
	// A run that read no text of the form would hold the library to nothing.
	if accepted < 20000 {
		t.Errorf("%d of the 240000 texts were of the form", accepted)
	}
}

// shortForms are the forms of base64 and base64url under AllowMissingPadding, by the hub's README:
// a last quantum of two characters and up to two "=", or of three and up to one.
var shortForms = map[octets.Encoding]*regexp.Regexp{
	octets.Base64:    regexp.MustCompile(`^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}={0,2}|[A-Za-z0-9+/]{3}=?)?$`),
	octets.Base64URL: regexp.MustCompile(`^(?:[A-Za-z0-9_-]{4})*(?:[A-Za-z0-9_-]{2}={0,2}|[A-Za-z0-9_-]{3}=?)?$`),
}

// readSecondMissing reads text as the hub's README says of AllowMissingPadding: the length refuses
// only a text of 4n + 1 code points that does not end in "=", the form admits a last quantum short
// of its padding, and a fault is found as without the option, from the left.
func readSecondMissing(encoding octets.Encoding, text string) second {
	if n := codePoints(text); n%4 == 1 && !strings.HasSuffix(text, "=") {
		return second{reason: "LENGTH", index: -1}
	}
	if shortForms[encoding].MatchString(text) {
		return second{ok: true, octets: bitsToOctets(text, spellings[encoding]), index: -1}
	}
	reason, index := fault(encoding, text, spellings[encoding])
	return second{reason: reason, index: index}
}

// compareMissing reads text by a format of AllowMissingPadding and by the second reading of it.
func compareMissing(f *octets.Format, text string) error {
	want := readSecondMissing(f.Encoding(), text)
	got, err := f.Parse(text)
	if f.Valid(text) != want.ok {
		return fmt.Errorf("Valid is %v, want %v", !want.ok, want.ok)
	}
	if want.ok {
		if err != nil || !bytes.Equal(got, want.octets) {
			return fmt.Errorf("read %x, %v, want %x", got, err, want.octets)
		}
		return nil
	}
	refusal, ok := err.(*octets.SyntaxError)
	if !ok || string(refusal.Reason) != want.reason || refusal.Index != want.index {
		return fmt.Errorf("%v, want %s at %d", err, want.reason, want.index)
	}
	return nil
}

// Texts of base64 and base64url, cut short of their padding at random as well, read under
// AllowMissingPadding and by the second reading of it; and every short text over a small alphabet.
func TestMissingPaddingAgainstASecondReading(t *testing.T) {
	r := rand.New(rand.NewPCG(55, 4648))
	accepted, short := 0, 0
	for _, encoding := range []octets.Encoding{octets.Base64, octets.Base64URL} {
		f, err := newFormat(encoding, octets.Options{AllowMissingPadding: true})
		if err != nil {
			t.Fatal(err)
		}
		for range 60000 {
			text := randomText(r, encoding)
			if r.IntN(2) == 0 {
				text = strings.TrimRight(text, "=") + strings.Repeat("=", r.IntN(2))
			}
			if err := compareMissing(f, text); err != nil {
				t.Fatalf("%v, %q: %v", encoding, text, err)
			}
			if readSecondMissing(encoding, text).ok {
				accepted++
				if !readSecond(encoding, text).ok {
					short++
				}
			}
		}
		var walk func(prefix string, depth int)
		walk = func(prefix string, depth int) {
			if err := compareMissing(f, prefix); err != nil {
				t.Fatalf("%v, %q: %v", encoding, prefix, err)
			}
			if depth < 8 {
				for _, piece := range []string{"A", "Q", "=", "$", "\u00e9"} {
					walk(prefix+piece, depth+1)
				}
			}
		}
		walk("", 0)
	}
	if accepted < 20000 || short < 5000 {
		t.Errorf("%d texts were of the form, %d of them short of their padding", accepted, short)
	}
}

// Every text of a few characters over a small alphabet: the form's own, the pad, a character that
// belongs to another encoding, a space, a line feed, and one beyond ASCII.
func TestEveryShortTextAgainstASecondReading(t *testing.T) {
	for _, tc := range []struct {
		encoding octets.Encoding
		alphabet []string
		length   int
	}{
		{octets.Base64, []string{"A", "Q", "=", "-", "\u00e9", "\n"}, 8},
		{octets.Base64URL, []string{"A", "_", "=", "+", "\u00e9", " "}, 8},
		{octets.Base32, []string{"A", "7", "=", "a", "\u00e9"}, 8},
		{octets.Base32, []string{"A", "="}, 16},
		{octets.Base16, []string{"0", "f", "F", "g", "=", "\u00e9"}, 6},
	} {
		var walk func(prefix string, depth int)
		count := 0
		walk = func(prefix string, depth int) {
			if err := compare(tc.encoding, prefix); err != nil {
				t.Fatalf("%d, %q: %v", tc.encoding, prefix, err)
			}
			count++
			if depth == tc.length {
				return
			}
			for _, piece := range tc.alphabet {
				walk(prefix+piece, depth+1)
			}
		}
		walk("", 0)
		if count < 1000 {
			t.Errorf("%d: %d texts", tc.encoding, count)
		}
	}
}

// The text that the library writes is the standard library's, which reads back to the octets in
// the library and in the second reading.
func TestWrittenTextReadsBackAndIsTheStandardLibrarys(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 4000 {
		raw := make([]byte, r.IntN(70))
		for i := range raw {
			raw[i] = byte(r.Uint32())
		}
		for encoding, want := range map[octets.Encoding]string{
			octets.Base64:    base64.StdEncoding.EncodeToString(raw),
			octets.Base64URL: base64.URLEncoding.EncodeToString(raw),
			octets.Base32:    base32.StdEncoding.EncodeToString(raw),
			octets.Base16:    hex.EncodeToString(raw),
		} {
			before := bytes.Clone(raw)
			text := textOf(encoding, raw)
			if text != want || !bytes.Equal(raw, before) {
				t.Fatalf("%d: %x is written %q, want %q", encoding, raw, text, want)
			}
			back, err := standard(encoding).Parse(text)
			if err != nil || !bytes.Equal(back, raw) || back == nil {
				t.Fatalf("%d: %q reads %x, %v, want %x", encoding, text, back, err, raw)
			}
			if second := readSecond(encoding, text); !second.ok || !bytes.Equal(second.octets, raw) {
				t.Fatalf("%d: %q is read by the second reading as %+v", encoding, text, second)
			}
		}
	}
}

// Options by the hub's README, written from it a second time: the number is the octets of the text
// of the form, and for another text the size's own, and the first of the three that it breaks is
// named.
func TestRandomOptionsAgainstASecondReading(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	optionOf := func() *int64 {
		if r.IntN(3) == 0 {
			return nil
		}
		return new([]int64{0, 0, 1, 2, 3, 4, 5, 7, 8, 9, 16}[r.IntN(11)])
	}
	made, refused := 0, 0
	for range 200000 {
		encoding := shapes[r.IntN(len(shapes))]
		text := randomText(r, encoding)
		options := octets.Options{MinLength: optionOf(), MaxLength: optionOf(), Length: optionOf()}
		parser, err := newFormat(encoding, options)
		wantMake := secondOptionsMake(options)
		if (err == nil) != wantMake {
			t.Fatalf("%+v: %v, want a parser: %v", describe(options), err, wantMake)
		}
		if err != nil {
			refused++
			continue
		}
		made++
		count := secondCount(encoding, text)
		got, err := parser.Parse(text)
		valid := parser.Valid(text)
		if want := secondJudge(options, count); want != "" {
			constraint, ok := err.(*octets.ConstraintError)
			if !ok || string(constraint.Constraint) != want || constraint.Count != int64(count) || got != nil || valid {
				t.Fatalf("%q %+v: %v, want %s of %d", text, describe(options), err, want, count)
			}
			continue
		}
		// The options pass the text, so the form decides, as it does without them.
		plain := readSecond(encoding, text)
		if plain.ok {
			if err != nil || !bytes.Equal(got, plain.octets) || !valid {
				t.Fatalf("%q %+v: %v", text, describe(options), err)
			}
			if constraint, ok := violation(parser, got); ok {
				t.Fatalf("%q %+v: the octets read break %s", text, describe(options), constraint)
			}
			continue
		}
		if _, ok := err.(*octets.SyntaxError); !ok || valid || got != nil {
			t.Fatalf("%q %+v: %v", text, describe(options), err)
		}
	}
	if made < 20000 || refused < 20000 {
		t.Errorf("%d parsers were made and %d refused", made, refused)
	}
}

func describe(o octets.Options) string {
	field := func(p *int64) string {
		if p == nil {
			return "unset"
		}
		return strconv.FormatInt(*p, 10)
	}
	return fmt.Sprintf("min %s, max %s, length %s", field(o.MinLength), field(o.MaxLength), field(o.Length))
}

// secondOptionsMake says whether options make a parser, by the README: none below 0 or above 128
// MiB, a minimum not above the maximum, set or by default, and a length within both.
func secondOptionsMake(o octets.Options) bool {
	const mib = 1 << 20
	value := func(p *int64, unset int64) int64 {
		if p == nil {
			return unset
		}
		return *p
	}
	min, length := value(o.MinLength, 0), value(o.Length, -1)
	max := value(o.MaxLength, 16*mib)
	if o.MaxLength == nil && o.Length != nil {
		max = 128 * mib
	}
	for _, p := range []*int64{o.MinLength, o.MaxLength, o.Length} {
		if p != nil && (*p < 0 || *p > 128*mib) {
			return false
		}
	}
	return min <= max && (length < 0 || min <= length && length <= max)
}

// secondCount is the number of octets of a text, by the README: of the octets of the form where
// it is, and else of its size, which is its code points less the "=" that end it, in characters of
// 6, 6, 5 or 4 bits.
func secondCount(encoding octets.Encoding, text string) int {
	if read := readSecond(encoding, text); read.ok {
		return len(read.octets)
	}
	spelling := spellings[encoding]
	maxPad := map[int]int{4: 2, 8: 6, 2: 0}[spelling.quantum]
	pad := 0
	for pad < maxPad && strings.HasSuffix(text, strings.Repeat("=", pad+1)) {
		pad++
	}
	return (codePoints(text) - pad) * spelling.width / 8
}

func secondJudge(o octets.Options, count int) string {
	const mib = 1 << 20
	switch {
	case o.MinLength != nil && int64(count) < *o.MinLength:
		return "MinLength"
	case o.MaxLength != nil && int64(count) > *o.MaxLength,
		o.MaxLength == nil && o.Length == nil && count > 16*mib:
		return "MaxLength"
	case o.Length != nil && int64(count) != *o.Length:
		return "Length"
	}
	return ""
}

// A compare that finds nothing would hold the library to nothing, so the second reading is asked
// of texts whose answers are known.
func TestTheSecondReadingKnowsTheCases(t *testing.T) {
	for _, tc := range []struct {
		encoding octets.Encoding
		text     string
		want     second
	}{
		{octets.Base64, "TQ==", second{true, []byte{'M'}, "", -1}},
		{octets.Base64, "TW=u", second{false, nil, "PADDING", 2}},
		{octets.Base64, "TQ==TQ==", second{false, nil, "TRAILING", 4}},
		{octets.Base64, "TWFu====", second{false, nil, "PADDING", 4}},
		{octets.Base64, "TW$=", second{false, nil, "CHARACTER", 2}},
		{octets.Base64, "\u00e9AAA", second{false, nil, "CHARACTER", 0}},
		{octets.Base64, "\u00e9AA", second{false, nil, "LENGTH", -1}},
		{octets.Base32, "MY=====", second{false, nil, "LENGTH", -1}},
		{octets.Base32, "MY=A====", second{false, nil, "CHARACTER", 2}},
		{octets.Base32, "M=======", second{false, nil, "PADDING", 1}},
		{octets.Base32, "MZXW=6==", second{false, nil, "PADDING", 6}},
		{octets.Base32, "MZXW=6=A", second{false, nil, "CHARACTER", 4}},
		{octets.Base16, "6F6f", second{true, []byte("oo"), "", -1}},
		{octets.Base16, "6g", second{false, nil, "CHARACTER", 1}},
	} {
		got := readSecond(tc.encoding, tc.text)
		if got.ok != tc.want.ok || got.reason != tc.want.reason || got.index != tc.want.index ||
			!bytes.Equal(got.octets, tc.want.octets) {
			t.Errorf("%d, %q: %+v, want %+v", tc.encoding, tc.text, got, tc.want)
		}
	}
	if err := compare(octets.Base64, "TW=u"); err != nil {
		t.Error(err)
	}
}

// The second reading's count of code points is the library's, over every pair and triple of bytes
// that begin, continue or break a sequence of UTF-8, and a run of random ones.
func TestTheSecondReadingCountsCodePointsAsTheLibraryDoes(t *testing.T) {
	bytesOf := []byte{0x00, 0x41, 0x7f, 0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf, 0xc0, 0xc1, 0xc2, 0xdf, 0xe0, 0xe1,
		0xec, 0xed, 0xee, 0xef, 0xf0, 0xf1, 0xf3, 0xf4, 0xf5, 0xff}
	var text []byte
	var visit func(depth int)
	visit = func(depth int) {
		if got, want := units.CodePointsInString(string(text)), codePoints(string(text)); got != want {
			t.Fatalf("%x: %d, want %d", text, got, want)
		}
		if depth == 4 {
			return
		}
		for _, b := range bytesOf {
			text = append(text, b)
			visit(depth + 1)
			text = text[:len(text)-1]
		}
	}
	visit(0)
	r := rand.New(rand.NewPCG(7, 8))
	for range 20000 {
		raw := make([]byte, r.IntN(40))
		for i := range raw {
			raw[i] = bytesOf[r.IntN(len(bytesOf))]
		}
		if got, want := units.CodePointsInString(string(raw)), codePoints(string(raw)); got != want {
			t.Fatalf("%x: %d, want %d", raw, got, want)
		}
	}
}
