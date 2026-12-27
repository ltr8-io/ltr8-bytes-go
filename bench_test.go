package octets_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	octets "ltr8.io/bytes"
)

// The sizes are the default, the upper bound and a small one, in octets. The time of a read is
// measured and never asserted: no test reads a clock. "go test -bench ." runs them.
var benchSizes = []struct {
	name string
	n    int
}{{"1KiB", 1 << 10}, {"16MiB", defMax}, {"128MiB", topMax}}

func parserFor(b *testing.B, encoding octets.Encoding, n int) *octets.Format {
	b.Helper()
	parser, err := newFormat(encoding, octets.Options{MaxLength: new(int64(max(n, 1)))})
	if err != nil {
		b.Fatal(err)
	}
	return parser
}

// BenchmarkParse reads a text of the greatest number of octets that each option admits. The rate
// is of the text's bytes.
func BenchmarkParse(b *testing.B) {
	for _, encoding := range octets.Encodings() {
		for _, size := range benchSizes {
			b.Run(fmt.Sprintf("%d/%s", encoding, size.name), func(b *testing.B) {
				raw := make([]byte, size.n)
				for i := range raw {
					raw[i] = byte(i * 31)
				}
				text := textOf(encoding, raw)
				parser := parserFor(b, encoding, size.n)
				b.SetBytes(int64(len(text)))
				b.ReportAllocs()
				for b.Loop() {
					if _, err := parser.Parse(text); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// BenchmarkValid asks whether, which makes no octets.
func BenchmarkValid(b *testing.B) {
	for _, encoding := range octets.Encodings() {
		for _, size := range benchSizes {
			b.Run(fmt.Sprintf("%d/%s", encoding, size.name), func(b *testing.B) {
				text := textOfZeros(encoding, size.n)
				parser := parserFor(b, encoding, size.n)
				b.SetBytes(int64(len(text)))
				b.ReportAllocs()
				for b.Loop() {
					if !parser.Valid(text) {
						b.Fatal("not valid")
					}
				}
			})
		}
	}
}

// BenchmarkAppend writes the octets, of a format whose MaxLength is their number, into a
// destination that has room, so that the write is timed and no allocation.
func BenchmarkAppend(b *testing.B) {
	for _, encoding := range octets.Encodings() {
		for _, size := range benchSizes {
			b.Run(fmt.Sprintf("%d/%s", encoding, size.name), func(b *testing.B) {
				raw := make([]byte, size.n)
				format := parserFor(b, encoding, size.n)
				dst := make([]byte, 0, 2*size.n+8)
				b.SetBytes(int64(size.n))
				b.ReportAllocs()
				for b.Loop() {
					if _, err := format.Append(dst, raw); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// BenchmarkParseInto reads a text into a destination that has room, which allocates nothing.
func BenchmarkParseInto(b *testing.B) {
	for _, encoding := range octets.Encodings() {
		for _, size := range benchSizes {
			b.Run(fmt.Sprintf("%d/%s", encoding, size.name), func(b *testing.B) {
				text := textOfZeros(encoding, size.n)
				format := parserFor(b, encoding, size.n)
				dst := make([]byte, size.n)
				b.SetBytes(int64(len(text)))
				b.ReportAllocs()
				for b.Loop() {
					if _, err := format.ParseInto(dst, text); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// BenchmarkRefused reads a text that is refused, of the sizes where it costs most. The rate is of
// the text's bytes, so a refusal that does not read the text shows a rate beyond memory's. The
// texts are of fewer octets than the parser's MaxLength, so that a limit refuses none of them
// but the first.
func BenchmarkRefused(b *testing.B) {
	for _, size := range benchSizes[1:] {
		m := size.n - 16 - (size.n-16)%3 // Octets that make whole quanta, and leave room for more.
		whole := textOfZeros(octets.Base64, m)
		// Base32's quanta are 5 octets and 8 characters, so its text is made of its own.
		m32 := m - m%5
		whole32 := textOfZeros(octets.Base32, m32)
		parser := parserFor(b, octets.Base64, size.n)
		base32 := parserFor(b, octets.Base32, size.n)
		base16 := parserFor(b, octets.Base16, size.n)
		n, n32 := len(whole), len(whole32)
		for _, tc := range []struct {
			name   string
			parser *octets.Format
			text   string
			reason octets.Reason // "" for a refusal by the options.
			index  int
		}{
			{"over the limit", parserFor(b, octets.Base64, m-1), whole, "", 0},
			{"base32 over the limit", parserFor(b, octets.Base32, m32-1), whole32, "", 0},
			{"base16 over the limit", parserFor(b, octets.Base16, m-1), strings.Repeat("0", 2*m), "", 0},
			{"a character at the start", parser, "$" + whole[1:], octets.ReasonCharacter, 0},
			{"a character at the end", parser, whole[:n-1] + "$", octets.ReasonCharacter, n - 1},
			{"a length that is not whole", parser, whole + "A", octets.ReasonLength, -1},
			{"a length that is not whole, beyond ASCII", parser, whole + "\u00e9", octets.ReasonLength, -1},
			{"a character beyond ASCII, of whole characters", parser, "\u00e9AAA" + whole[4:], octets.ReasonCharacter, 0},
			{"padding inside the last quantum", parser, whole[:n-4] + "A=AA", octets.ReasonPadding, n - 3},
			{"a character after the padding", parser, whole + "AA==A" + "AAA", octets.ReasonTrailing, n + 4},
			{"base32 of nothing but padding", base32, strings.Repeat("=", n32), octets.ReasonPadding, 0},
			{"base32 of one pad too many", base32, whole32[:n32-8] + "A=======", octets.ReasonPadding, n32 - 7},
			{"base32 with a character at the end", base32, whole32[:n32-1] + "$", octets.ReasonCharacter, n32 - 1},
			{"base16 with a character at the end", base16, strings.Repeat("0", 2*m) + "g0", octets.ReasonCharacter, 2 * m},
		} {
			// The refusal is the one that the row names, so that no row times another.
			_, err := tc.parser.Parse(tc.text)
			var syntax *octets.SyntaxError
			switch {
			case tc.reason == "":
				if _, ok := errors.AsType[*octets.ConstraintError](err); !ok {
					b.Fatalf("%s: %v, want a refusal by the options", tc.name, err)
				}
			case !errors.As(err, &syntax) || syntax.Reason != tc.reason || syntax.Index != tc.index:
				b.Fatalf("%s: %v, want %s at %d", tc.name, err, tc.reason, tc.index)
			}
			b.Run(size.name+"/"+tc.name, func(b *testing.B) {
				b.SetBytes(int64(len(tc.text)))
				b.ReportAllocs()
				for b.Loop() {
					if _, err := tc.parser.Parse(tc.text); err == nil {
						b.Fatal("read")
					}
				}
			})
		}
	}
}

// BenchmarkTheCountOfARefusal reads texts of 179 MB, the length of base64's greatest, that
// Standard refuses for its MaxLength: the refusal states the octets the text holds, so it counts
// the text's code points whole, at a cost that turns on what the text is made of. The rate is of
// the text's bytes.
func BenchmarkTheCountOfARefusal(b *testing.B) {
	n := len(textOfZeros(octets.Base64, topMax))
	mixed := "\u00e9\u20ac\U0001F600" // Characters of two, three and four octets.
	for _, tc := range []struct {
		name string
		text string
	}{
		{"ASCII", strings.Repeat("A", n)},
		{"characters of two to four octets", strings.Repeat(mixed, n/len(mixed))},
		{"ill-formed octets", strings.Repeat("\xff", n)},
	} {
		_, err := octets.Standard.Parse(tc.text)
		if refused, ok := errors.AsType[*octets.ConstraintError](err); !ok ||
			refused.Constraint != octets.ConstraintMaxLength {
			b.Fatalf("%s: %v, want a refusal for the MaxLength", tc.name, err)
		}
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(int64(len(tc.text)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := octets.Standard.Parse(tc.text); err == nil {
					b.Fatal("read")
				}
			}
		})
	}
}
