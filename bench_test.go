package octets_test

import (
	"fmt"
	"strings"
	"testing"

	octets "github.com/ltr8-io/ltr8-bytes-go"
)

// The sizes are the default, the upper bound and a small one, in octets. The time of a read is
// measured and never asserted: no test reads a clock. "go test -bench ." runs them.
var benchSizes = []struct {
	name string
	n    int
}{{"1KiB", 1 << 10}, {"16MiB", defMax}, {"128MiB", topMax}}

func parserFor(b *testing.B, encoding octets.Encoding, n int) octets.Parser {
	b.Helper()
	parser, err := octets.NewParser(encoding, octets.ParserOptions{MaxLength: new(max(n, 1))})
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
				text := encoding.Text(raw)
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

// BenchmarkText writes the octets, which is not limited.
func BenchmarkText(b *testing.B) {
	for _, encoding := range octets.Encodings() {
		for _, size := range benchSizes {
			b.Run(fmt.Sprintf("%d/%s", encoding, size.name), func(b *testing.B) {
				raw := make([]byte, size.n)
				b.SetBytes(int64(size.n))
				b.ReportAllocs()
				for b.Loop() {
					_ = encoding.Text(raw)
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
		parser := parserFor(b, octets.Base64, size.n)
		base32 := parserFor(b, octets.Base32, size.n)
		base16 := parserFor(b, octets.Base16, size.n)
		for _, tc := range []struct {
			name   string
			parser octets.Parser
			text   string
		}{
			{"over the limit", parserFor(b, octets.Base64, m-1), whole},
			{"a character at the start", parser, "$" + whole[1:]},
			{"a character at the end", parser, whole[:len(whole)-1] + "$"},
			{"a length that is not whole", parser, whole + "A"},
			{"a length that is not whole, beyond ASCII", parser, whole + "\U000000e9"},
			{"a character beyond ASCII, of whole characters", parser, "\U000000e9" + whole[2:]},
			{"padding inside the last quantum", parser, whole[:len(whole)-4] + "A=AA"},
			{"a character after the padding", parser, whole + "AA==A" + "AAA"},
			{"base32 of nothing but padding", base32, strings.Repeat("=", len(whole))},
			{"base32 of one pad too many", base32, strings.Repeat("A", len(whole)-8) + "A======="},
			{"base32 with a character at the end", base32, strings.Repeat("A", len(whole)-8) + "AAAAAAA$"},
			{"base16 with a character at the end", base16, strings.Repeat("0", 2*m) + "g0"},
		} {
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
