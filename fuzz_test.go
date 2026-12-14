package octets_test

import (
	"bytes"
	"testing"

	octets "github.com/ltr8-io/ltr8-bytes-go"
)

// FuzzParse asks every read of any bytes, under options made of the bytes of the fuzzer too, and
// holds the answers to the second reading of the form and to each other.
func FuzzParse(f *testing.F) {
	for _, text := range []string{
		"", "Zg==", "Zm9vYmFy", "Zm9vYg=", "TW=u", "TWFu====", "AA==AAAA", "MZXW6YTBOI======", "MY=====",
		"mzxw6===", "666F6f", "6g", "Zm9v\n\n\n\n", "QTpU\x80", "\xed\xa0\x80", "AAA\xf0\x9f\x98", "=", "====",
		"========", "AAAAAAA=A", "TW$=",
	} {
		for encoding := range byte(4) {
			f.Add(text, encoding, uint16(0), uint16(0), uint16(0), byte(0))
			f.Add(text, encoding, uint16(1), uint16(8), uint16(2), byte(7))
		}
	}
	f.Fuzz(func(t *testing.T, text string, which byte, min, max, length uint16, set byte) {
		encoding := octets.Encodings()[which%4]
		if err := compare(encoding, text); err != nil {
			t.Fatalf("%d, %q: %v", encoding, text, err)
		}
		options := octets.ParserOptions{}
		if set&1 != 0 {
			options.MinLength = new(int(min))
		}
		if set&2 != 0 {
			options.MaxLength = new(int(max))
		}
		if set&4 != 0 {
			options.Length = new(int(length))
		}
		parser, err := octets.NewParser(encoding, options)
		if (err == nil) != secondOptionsMake(options) {
			t.Fatalf("%s: %v", describe(options), err)
		}
		if err != nil {
			return
		}
		got, err := parser.Parse(text)
		count := secondCount(encoding, text)
		if want := secondJudge(options, count); want != "" {
			refused, ok := err.(*octets.ConstraintError)
			if !ok || string(refused.Constraint) != want || refused.Count != count || parser.Valid(text) {
				t.Fatalf("%q %s: %v, want %s of %d", text, describe(options), err, want, count)
			}
			return
		}
		plain, plainErr := encoding.Parse(text)
		if (err == nil) != (plainErr == nil) || !bytes.Equal(got, plain) || parser.Valid(text) != (err == nil) {
			t.Fatalf("%q %s: %v, and without options %v", text, describe(options), err, plainErr)
		}
		if err == nil {
			if constraint, ok := parser.Violation(got); ok {
				t.Fatalf("%q %s: the octets read break %s", text, describe(options), constraint)
			}
			if back := encoding.Text(got); encoding == octets.Base16 && !bytes.EqualFold([]byte(back), []byte(text)) {
				t.Fatalf("%q reads %x, which is written %q", text, got, back)
			}
			if again, err := encoding.Parse(encoding.Text(got)); err != nil || !bytes.Equal(again, got) {
				t.Fatalf("%q: the written text reads back as %x, %v", text, again, err)
			}
		}
	})
}
