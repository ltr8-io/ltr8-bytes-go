package octets_test

import (
	"bytes"
	"testing"

	octets "ltr8.io/bytes"
)

// FuzzParse asks every read of any bytes, under options made of the bytes of the fuzzer too, and
// holds the answers to the second reading of the form and to each other.
func FuzzParse(f *testing.F) {
	for _, text := range []string{
		"", "Zg==", "Zm9vYmFy", "Zm9vYg=", "TW=u", "TWFu====", "AA==AAAA", "MZXW6YTBOI======", "MY=====",
		"mzxw6===", "666F6f", "6g", "Zm9v\n\n\n\n", "QTpU\x80", "\xed\xa0\x80", "AAA\xf0\x9f\x98", "=", "====",
		"========", "AAAAAAA=A", "TW$=", "TQ", "TQ=", "TWE", "TQ=A", "TWE==",
	} {
		for encoding := range byte(4) {
			f.Add(text, encoding, uint16(0), uint16(0), uint16(0), byte(0))
			f.Add(text, encoding, uint16(1), uint16(8), uint16(2), byte(7))
			f.Add(text, encoding, uint16(0), uint16(0), uint16(0), byte(8))
		}
	}
	f.Fuzz(func(t *testing.T, text string, which byte, min, max, length uint16, set byte) {
		encoding := octets.Encodings()[which%4]
		if err := compare(encoding, text); err != nil {
			t.Fatalf("%d, %q: %v", encoding, text, err)
		}
		options := octets.Options{}
		if set&1 != 0 {
			options.MinLength = new(int64(min))
		}
		if set&2 != 0 {
			options.MaxLength = new(int64(max))
		}
		if set&4 != 0 {
			options.Length = new(int64(length))
		}
		plainFormat := standard(encoding)
		if set&8 != 0 && (encoding == octets.Base64 || encoding == octets.Base64URL) {
			options.AllowMissingPadding = true
			plainFormat, _ = newFormat(encoding, octets.Options{AllowMissingPadding: true})
			if err := compareMissing(plainFormat, text); err != nil {
				t.Fatalf("%d, %q, AllowMissingPadding: %v", encoding, text, err)
			}
		}
		parser, err := newFormat(encoding, options)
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
			if !ok || string(refused.Constraint) != want || refused.Count != int64(count) || parser.Valid(text) {
				t.Fatalf("%q %s: %v, want %s of %d", text, describe(options), err, want, count)
			}
			return
		}
		plain, plainErr := plainFormat.Parse(text)
		if (err == nil) != (plainErr == nil) || !bytes.Equal(got, plain) || parser.Valid(text) != (err == nil) {
			t.Fatalf("%q %s: %v, and without options %v", text, describe(options), err, plainErr)
		}
		if err == nil {
			if constraint, ok := violation(parser, got); ok {
				t.Fatalf("%q %s: the octets read break %s", text, describe(options), constraint)
			}
			if back := textOf(encoding, got); encoding == octets.Base16 && !bytes.EqualFold([]byte(back), []byte(text)) {
				t.Fatalf("%q reads %x, which is written %q", text, got, back)
			}
			if again, err := parser.Parse(textOf(encoding, got)); err != nil || !bytes.Equal(again, got) {
				t.Fatalf("%q: the written text reads back as %x, %v", text, again, err)
			}
		}
	})
}
