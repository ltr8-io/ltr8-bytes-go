package octets_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	octets "ltr8.io/bytes"
)

// keys are texts that carry a key, as a token does, in the alphabet of each encoding.
var keys = map[octets.Encoding]string{
	octets.Base64:    "c2VjcmV0S2V5MTIzNDU2",
	octets.Base64URL: "c2VjcmV0LV9LZXk-Pz8_",
	octets.Base32:    "ONSWG4TFOQWWK6ZRGI2TK===",
	octets.Base16:    "7365637265744b6579313233",
}

// A refusal holds nothing of the text: its message, however it is shown, states the reason, an
// index and a count. Texts are made of a key and one fault, of every reason, in every encoding, and
// with bytes that are no UTF-8, and each is read plain and by a parser of each option. No run of
// three bytes of the text is in what the error shows, and no error has a cause.
func TestARefusalHoldsNothingOfTheText(t *testing.T) {
	faults := []string{"$", "é", "\U0001F600", "\xff", "\xe2\x82", "\xed\xa0\x80", "\n", "=", "A="}
	var refusals, constraints int
	for _, encoding := range octets.Encodings() {
		key := keys[encoding]
		texts := []string{key + "A", key[:len(key)-1], key + "=", key + "=A", key[:16] + "AAAAAA==", key[:len(key)-4] + "AA==" + key}
		for _, fault := range faults {
			texts = append(texts, key[:3]+fault+key[4:], key+fault+key, key[:3]+fault+key[3:])
		}
		one, many, wide := int64(1), int64(1000), int64(100000)
		parsers := map[string]octets.Options{
			"Length":    {Length: &one},
			"MinLength": {MinLength: &many},
			"MaxLength": {MaxLength: &one},
			"Wide":      {MinLength: &one, MaxLength: &wide},
		}
		for _, text := range texts {
			errs := []error{}
			_, err := standard(encoding).Parse(text)
			errs = append(errs, err)
			for _, options := range parsers {
				parser, perr := newFormat(encoding, options)
				if perr != nil {
					t.Fatal(perr)
				}
				_, err := parser.Parse(text)
				errs = append(errs, err)
			}
			for _, err := range errs {
				if err == nil {
					continue
				}
				switch err.(type) {
				case *octets.SyntaxError:
					refusals++
				case *octets.ConstraintError:
					constraints++
				default:
					t.Fatalf("%q: %T is no refusal of the library", text, err)
				}
				if errors.Unwrap(err) != nil {
					t.Errorf("%q: the refusal has a cause, %v", text, errors.Unwrap(err))
				}
				// What an error shows is a function of its fields alone, so nothing else is held.
				switch e := err.(type) {
				case *octets.SyntaxError:
					want := (&octets.SyntaxError{Reason: e.Reason, Index: e.Index}).Error()
					if e.Reason == octets.ReasonLength {
						want = fmt.Sprintf("octets: the text's length, %d code points, is not a whole number of quanta",
							codePoints(text))
					}
					if e.Error() != want {
						t.Errorf("%q: %q, want %q", text, e.Error(), want)
					}
				case *octets.ConstraintError:
					if want := (&octets.ConstraintError{Constraint: e.Constraint, Count: e.Count, Bound: e.Bound}).Error(); e.Error() != want {
						t.Errorf("%q: %q, want %q", text, e.Error(), want)
					}
				}
				shown := []string{err.Error(), fmt.Sprintf("%v", err), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err), fmt.Sprintf("%v", *asValue(err))}
				for _, one := range shown {
					// A single character of a fault is held no more than a run of three.
					for _, fault := range []string{"$", "\u00e9", "\U0001F600", "\xff", "\n", "\xe2\x82", "\xed\xa0\x80", "="} {
						if strings.Contains(text, fault) && strings.Contains(one, fault) {
							t.Errorf("%q: %q holds %q", text, one, fault)
						}
					}
					for at := 0; at+3 <= len(text); at++ {
						if run := text[at : at+3]; strings.Contains(one, run) {
							t.Errorf("%q: %q holds %q", text, one, run)
						}
					}
				}
			}
		}
	}
	if refusals < 200 || constraints < 100 {
		t.Errorf("only %d syntax refusals and %d constraint refusals were made", refusals, constraints)
	}
}

// asValue answers the refusal the pointer points to, so that a struct is shown field by field.
func asValue(err error) *any {
	var shown any
	switch e := err.(type) {
	case *octets.SyntaxError:
		shown = *e
	case *octets.ConstraintError:
		shown = *e
	}
	return &shown
}

// A limit counts the code points of the text, whatever their octets: at a limit, one under and one
// over, for a character of each width of UTF-8 and for the maximal subparts of ill-formed octets,
// which are one each. The text is of base16, whose quantum is 2 and whose count is 4 bits a
// character, so that 2m characters hold m octets and 2m+2 hold m+1.
func TestALimitCountsCodePointsAndNotBytes(t *testing.T) {
	for _, character := range []struct{ name, one string }{
		{"1 octet", "A"}, {"2 octets", "é"}, {"3 octets", "€"}, {"4 octets", "\U0001F600"},
		{"a lone byte", "\xff"}, {"a cut sequence", "\xe2\x82"}, {"a cut sequence of four", "\xf0\x9f\x98"},
	} {
		for _, m := range []int{0, 1, 3, 100} {
			parser, err := newFormat(octets.Base16, octets.Options{MaxLength: new(int64(m))})
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				characters int
				constraint bool
			}{{2*m + 1, false}, {2 * m, false}, {2*m + 2, true}, {2*m + 3, true}} {
				text := strings.Repeat(character.one, tc.characters)
				_, err := parser.Parse(text)
				refused, ok := err.(*octets.ConstraintError)
				if ok != tc.constraint {
					t.Errorf("%s x %d, MaxLength %d: %v", character.name, tc.characters, m, err)
				}
				if ok && (refused.Constraint != octets.ConstraintMaxLength || refused.Count != int64(tc.characters*4/8)) {
					t.Errorf("%s x %d, MaxLength %d: %v, counts %d", character.name, tc.characters, m, refused, refused.Count)
				}
				if tc.constraint && parser.Valid(text) {
					t.Errorf("%s x %d: valid", character.name, tc.characters)
				}
			}
		}
	}
	// A minimum and an exact number, the same.
	two := int64(2)
	for _, character := range []string{"é", "\U0001F600", "\xe2\x82"} {
		parser, _ := newFormat(octets.Base16, octets.Options{Length: &two})
		for characters, constraint := range map[int]bool{3: true, 4: false, 5: false, 7: true, 8: true} {
			_, err := parser.Parse(strings.Repeat(character, characters))
			if _, ok := err.(*octets.ConstraintError); ok != constraint {
				t.Errorf("%q x %d, Length 2: %v", character, characters, err)
			}
		}
	}
}

var quanta = map[octets.Encoding]int{octets.Base64: 4, octets.Base64URL: 4, octets.Base32: 8, octets.Base16: 2}

// A refusal for the length states the text's length in code points, each ill-formed subpart of
// UTF-8 one, and only that: the count is of the text and the text is not in the message. A refusal
// of another reason states an index, and no length.
func TestALengthRefusalStatesItsLengthInCodePoints(t *testing.T) {
	for _, character := range []string{"A", "é", "€", "\U0001F600", "\xff", "\xe2\x82", "\xf0\x9f\x98"} {
		for _, encoding := range octets.Encodings() {
			quantum := quanta[encoding]
			for _, characters := range []int{1, quantum - 1, quantum + 1, 3*quantum + 1, 1000*quantum + quantum - 1} {
				text := strings.Repeat(character, characters)
				_, err := standard(encoding).Parse(text)
				refused, ok := err.(*octets.SyntaxError)
				if !ok || refused.Reason != octets.ReasonLength || refused.Index != -1 {
					t.Fatalf("%q x %d: %v", character, characters, err)
				}
				want := fmt.Sprintf("octets: the text's length, %d code points, is not a whole number of quanta", characters)
				if err.Error() != want {
					t.Errorf("%q x %d: %q, want %q", character, characters, err.Error(), want)
				}
				// The same refusal from a parser whose limits count the text first.
				parser, perr := newFormat(encoding, octets.Options{MaxLength: new(int64(1 << 27))})
				if perr != nil {
					t.Fatal(perr)
				}
				if _, err := parser.Parse(text); err == nil || err.Error() != want {
					t.Errorf("%q x %d, a parser: %v", character, characters, err)
				}
			}
		}
	}
	// A text of whole bytes but too few characters is a length too, and one of whole characters
	// that is not of the alphabet is a character.
	for text, want := range map[string]string{
		"\u00e9AA":                  "octets: the text's length, 3 code points, is not a whole number of quanta",
		"A\u00e9\u00e9\u00e9\u00e9": "octets: the text's length, 5 code points, is not a whole number of quanta",
		"AA\u00e9\u00e9":            "octets: no character of the alphabet at index 2",
	} {
		if _, err := octets.Standard.Parse(text); err == nil || err.Error() != want {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}
