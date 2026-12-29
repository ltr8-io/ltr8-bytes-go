package octets

import (
	"math"
	"strings"
	"testing"

	units "ltr8.io/unicode-units"
)

// exact answers the number of octets that text stands for, counted in code points by the options: a
// maximum of 0 refuses every text with a number above 0, and states it. A text that holds no octet
// is not refused, and answers 0.
func exact(s *spec, text string) int {
	count, _, constraint := judgeText(s, text, limits{0, 0, -1})
	if constraint == "" {
		return 0
	}
	return count
}

// The count, by the contract's words, for the sizes of the four encodings and the padding each
// takes off, in code points: a character beyond ASCII is one, whatever its bytes. A text that is no
// encoding's has a count as well.
func TestTheCountOfEachSizeAndPadding(t *testing.T) {
	for _, tc := range []struct {
		encoding Encoding
		text     string
		want     int
	}{
		{Base64, "", 0}, {Base64, "TWFu", 3}, {Base64, "TWE=", 2}, {Base64, "TQ==", 1}, {Base64, "TW$=", 2},
		{Base64, "TQ===", 2}, {Base64, "TQ======", 4}, {Base64, "=", 0}, {Base64, "==", 0}, {Base64, "A", 0},
		{Base64URL, "TQ==", 1}, {Base64URL, "-_-_", 3}, {Base64, "\u00e9AAA", 3},
		{Base64, "\U0001F600AAA", 3}, {Base64, "\u20acAAA", 3}, {Base64, "\u00e9\u00e9\u00e9\u00e9", 3},
		{Base32, "MZXW6===", 3}, {Base32, "MY======", 1}, {Base32, "MY=======", 1}, {Base32, "MY=======A", 6},
		{Base32, "========", 1}, {Base32, "=========", 1}, {Base32, "AAAAAAAA", 5}, {Base32, "MZXW6YQ=", 4},
		{Base16, "", 0}, {Base16, "6f", 1}, {Base16, "6f6", 1}, {Base16, "6f=", 1}, {Base16, "=", 0}, {Base16, "6f6f", 2},
		{Base16, "\u00e96f", 1}, {Base16, "\U0001F600\U0001F600", 1},
		// Each maximal subpart of an ill-formed sequence is one: E2 82 is one, ED A0 80 three.
		{Base16, "\xe2\x82\xe2\x82", 1}, {Base16, "\xed\xa0\x80", 1}, {Base16, "\xbf", 0}, {Base16, "4d\xed\xa0\x80", 2},
		{Base16, "\xff\xff\xff\xff", 2}, {Base16, "\xf0\x9f\x98", 0},
	} {
		if got := exact(tc.encoding.spec(), tc.text); got != tc.want {
			t.Errorf("%d: %q counts %d, want %d", tc.encoding, tc.text, got, tc.want)
		}
	}
}

// A text that the limits admit at both ends of what its bytes can hold is not read, and one that
// they do not is counted. The verdict is the same as of the exact count, for every limit and every
// text of the sizes about the limit, however its bytes are made.
func TestJudgeTextAnswersWhatTheExactCountDoes(t *testing.T) {
	pieces := []string{"A", "\u00e9", "\u20ac", "\U0001F600", "\x80", "\xe2\x82", "=", "\xed\xa0\x80"}
	var texts []string
	for i := range 400 {
		var text string
		for j := range i % 37 {
			text += pieces[(i*7+j*j+j/3)%len(pieces)]
		}
		texts = append(texts, text+strings.Repeat("=", i%9))
	}
	all := []limits{
		defaultLimits, {0, 3, -1}, {2, 3, -1}, {1, 9, 4}, {0, math.MaxInt, 5}, {3, math.MaxInt, 3},
		{0, 0, 0}, {0, 1, -1}, {4, 12, -1}, {0, math.MaxInt, 0},
	}
	for _, encoding := range Encodings() {
		s := encoding.spec()
		for _, l := range all {
			for _, text := range texts {
				characters := units.CodePointsInString(text)
				pad := padding(s, text)
				want := s.octetsOf(characters, pad)
				count, counted, constraint := judgeText(s, text, l)
				if counted != -1 && counted != characters {
					t.Fatalf("%d, %v, %q: counts %d code points, want %d", encoding, l, text, counted, characters)
				}
				// The refusal takes the code points that judgeText counted and counts none again.
				r1, i1, n1 := refusal(s, text, counted, false)
				r2, i2, n2 := refusal(s, text, -1, false)
				if r1 != r2 || i1 != i2 || n1 != n2 || r1 == ReasonLength && n1 != characters {
					t.Fatalf("%d, %q: %s %d %d from the count, %s %d %d without",
						encoding, text, r1, i1, n1, r2, i2, n2)
				}
				if constraint != l.judge(want) {
					t.Fatalf("%d, %v, %q: %q, want %q", encoding, l, text, constraint, l.judge(want))
				}
				if constraint != "" && count != want {
					t.Fatalf("%d, %v, %q: counts %d, want %d", encoding, l, text, count, want)
				}
			}
		}
	}
}

// The scan passes the texts of whole quanta that are of the encoding, the last of them padded, so
// the line of scan64Quantum that follows the loop is not reached by one.
func TestTheScanPassesTextsOfWholeQuanta(t *testing.T) {
	for _, text := range []string{"AAAA", "AA==", "AAA=", "AAAAAAAA", "AAAAAA=="} {
		if reason, index := scanText(Base64.spec(), text); reason != "" {
			t.Errorf("%q: %s at %d", text, reason, index)
		}
	}
}

// The count of a text of the greatest size that a 32-bit int holds is the same on every machine.
// A count made in 32 bits wraps, and the figures are those of 64.
func TestTheCountOfTheGreatestSize(t *testing.T) {
	want := map[Encoding]int{Base64: 1610612735, Base64URL: 1610612735, Base32: 1342177279, Base16: 1073741823}
	for encoding, count := range want {
		if got := encoding.spec().octetsOf(math.MaxInt32, 0); got != count {
			t.Errorf("%v: %d, want %d", encoding, got, count)
		}
	}
}

// defaultLimits are the limits of a format of no option.
var defaultLimits = limits{0, defaultMaxLength, -1}
