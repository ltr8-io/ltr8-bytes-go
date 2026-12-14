package octets

import (
	"math"
	"strings"
	"testing"
)

// The number of octets is worked out from a text's size alone: the length and, at most, the bytes
// that end it. No clock is read. A text that has the same length and the same end has the same
// count, whatever else it holds, and the options are judged from it before any character is.
func TestTheCountReadsTheEndOfTheTextAlone(t *testing.T) {
	for _, encoding := range Encodings() {
		s := encoding.spec()
		for _, n := range []int{0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 100, 1 << 16, 1<<20 + 3} {
			for _, tail := range []string{"", "=", "==", "===", "=======", "A=", "A==", "A=A=", "\u00e9=="} {
				if len(tail) > n {
					continue
				}
				// The count of the same size and end, by heads that differ in every way.
				heads := []string{
					strings.Repeat("A", n-len(tail)), strings.Repeat("\u00e9", (n-len(tail))/2) + strings.Repeat("-", (n-len(tail))%2),
					strings.Repeat("\x00", n-len(tail)),
				}
				want := s.count(heads[0] + tail)
				for _, head := range heads {
					if got := s.count(head + tail); got != want {
						t.Errorf("%d: a text of %d bytes ending %q counts %d and %d", encoding, n, tail, want, got)
					}
				}
			}
		}
	}
}

// The judgement by the options is given a text's length and its last six bytes at most, and the
// count is the same as of the text itself: nothing else of the text can change it. A sum or a scan
// of the bytes before the end would need the bytes, which the inner function is not given.
func TestTheCountIsOfTheLengthAndTheLastSixBytes(t *testing.T) {
	for _, encoding := range Encodings() {
		s := encoding.spec()
		for _, n := range []int{0, 1, 5, 6, 7, 8, 9, 100, 1<<20 + 5} {
			for _, end := range []string{"", "A", "=", "A=", "==", "A==", "=A=", "=======", "AAAAAA", "A\x80==", "\xff\xff=="} {
				if len(end) > n {
					continue
				}
				tail := end[max(0, len(end)-6):]
				text := strings.Repeat("\x80", n-len(end)) + end
				if got, want := s.count(text), s.countOf(n, tail); got != want {
					t.Errorf("%d: a text of %d bytes ending %q counts %d, and by its length and end %d",
						encoding, n, end, got, want)
				}
			}
		}
	}
}

// The count, by the contract's words, for the sizes of the four encodings and the padding each
// takes off. A text that is no encoding's has a count as well.
func TestTheCountOfEachSizeAndPadding(t *testing.T) {
	for _, tc := range []struct {
		encoding Encoding
		text     string
		want     int
	}{
		{Base64, "", 0}, {Base64, "TWFu", 3}, {Base64, "TWE=", 2}, {Base64, "TQ==", 1}, {Base64, "TW$=", 2},
		{Base64, "TQ===", 2}, {Base64, "TQ======", 4}, {Base64, "=", 0}, {Base64, "==", 0}, {Base64, "A", 0},
		{Base64URL, "TQ==", 1}, {Base64URL, "-_-_", 3}, {Base64, "\u00e9AAA", 3},
		{Base32, "MZXW6===", 3}, {Base32, "MY======", 1}, {Base32, "MY=======", 1}, {Base32, "MY=======A", 6},
		{Base32, "========", 1}, {Base32, "=========", 1}, {Base32, "AAAAAAAA", 5}, {Base32, "MZXW6YQ=", 4},
		{Base16, "", 0}, {Base16, "6f", 1}, {Base16, "6f6", 1}, {Base16, "6f=", 1}, {Base16, "=", 0}, {Base16, "6f6f", 2},
	} {
		if got := tc.encoding.spec().count(tc.text); got != tc.want {
			t.Errorf("%d: %q counts %d, want %d", tc.encoding, tc.text, got, tc.want)
		}
	}
}

// characters counts code points of any bytes: a byte from 0x80 to 0xBF continues one. It is held
// to the plain loop over every length of every offset, since it reads eight bytes at a time.
func TestCharactersCountsLikeTheLoop(t *testing.T) {
	plain := func(text string) (n int) {
		for i := range len(text) {
			if text[i] < 0x80 || text[i] > 0xbf {
				n++
			}
		}
		return n
	}
	pieces := []string{"A", "\u00e9", "\u20ac", "\U0001F600", "\x80", "\xbf", "\xc0", "\xff", "\xed\xa0\x80", "="}
	var text string
	for i := range 300 {
		text += pieces[(i*7+i/3)%len(pieces)]
		for from := range min(len(text), 20) {
			if got, want := characters(text[from:]), plain(text[from:]); got != want {
				t.Fatalf("%q: %d, want %d", text[from:], got, want)
			}
		}
	}
	for _, c := range []string{"\x80", "\xbf", "\x7f", "\xc0", "\xff", "\x00"} {
		for n := range 20 {
			if got, want := characters(strings.Repeat(c, n)), plain(strings.Repeat(c, n)); got != want {
				t.Errorf("%q x %d: %d, want %d", c, n, got, want)
			}
		}
	}
}

// The scan passes the texts of whole quanta that are of the encoding, the last of them padded, so
// the line of scan64Quantum that follows the loop is not reached by one.
func TestTheScanPassesTextsOfWholeQuanta(t *testing.T) {
	for _, text := range []string{"AAAA", "AA==", "AAA=", "AAAAAAAA", "AAAAAA=="} {
		if reason, index := Base64.spec().scanText(text); reason != "" {
			t.Errorf("%q: %s at %d", text, reason, index)
		}
	}
}

// The options are judged before the text is scanned, from its size alone. A text of whole quanta
// that the options refuse is not scanned, by a read or by a check of it, whatever the encoding.
func TestNoTextThatTheOptionsRefuseIsScanned(t *testing.T) {
	scanned = func() { t.Error("a text that the options refuse was scanned") }
	t.Cleanup(func() { scanned = nil })
	l := limits{min: 0, max: 8, length: -1}
	for _, encoding := range Encodings() {
		s := encoding.spec()
		// Of 16 octets at least, which a maximum of 8 refuses, and of no fault and of one.
		text := strings.Repeat("A", 16*s.quantum)
		for _, text := range []string{text, "$" + text[1:], text[:len(text)-1] + "$"} {
			if _, err := s.read(text, l); err == nil {
				t.Errorf("%d: a read of %d bytes is not refused", encoding, len(text))
			}
			if s.valid(text, l) {
				t.Errorf("%d: %d bytes are valid", encoding, len(text))
			}
		}
	}
	// The hook is called, so that this test can fail: a text that is judged is scanned.
	called := false
	scanned = func() { called = true }
	Base64.spec().read("AAAA", l)
	if !called {
		t.Error("the hook of the scan is never called")
	}
}

// The count of a text of the greatest size that a 32-bit int holds is the same on every machine.
// A count made in 32 bits wraps, and the figures are those of 64.
func TestTheCountOfTheGreatestSize(t *testing.T) {
	want := map[Encoding]int{Base64: 1610612735, Base64URL: 1610612735, Base32: 1342177279, Base16: 1073741823}
	for encoding, count := range want {
		if got := encoding.spec().countOf(math.MaxInt32, ""); got != count {
			t.Errorf("%v: %d, want %d", encoding, got, count)
		}
	}
}
