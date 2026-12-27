package octets

import units "ltr8.io/unicode-units"

// A text is what a read judges: a string, or the octets of a read of a []byte, which are judged
// where they are and never copied to a string to be judged.
type text interface{ string | []byte }

// codePoints counts a text as its length is judged, each maximal subpart of ill-formed UTF-8 one.
func codePoints[T text](t T) int {
	if s, ok := any(t).(string); ok {
		return units.CodePointsInString(s)
	}
	return units.CodePoints(any(t).([]byte))
}

// stringOf answers a text as a string: a string as it is, and the octets copied once.
func stringOf[T text](t T) string {
	if s, ok := any(t).(string); ok {
		return s
	}
	return string(any(t).([]byte))
}

// A spec is what the reads need of one encoding.
type spec struct {
	quantum int  // The characters in a quantum.
	bits    uint // The bits in a character.
	maxPad  int  // The most "=" that end a text, which the size of a text counts less.
	table   [256]byte
}

const none = 0xff // The table's value for a byte that is no character of the alphabet.

var specs = [...]spec{
	Base64:    makeSpec(4, 6, 2, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
	Base64URL: makeSpec(4, 6, 2, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"),
	Base32:    makeSpec(8, 5, 6, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"),
	Base16:    makeSpec(2, 4, 0, "0123456789ABCDEF"),
}

func makeSpec(quantum int, width uint, maxPad int, alphabet string) spec {
	s := spec{quantum: quantum, bits: width, maxPad: maxPad}
	for i := range s.table {
		s.table[i] = none
	}
	for i := range len(alphabet) {
		s.table[alphabet[i]] = byte(i)
	}
	if width == 4 {
		s.table['a'], s.table['b'], s.table['c'] = 10, 11, 12
		s.table['d'], s.table['e'], s.table['f'] = 13, 14, 15
	}
	return s
}

// padding answers how many "=" end text, up to the most that the encoding's padding may be. It
// reads those bytes alone: "=" is ASCII, so each is a code point of its own.
func padding[T text](s *spec, text T) int {
	pad := 0
	for pad < s.maxPad && pad < len(text) && text[len(text)-1-pad] == '=' {
		pad++
	}
	return pad
}

// octetsOf answers the octets that characters code points stand for, pad of them "=" that end the
// text: the rest at the bits of a character, whole octets. A text that is of no encoding has a
// number too, which is the one that the options judge it by. A last quantum short of its padding,
// which AllowMissingPadding reads, has the same number as the quantum padded.
func (s *spec) octetsOf(characters, pad int) int {
	return int(uint64(characters-pad) * uint64(s.bits) / 8)
}

// lengthRefuses says whether a length of n characters refuses a text before any character of it is
// judged. Under AllowMissingPadding, which base64 and base64url alone take, a last quantum may be
// short of its padding, so only a text of 4n + 1 characters is refused, and that only where it
// does not end in "=", since a quantum of one character holds no octet: one that ends in "=" is
// refused by the scan, at that "=". The last byte tells, since a "=" is never a byte of a
// character beyond ASCII.
func lengthRefuses[T text](s *spec, n int, text T, missing bool) bool {
	return n%s.quantum != 0 && (!missing || n%4 == 1 && (len(text) == 0 || text[len(text)-1] != '='))
}

// judgeText judges text by the limits, from the number of octets that its code points stand for,
// and answers that number and the code points it was made from, with the constraint it breaks, or
// "". A text of n bytes holds n/4 code points at least and n at most, so where the limits judge
// both ends alike the text is not read: that is every text that they admit, but one near a limit.
// Its code points are then not counted, and are -1. A text that a limit refuses is counted once,
// since the refusal states the number, and one that falls between is counted to settle it.
func judgeText[T text](s *spec, text T, l limits) (count, characters int, constraint Constraint) {
	pad := padding(s, text)
	most := s.octetsOf(len(text), pad)
	least := s.octetsOf(pad+(len(text)-pad+3)/4, pad)
	if first, last := l.judge(least), l.judge(most); first == "" && last == "" {
		return most, -1, ""
	}
	characters = codePoints(text)
	count = s.octetsOf(characters, pad)
	return count, characters, l.judge(count)
}

// scanText finds the first fault of a text, by the encoding's own scan. It is a switch and not a
// function held by the spec, since a call through a field makes the text escape to the heap.
func scanText[T text](s *spec, text T) (Reason, int) {
	switch s.bits {
	case 6:
		return scan64(s, text)
	case 5:
		return scan32(s, text)
	}
	return scan16(s, text)
}

// decodeText writes the octets of a text that scanText passed into dst, which holds exactly their
// number.
func decodeText[T text](s *spec, dst []byte, text T) {
	switch s.bits {
	case 6:
		decode64(s, dst, text)
	case 5:
		decode32(s, dst, text)
	default:
		decode16(s, dst, text)
	}
}

// refusal answers the reason and the index of the text's refusal, or "" for a text of the encoding,
// and for a [ReasonLength] the code points that the text holds, which the message states. The
// length is judged before any character, in code points. A text of whole bytes may be short of
// characters, so a fault that the scan finds is held to the length too. The code points are those
// that judgeText counted, or -1 where it did not: they are counted here, once, where they are
// needed.
func refusal[T text](s *spec, text T, characters int, missing bool) (Reason, int, int) {
	counted := func() int {
		if characters < 0 {
			characters = codePoints(text)
		}
		return characters
	}
	if !lengthRefuses(s, len(text), text, missing) {
		reason, index := scanText(s, text)
		if reason == "" || !lengthRefuses(s, counted(), text, missing) {
			return reason, index, 0
		}
		return ReasonLength, -1, characters
	}
	if lengthRefuses(s, counted(), text, missing) {
		return ReasonLength, -1, characters
	}
	reason, index := scanText(s, text)
	return reason, index, 0
}

// scan64 finds the first fault of a text of base64 or base64url, judged from the left. Its bytes
// before the fault are ASCII, so a quantum is 4 bytes. A text whose length is no whole number of
// quanta reaches it where AllowMissingPadding admits the length, or where a character beyond ASCII
// ends the scan before the last quantum.
func scan64[T text](s *spec, text T) (Reason, int) {
	t := &s.table
	n := len(text)
	for i := 0; i < n; i += 4 {
		// A text may have fewer than 4 bytes left: a character's, or a quantum short of its
		// padding.
		if i+4 <= n {
			q := text[i : i+4]
			if t[q[0]]|t[q[1]]|t[q[2]]|t[q[3]] < 0x80 {
				continue
			}
		}
		return scan64Quantum(s, text, i)
	}
	return "", 0
}

// scan64Quantum judges the quantum at i, which holds a byte that is not a character of the
// alphabet or is the last and short, and the text after it where it is the last.
func scan64Quantum[T text](s *spec, text T, i int) (Reason, int) {
	n := len(text)
	for j := 0; j < 4 && i+j < n; j++ {
		c := text[i+j]
		if c == '=' {
			// A pad follows two or three characters, and after two it is followed by a second, or,
			// short of its padding, ends the text.
			end := i + j + 1
			switch {
			case j < 2:
				return ReasonPadding, i + j
			case j == 2 && end < n && text[end] != '=':
				return ReasonPadding, i + j
			case j == 2 && end < n:
				end++
			}
			if end < n {
				return ReasonTrailing, end
			}
			return "", 0
		}
		if s.table[c] == none {
			return ReasonCharacter, i + j
		}
	}
	return "", 0 // A last quantum of two or three characters, short of its padding.
}

// scan32 finds the first fault of a text of base32: the run of "=" that ends it first, and then
// each character from the left.
func scan32[T text](s *spec, text T) (Reason, int) {
	n := len(text)
	run := 0
	for run < n && text[n-1-run] == '=' {
		run++
	}
	switch run {
	case 0, 1, 3, 4, 6:
	default:
		return ReasonPadding, n - run
	}
	for i := range n - run {
		if s.table[text[i]] == none {
			return ReasonCharacter, i
		}
	}
	return "", 0
}

func scan16[T text](s *spec, text T) (Reason, int) {
	for i := range len(text) {
		if s.table[text[i]] == none {
			return ReasonCharacter, i
		}
	}
	return "", 0
}

// valid reports whether text is read under the limits. A text that the scan accepts is ASCII, and
// its code points are its bytes, so the limits are judged from its size alone and the scan is made
// only for a text that they admit: a text that a limit refuses, or whose size the length refuses,
// is refused unread.
func valid[T text](s *spec, text T, l limits, missing bool) bool {
	if lengthRefuses(s, len(text), text, missing) || l.judge(s.octetsOf(len(text), padding(s, text))) != "" {
		return false
	}
	reason, _ := scanText(s, text)
	return reason == ""
}

// count answers the octets that a text holds if it is of the encoding, from its length in bytes and
// its padding, unread, and false where those refuse it.
func count[T text](s *spec, text T, missing bool) (int, bool) {
	n := len(text)
	if n%s.quantum != 0 {
		if !missing {
			return 0, false
		}
		characters := n - padding(s, text)
		if characters%4 == 1 {
			return 0, false
		}
		return s.octetsOf(characters, 0), true
	}
	if s.bits == 5 {
		run := 0
		for run < n && text[n-1-run] == '=' {
			run++
		}
		shortfall := [...]int{0, 1, -1, 2, 3, -1, 4}
		if run >= len(shortfall) || shortfall[run] < 0 {
			return 0, false
		}
		return n/8*5 - shortfall[run], true
	}
	return s.octetsOf(n, padding(s, text)), true
}

// decode64 writes the octets of a text that scan64 passed. Bits beyond the last octet are not
// read.
func decode64[T text](s *spec, dst []byte, text T) {
	t := &s.table
	for len(text) > 0 && text[len(text)-1] == '=' {
		text = text[:len(text)-1]
	}
	o := 0
	for ; len(text) >= 4; text = text[4:] {
		v := uint32(t[text[0]])<<18 | uint32(t[text[1]])<<12 | uint32(t[text[2]])<<6 | uint32(t[text[3]])
		d := dst[o : o+3 : o+3]
		d[0], d[1], d[2] = byte(v>>16), byte(v>>8), byte(v)
		o += 3
	}
	switch len(text) {
	case 2:
		dst[o] = t[text[0]]<<2 | t[text[1]]>>4
	case 3:
		dst[o] = t[text[0]]<<2 | t[text[1]]>>4
		dst[o+1] = t[text[1]]<<4 | t[text[2]]>>2
	}
}

// decode32 writes the octets of a text that scan32 passed.
func decode32[T text](s *spec, dst []byte, text T) {
	t := &s.table
	for len(text) > 0 && text[len(text)-1] == '=' {
		text = text[:len(text)-1]
	}
	o := 0
	for ; len(text) >= 8; text = text[8:] {
		var v uint64
		for k := range 8 {
			v = v<<5 | uint64(t[text[k]])
		}
		d := dst[o : o+5 : o+5]
		d[0], d[1], d[2], d[3], d[4] = byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v)
		o += 5
	}
	if len(text) > 0 {
		var v uint64
		for i := range len(text) {
			v = v<<5 | uint64(t[text[i]])
		}
		held := uint(len(text)) * 5
		for held >= 8 {
			held -= 8
			dst[o] = byte(v >> held)
			o++
		}
	}
}

// decode16 writes the octets of a text that scan16 passed.
func decode16[T text](s *spec, dst []byte, text T) {
	t := &s.table
	for i := range dst {
		dst[i] = t[text[2*i]]<<4 | t[text[2*i+1]]
	}
}
