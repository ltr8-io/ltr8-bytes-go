package octets

import "math/bits"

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

// count answers the octets that text holds if it is of the encoding, from its size alone: its
// bytes less the "=" that end it, at the bits of a character, whole octets. It reads at most the
// bytes of the padding. A text of another kind has a number too, which is the one that the options
// judge it by.
func (s *spec) count(text string) int {
	return s.countOf(len(text), text[max(0, len(text)-s.maxPad):])
}

// countOf is count of a text that is given as its length and its last bytes, at most as many as
// the padding may be. It is all that a judgement by the options is allowed to see of a text.
func (s *spec) countOf(length int, end string) int {
	pad := 0
	for pad < s.maxPad && pad < len(end) && end[len(end)-1-pad] == '=' {
		pad++
	}
	return int(uint64(length-pad) * uint64(s.bits) / 8)
}

// characters counts the code points of text, where a byte from 0x80 to 0xBF continues a character
// and any other begins one. It is the same for a text that is no UTF-8.
func characters(text string) int {
	continuations := 0
	i := 0
	for ; i+8 <= len(text); i += 8 {
		x := uint64(text[i]) | uint64(text[i+1])<<8 | uint64(text[i+2])<<16 | uint64(text[i+3])<<24 |
			uint64(text[i+4])<<32 | uint64(text[i+5])<<40 | uint64(text[i+6])<<48 | uint64(text[i+7])<<56
		// The bit 7 of a byte is set and its bit 6 is not.
		continuations += bits.OnesCount64(x & ^(x << 1) & 0x8080808080808080)
	}
	for ; i < len(text); i++ {
		if text[i]&0xc0 == 0x80 {
			continuations++
		}
	}
	return len(text) - continuations
}

// scanned is called before a text is scanned, which a test sets, so that it can see whether a
// judgement by the options came first. It is nil otherwise.
var scanned func()

// scanText finds the first fault of a text, by the encoding's own scan. It is a switch and not a
// function held by the spec, since a call through a field makes the text escape to the heap.
func (s *spec) scanText(text string) (Reason, int) {
	if scanned != nil {
		scanned()
	}
	switch s.bits {
	case 6:
		return s.scan64(text)
	case 5:
		return s.scan32(text)
	}
	return s.scan16(text)
}

// decodeText writes the octets of a text that scanText passed.
func (s *spec) decodeText(dst []byte, text string) {
	switch s.bits {
	case 6:
		s.decode64(dst, text)
	case 5:
		s.decode32(dst, text)
	default:
		s.decode16(dst, text)
	}
}

// refusal answers the reason and the index of the text's refusal, or "" for a text of the encoding.
// The length is judged before any character, in code points. A text of whole bytes may be short
// of characters, so a fault that the scan finds is held to the length too.
func (s *spec) refusal(text string) (Reason, int) {
	if len(text)%s.quantum == 0 {
		reason, index := s.scanText(text)
		if reason == "" || characters(text)%s.quantum == 0 {
			return reason, index
		}
		return ReasonLength, -1
	}
	if characters(text)%s.quantum != 0 {
		return ReasonLength, -1
	}
	return s.scanText(text)
}

// scan64 finds the first fault of a text of base64 or base64url, judged from the left, of a length
// that is whole in characters. Its bytes before the fault are ASCII, so a quantum is 4 bytes.
func (s *spec) scan64(text string) (Reason, int) {
	t := &s.table
	n := len(text)
	for i := 0; i < n; i += 4 {
		// A text of whole characters may have fewer than 4 bytes left, which are a character's.
		if i+4 <= n {
			q := text[i : i+4]
			if t[q[0]]|t[q[1]]|t[q[2]]|t[q[3]] < 0x80 {
				continue
			}
		}
		return s.scan64Quantum(text, i)
	}
	return "", 0
}

// scan64Quantum judges the quantum at i, which holds a byte that is not a character of the
// alphabet, and the text after it where it is the last.
func (s *spec) scan64Quantum(text string, i int) (Reason, int) {
	for j := range 4 {
		c := text[i+j]
		if c == '=' {
			// A pad follows two or three characters, and a third follows the second.
			if j < 2 || j == 2 && text[i+3] != '=' {
				return ReasonPadding, i + j
			}
			if i+4 < len(text) {
				return ReasonTrailing, i + 4
			}
			return "", 0
		}
		if s.table[c] == none {
			return ReasonCharacter, i + j
		}
	}
	return "", 0 // Not reached: the quantum was held to have a byte that is none.
}

// scan32 finds the first fault of a text of base32: the run of "=" that ends it first, and then
// each character from the left.
func (s *spec) scan32(text string) (Reason, int) {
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

func (s *spec) scan16(text string) (Reason, int) {
	for i := range len(text) {
		if s.table[text[i]] == none {
			return ReasonCharacter, i
		}
	}
	return "", 0
}

// valid reports whether text is read under the limits.
func (s *spec) valid(text string, l limits) bool {
	if l.judge(s.count(text)) != "" {
		return false
	}
	reason, _ := s.refusal(text)
	return reason == ""
}

// read reads text under the limits. The limits are judged first, from the text's size, and the text
// is scanned whole before the octets are made, so a refusal allocates its error alone.
func (s *spec) read(text string, l limits) ([]byte, error) {
	count := s.count(text)
	if constraint := l.judge(count); constraint != "" {
		return nil, &ConstraintError{constraint, count}
	}
	if reason, index := s.refusal(text); reason != "" {
		return nil, &ParseError{reason, index}
	}
	octets := make([]byte, count)
	s.decodeText(octets, text)
	return octets, nil
}

// decode64 writes the octets of a text that scan64 passed. Bits beyond the last octet are not
// read.
func (s *spec) decode64(dst []byte, text string) {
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
func (s *spec) decode32(dst []byte, text string) {
	t := &s.table
	for len(text) > 0 && text[len(text)-1] == '=' {
		text = text[:len(text)-1]
	}
	o := 0
	for ; len(text) >= 8; text = text[8:] {
		var v uint64
		for _, c := range []byte(text[:8]) {
			v = v<<5 | uint64(t[c])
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
func (s *spec) decode16(dst []byte, text string) {
	t := &s.table
	for i := range dst {
		dst[i] = t[text[2*i]]<<4 | t[text[2*i+1]]
	}
}
