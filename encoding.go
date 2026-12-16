package octets

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// An Encoding is one of the four of RFC 4648. Its zero value is no encoding, and a read or a write
// with it panics: there is no default to fall back on. A minor version may add an encoding, so a
// switch over an Encoding has a default.
type Encoding uint8

const (
	// Base64 is RFC 4648 section 4: "A"-"Z", "a"-"z", "0"-"9", "+" and "/", in quanta of 4
	// characters, padded with "=".
	Base64 Encoding = iota + 1
	// Base64URL is section 5: base64 with "-" and "_" for "+" and "/".
	Base64URL
	// Base32 is section 6: "A"-"Z" and "2"-"7", upper case alone, in quanta of 8 characters, padded
	// with "=".
	Base32
	// Base16 is section 8: "0"-"9" and "A"-"F", in quanta of 2 characters, with no padding. It is
	// read in either case, mixed included, and written in lower case.
	Base16
)

// String names the encoding as the suite does: "base64", "base64url", "base32" and "base16". A
// value that is none of the four is "Encoding(0)", with its number, as the standard stringer
// writes it.
func (e Encoding) String() string {
	switch e {
	case Base64:
		return "base64"
	case Base64URL:
		return "base64url"
	case Base32:
		return "base32"
	case Base16:
		return "base16"
	}
	return fmt.Sprintf("Encoding(%d)", uint8(e))
}

// Encodings answers the four encodings in the RFC's order, in a new slice.
func Encodings() []Encoding {
	return []Encoding{Base64, Base64URL, Base32, Base16}
}

// Parse reads text as the encoding writes it, and answers its octets. A text that is not of the
// encoding is refused with a [*SyntaxError]. A text of more than 16 MiB of octets is refused with a
// [*ConstraintError] before any of it is read: [NewParser] makes a parser for a longer one, to 128
// MiB. The octets beside a refusal are nil, and those of the empty text are empty and not nil.
//
// A caller who holds the text as bytes writes Parse(string(octets)), since a string holds any
// bytes.
//
// Parse panics where the encoding is none of the four.
func (e Encoding) Parse(text string) ([]byte, error) {
	return e.spec().read(text, defaultLimits)
}

// Valid reports whether text is one that [Encoding.Parse] reads. It makes no octets and allocates
// nothing. Valid panics where the encoding is none of the four.
func (e Encoding) Valid(text string) bool {
	return e.spec().valid(text, defaultLimits)
}

// Text writes octets as the encoding does: base64, base64url and base32 are padded, base32 is in
// upper case, and base16 is in lower case, where RFC 4648 section 8's table has upper. No octets
// and the empty ones are the empty text. Writing is not limited. Text panics where the encoding is
// none of the four.
func (e Encoding) Text(octets []byte) string {
	e.spec() // Panics for no encoding.
	if len(octets) == 0 {
		return ""
	}
	// The standard library's EncodeToString makes the text twice, once as bytes and once as a
	// string. A builder of the size makes it once, from chunks that are written into a buffer on
	// the stack. A chunk is a whole number of quanta, so only the last is padded.
	var text strings.Builder
	var buf [1024]byte
	switch e {
	case Base64, Base64URL:
		enc := base64.StdEncoding
		if e == Base64URL {
			enc = base64.URLEncoding
		}
		text.Grow(enc.EncodedLen(len(octets)))
		for len(octets) > 0 {
			n := min(len(octets), 768)
			text.Write(enc.AppendEncode(buf[:0], octets[:n]))
			octets = octets[n:]
		}
	case Base32:
		text.Grow(base32.StdEncoding.EncodedLen(len(octets)))
		for len(octets) > 0 {
			n := min(len(octets), 640)
			text.Write(base32.StdEncoding.AppendEncode(buf[:0], octets[:n]))
			octets = octets[n:]
		}
	default:
		text.Grow(hex.EncodedLen(len(octets)))
		for len(octets) > 0 {
			n := min(len(octets), 512)
			text.Write(hex.AppendEncode(buf[:0], octets[:n]))
			octets = octets[n:]
		}
	}
	return text.String()
}

// spec answers what is known of the encoding, and panics for a value that is none of the four.
func (e Encoding) spec() *spec {
	if e < Base64 || e > Base16 {
		panic(fmt.Sprintf("octets: %d is no encoding", uint8(e)))
	}
	return &specs[e]
}
