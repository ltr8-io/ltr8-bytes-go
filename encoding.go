package octets

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// An Encoding is one of the four of RFC 4648. Its zero value is no encoding: in [Options] it is the
// option not set, and the format reads base64. A minor version may add an encoding, so a switch
// over an Encoding has a default.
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

// appendText appends the text of the octets as the encoding writes it: padded where it pads, base32
// in upper case and base16 in lower, by the standard library's encoders, which write what RFC 4648
// writes. Each grows dst once, to the text's length.
func (e Encoding) appendText(dst, octets []byte) []byte {
	switch e {
	case Base64:
		return base64.StdEncoding.AppendEncode(dst, octets)
	case Base64URL:
		return base64.URLEncoding.AppendEncode(dst, octets)
	case Base32:
		return base32.StdEncoding.AppendEncode(dst, octets)
	}
	return hex.AppendEncode(dst, octets)
}

// spec answers what is known of the encoding. A format holds one of the four alone.
func (e Encoding) spec() *spec {
	return &specs[e]
}
