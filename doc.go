// Package octets reads and writes the base encodings of RFC 4648: base64, base64url, base32 and
// base16.
//
// The octets are a []byte, and a text is a string, which holds any bytes. An [Encoding] reads a
// text strictly, as RFC 4648 section 3.3 requires: its alphabet and its padding, and nothing else.
// A line break, a space and any character beyond ASCII are refused, where the standard library's
// decoders skip some of them. [Encoding.Parse] refuses with a [*SyntaxError], which says why and
// where, or with a [*ConstraintError], where the octets that the text holds are more than a bound
// allows. A text of more than 16 MiB of octets is refused by default. A [Parser] made by
// [NewParser] takes other bounds, and none above 128 MiB. Writing, by [Encoding.Text], is not
// limited.
//
// The package is named octets, and not bytes, which a caller imports from the standard library.
//
// This is the Go port of ltr8-bytes, a library that answers alike in several languages:
// https://github.com/ltr8-io/ltr8-bytes.
package octets
