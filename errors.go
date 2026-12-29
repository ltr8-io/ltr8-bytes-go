package octets

import "fmt"

// A Reason is why a text is refused. The reasons are the same in every port of the library, and
// their text is the suite's. A later version may add one, so a switch over a Reason has a default.
type Reason string

const (
	// ReasonLength: the number of characters is not a whole number of the encoding's quanta, 4 for
	// base64 and base64url, 8 for base32 and 2 for base16; under AllowMissingPadding, it is 4n + 1
	// and the text does not end in "=". A character is a code point, so a continuation byte of
	// UTF-8 counts none. It is judged before any character, and names no index: it is -1. The
	// message states the length.
	ReasonLength Reason = "LENGTH"
	// ReasonCharacter: the character at the index is outside the alphabet, where one of it
	// belongs. A space, a line break and a character beyond ASCII are each one, and so is a "="
	// of base32 that is not in the run that ends the text.
	ReasonCharacter Reason = "CHARACTER"
	// ReasonPadding: padding that cannot end the text. In base64 and base64url it is misplaced
	// within its quantum, and the index is the quantum's first "="; under AllowMissingPadding a
	// single "=" after two characters is misplaced only where something follows it. In base32 it
	// is a run of "=" at the end of a length that section 6 has no quantum for, and the index is
	// the run's first.
	ReasonPadding Reason = "PADDING"
	// ReasonTrailing: a character after the padding of base64 or base64url. The index is the
	// first after it. Base32 and base16 have none.
	ReasonTrailing Reason = "TRAILING"
)

// A SyntaxError is the refusal of a text that is not of the encoding, read or written as given. It
// holds nothing of the text, and its message quotes none of it.
type SyntaxError struct {
	// Reason is why the text is refused.
	Reason Reason
	// Index counts bytes from the start of the text given, and is -1 for a [ReasonLength], which
	// names no place. The bytes before it are the text's, whatever they are.
	Index int

	// length is the text's length in code points where the reason is ReasonLength, which only the
	// message states. Each ill-formed subpart of UTF-8 counts one.
	length int
}

// Error says what is wrong and where, and quotes none of the text. A [ReasonLength] states the
// text's length in code points.
func (e *SyntaxError) Error() string {
	switch e.Reason {
	case ReasonLength:
		if e.length > 0 {
			return fmt.Sprintf("octets: the text's length, %d code points, is not a whole number of quanta", e.length)
		}
		// An error that a caller built has no count, and a text of 0 code points is never refused.
		return "octets: the text's length is not a whole number of quanta"
	case ReasonCharacter:
		return fmt.Sprintf("octets: no character of the alphabet at index %d", e.Index)
	case ReasonPadding:
		return fmt.Sprintf("octets: padding that cannot end the text, at index %d", e.Index)
	case ReasonTrailing:
		return fmt.Sprintf("octets: a character after the padding, at index %d", e.Index)
	}
	return fmt.Sprintf("octets: %s at index %d", e.Reason, e.Index)
}

// A Constraint is an option that a number of octets breaks. Its text is the name of the option's
// field in [Options]. A later version may add one, so a switch over a Constraint has a default.
type Constraint string

const (
	// ConstraintMinLength: the text holds fewer octets than MinLength.
	ConstraintMinLength Constraint = "MinLength"
	// ConstraintMaxLength: the text holds more octets than MaxLength: the default of 16 MiB where
	// neither MaxLength nor Length is set, and 128 MiB where Length is set and MaxLength is not.
	ConstraintMaxLength Constraint = "MaxLength"
	// ConstraintLength: the text holds other octets than Length says.
	ConstraintLength Constraint = "Length"
)

// A ConstraintError is the refusal of a number of octets for an option that it breaks: of a text
// read, before any character of it is judged, so the text may be of the encoding or not, and of
// octets to write. It holds no text, and only the number.
type ConstraintError struct {
	// Constraint is the option that the number breaks, the first of MinLength, MaxLength and
	// Length.
	Constraint Constraint
	// Count is the number of octets. Of a text it is the number the text holds if it is of the
	// encoding, worked out from its size: its code points less the "=" that end it, at 6, 6, 5 or
	// 4 bits a character. Of a write it is the number of octets to write.
	Count int64
	// Bound is the figure that the count was held to: the MinLength, the MaxLength or the Length,
	// in octets. It is the option's and nothing of the text.
	Bound int64
}

// A ParserError is a refusal of the library's own, of a read or a write: a [*SyntaxError] or a
// [*ConstraintError], and no other type implements it. A caller finds either with errors.As and a
// pointer to a ParserError. A later version may add a kind of refusal, so a type switch over a
// ParserError has a default. It keeps its name, though no parser is left.
type ParserError interface {
	error
	parserError()
}

func (*SyntaxError) parserError()     {}
func (*ConstraintError) parserError() {}

// Error names the option and the number that breaks it. A read and a write have the one message,
// 1.0.0's: the text a write would write holds the octets it was given. So an error a caller makes
// with these fields is the library's own, equal to it field for field and in its message.
func (e *ConstraintError) Error() string {
	return fmt.Sprintf("octets: the text holds %d octets, which %s refuses", e.Count, e.Constraint)
}
