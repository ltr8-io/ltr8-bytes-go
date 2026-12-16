package octets

import (
	"fmt"
	"math"
)

const (
	// defaultMaxLength is the most octets that a text may hold where no option says otherwise,
	// 16 MiB. It is the library's and no standard's.
	defaultMaxLength = 16 << 20
	// upperBound is the greatest number that an option may be, 128 MiB: eight times the default.
	upperBound = 128 << 20
)

// limits are the options as they judge a count: no option is a bound that no count passes.
type limits struct {
	min, max, length int // length is -1 where it is not set.
}

var defaultLimits = limits{0, defaultMaxLength, -1}

// judge answers the option that count breaks, the first of MinLength, MaxLength and Length, or "".
func (l limits) judge(count int) Constraint {
	switch {
	case count < l.min:
		return ConstraintMinLength
	case count > l.max:
		return ConstraintMaxLength
	case l.length >= 0 && count != l.length:
		return ConstraintLength
	}
	return ""
}

// bound is the figure of the option that a count broke: the MinLength, the MaxLength or the Length.
func (l limits) bound(c Constraint) int {
	switch c {
	case ConstraintMinLength:
		return l.min
	case ConstraintMaxLength:
		return l.max
	}
	return l.length
}

// ParserOptions are the options of a [Parser]: the number of octets that a text may hold. Each is
// an option set where it is not nil, since 0 is a number that a caller sets, and a nil one is not
// set. A caller writes one as new(32).
type ParserOptions struct {
	// MinLength admits a text of at least this many octets, 0 to 128 MiB.
	MinLength *int
	// MaxLength admits a text of at most this many octets, 0 to 128 MiB, where 0 admits the empty
	// text alone. Where it is not set it is 16 MiB, or no number where Length is set.
	MaxLength *int
	// Length admits a text of exactly this many octets, 0 to 128 MiB. It needs no MaxLength
	// beside it, as it is the choice of one size.
	Length *int
}

// A Parser reads the text of an encoding as [Encoding.Parse] does, and refuses one whose octets
// are fewer or more than its options allow. It holds nothing that a read changes, so any number of
// goroutines may use one. The zero Parser has no encoding, and panics where it reads. Two Parsers
// cannot be compared with ==, which does not compile, since parsers made from different options
// may admit the same texts.
type Parser struct {
	// Parsers made from different options may admit the same texts, and == would tell them apart.
	_ [0]func()

	encoding Encoding
	limits   limits
}

// NewParser makes a parser of the encoding that admits the octets that options allow. It refuses
// options that admit no text, with an error that is neither of the errors of a text:
//
//   - an encoding that is none of the four;
//   - an option below 0 or above 128 MiB;
//   - a MinLength above the MaxLength, which is 16 MiB where neither MaxLength nor Length is set;
//   - a Length below the MinLength or above the MaxLength.
//
// The parser holds none of the caller's pointers. The Parser beside an error is the zero one,
// which has no encoding and panics where it reads, so the error is never to be ignored.
func NewParser(encoding Encoding, options ParserOptions) (Parser, error) {
	if encoding < Base64 || encoding > Base16 {
		return Parser{}, fmt.Errorf("octets: %d is no encoding", uint8(encoding))
	}
	for _, option := range []struct {
		name  string
		value *int
	}{{"MinLength", options.MinLength}, {"MaxLength", options.MaxLength}, {"Length", options.Length}} {
		switch {
		case option.value == nil:
		case *option.value < 0:
			return Parser{}, fmt.Errorf("octets: %s is %d, below 0", option.name, *option.value)
		case *option.value > upperBound:
			return Parser{}, fmt.Errorf("octets: %s is %d, above %d", option.name, *option.value, upperBound)
		}
	}
	l := defaultLimits
	if options.MinLength != nil {
		l.min = *options.MinLength
	}
	if options.Length != nil {
		l.length = *options.Length
		l.max = math.MaxInt
	}
	if options.MaxLength != nil {
		l.max = *options.MaxLength
	}
	switch {
	case l.length >= 0 && l.length < l.min:
		return Parser{}, fmt.Errorf("octets: Length is %d, below MinLength, %d", l.length, l.min)
	case l.length > l.max:
		return Parser{}, fmt.Errorf("octets: Length is %d, above MaxLength, %d", l.length, l.max)
	case l.min > l.max && options.MaxLength != nil:
		return Parser{}, fmt.Errorf("octets: MinLength is %d, above MaxLength, %d", l.min, l.max)
	case l.min > l.max:
		return Parser{}, fmt.Errorf(
			"octets: MinLength is %d, above the %d that a text may hold where neither MaxLength nor Length is set",
			l.min, defaultMaxLength)
	}
	return Parser{encoding: encoding, limits: l}, nil
}

// Parse reads text as [Encoding.Parse] does, under the options. A text whose octets break one is
// refused first, from its size and before any character is read, with a [*ConstraintError]; a text
// that is not of the encoding is refused with a [*SyntaxError]. The octets beside either are nil.
// The zero Parser panics.
func (p Parser) Parse(text string) ([]byte, error) {
	return p.encoding.spec().read(text, p.limits)
}

// Valid reports whether text is one that [Parser.Parse] reads. It makes no octets and allocates
// nothing.
func (p Parser) Valid(text string) bool {
	return p.encoding.spec().valid(text, p.limits)
}

// Violation answers the option that a number of octets breaks, the first of MinLength, MaxLength
// and Length, and whether there is one. It is the judgement that Parse makes from a text's size,
// made of octets already read.
func (p Parser) Violation(octets []byte) (Constraint, bool) {
	p.encoding.spec() // Panics for the zero Parser.
	constraint := p.limits.judge(len(octets))
	return constraint, constraint != ""
}
