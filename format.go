package octets

import "fmt"

const (
	// defaultMaxLength is the most octets that a text may hold where no option says otherwise,
	// 16 MiB. It is the library's and no standard's.
	defaultMaxLength = 16 << 20
	// upperBound is the greatest number that an option may be, 128 MiB: eight times the default.
	// It is the maximum where Length is set and MaxLength is not.
	upperBound = 128 << 20
)

// limits are the options as they judge a count. Each is within 0 and the upper bound, so an int
// holds it on every platform.
type limits struct {
	min, max, length int // length is -1 where it is not set.
}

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
func (l limits) bound(c Constraint) int64 {
	switch c {
	case ConstraintMinLength:
		return int64(l.min)
	case ConstraintMaxLength:
		return int64(l.max)
	}
	return int64(l.length)
}

// Options are what a [Format] is made of: its encoding, the number of octets that a text may hold,
// whether base64's padding may be left off, and the two refusals. The zero Options are base64 under
// the standard's reading, a text of up to 16 MiB of octets, and the library's errors, which is
// [Standard]. A number is an option where it is not nil, since 0 is a number that a caller sets;
// a caller writes one as new(int64(32)).
type Options struct {
	// Encoding is the encoding read and written: Base64 where it is not set.
	Encoding Encoding
	// MinLength admits a text of at least this many octets, 0 to 128 MiB.
	MinLength *int64
	// MaxLength admits a text of at most this many octets, 0 to 128 MiB, where 0 admits the empty
	// text alone. Where it is not set it is 16 MiB, or 128 MiB where Length is set.
	MaxLength *int64
	// Length admits a text of exactly this many octets, 0 to 128 MiB. It needs no MaxLength
	// beside it, as it is the choice of one size.
	Length *int64
	// AllowMissingPadding admits base64 and base64url whose last quantum is short of its padding,
	// as RFC 9651's Byte Sequence and RFC 7515's base64url write it: "TQ" and "TQ=" read as "TQ=="
	// does, and "TWE" as "TWE=". Off, RFC 4648 section 3.2's reading, unless it is set. Base32 and
	// base16 do not take it.
	AllowMissingPadding bool
	// ReadRefusal makes the error that a refused read returns. Where it is nil a read returns the
	// library's own, a [*SyntaxError] or a [*ConstraintError]. One that holds a nil pointer is the
	// caller's, and is called as Go calls a method of a nil pointer; a panic in it is the caller's.
	ReadRefusal ReadRefusal
	// WriteRefusal makes the error that a refused write returns. Where it is nil a write returns
	// the library's own, a [*SyntaxError] or a [*ConstraintError]. One that holds a nil pointer is
	// the caller's, as a ReadRefusal's is.
	WriteRefusal WriteRefusal
}

// A Format reads the text of one encoding to its octets, and writes octets as that text, under the
// options it was made of. It is immutable and keeps nothing of what it reads or writes, so any
// number of goroutines may share one, as they may share its refusals: the library's own are safe.
//
// [NewFormat] makes one, and [Standard], [StandardBase64URL], [StandardBase32] and
// [StandardBase16] are those of no option but the encoding. The zero Format is none that a caller
// made, and panics where it is used. Two Formats cannot be compared with ==, which does not
// compile, since formats made from different options may admit the same texts; two *Format are
// equal where they are the same format.
type Format struct {
	// Formats made from different options may admit the same texts, and == would tell them apart.
	_ [0]func()

	encoding Encoding // 0 in the zero Format alone.
	limits   limits
	missing  bool
	read     ReadRefusal
	write    WriteRefusal
}

var (
	// Standard is the format of base64 of no other option: RFC 4648 section 4, a text of up to 16
	// MiB of octets, and the library's errors.
	Standard = mustFormat(Options{})
	// StandardBase64URL is the format of base64url of no other option: section 5.
	StandardBase64URL = mustFormat(Options{Encoding: Base64URL})
	// StandardBase32 is the format of base32 of no other option: section 6.
	StandardBase32 = mustFormat(Options{Encoding: Base32})
	// StandardBase16 is the format of base16 of no other option: section 8.
	StandardBase16 = mustFormat(Options{Encoding: Base16})
)

func mustFormat(o Options) *Format {
	f, err := NewFormat(o)
	if err != nil {
		panic(err)
	}
	return f
}

// NewFormat makes the format of the options. It refuses options that admit no text, with an error
// that is neither of the errors of a text:
//
//   - an Encoding that is none of the four;
//   - AllowMissingPadding set for base32 or base16;
//   - a number below 0 or above 128 MiB;
//   - a MinLength above the MaxLength, which is 16 MiB where neither MaxLength nor Length is set;
//   - a Length below the MinLength or above the MaxLength.
//
// The format holds none of the caller's pointers. Beside an error it is nil.
func NewFormat(o Options) (*Format, error) {
	encoding := o.Encoding
	if encoding == 0 {
		encoding = Base64
	}
	if encoding > Base16 {
		return nil, fmt.Errorf("octets: %d is no encoding", uint8(encoding))
	}
	if o.AllowMissingPadding && encoding != Base64 && encoding != Base64URL {
		return nil, fmt.Errorf("octets: AllowMissingPadding is an option of base64 and base64url, and %v does not take it",
			encoding)
	}
	for _, option := range []struct {
		name  string
		value *int64
	}{{"MinLength", o.MinLength}, {"MaxLength", o.MaxLength}, {"Length", o.Length}} {
		switch {
		case option.value == nil:
		case *option.value < 0:
			return nil, fmt.Errorf("octets: %s is %d, below 0", option.name, *option.value)
		case *option.value > upperBound:
			return nil, fmt.Errorf("octets: %s is %d, above %d", option.name, *option.value, upperBound)
		}
	}
	l := limits{0, defaultMaxLength, -1}
	if o.MinLength != nil {
		l.min = int(*o.MinLength)
	}
	if o.Length != nil {
		// A Length is the choice of one size, and has no default maximum beside it: the maximum is
		// the most that any option admits, a figure that a refusal for MaxLength is handed.
		l.length, l.max = int(*o.Length), upperBound
	}
	if o.MaxLength != nil {
		l.max = int(*o.MaxLength)
	}
	switch {
	case l.length >= 0 && l.length < l.min:
		return nil, fmt.Errorf("octets: Length is %d, below MinLength, %d", l.length, l.min)
	case l.length > l.max:
		return nil, fmt.Errorf("octets: Length is %d, above MaxLength, %d", l.length, l.max)
	case l.min > l.max && o.MaxLength != nil:
		return nil, fmt.Errorf("octets: MinLength is %d, above MaxLength, %d", l.min, l.max)
	case l.min > l.max:
		return nil, fmt.Errorf(
			"octets: MinLength is %d, above the %d that a text may hold where neither MaxLength nor Length is set",
			l.min, defaultMaxLength)
	}
	return &Format{encoding: encoding, limits: l, missing: o.AllowMissingPadding, read: o.ReadRefusal,
		write: o.WriteRefusal}, nil
}

// spec answers the format's encoding's, and panics for the zero Format.
func (f *Format) spec() *spec {
	if f.encoding == 0 {
		panic("octets: the zero Format reads and writes nothing; NewFormat makes one")
	}
	return f.encoding.spec()
}

// Encoding answers the encoding the format reads and writes: Base64 where the options set none.
func (f *Format) Encoding() Encoding {
	f.spec()
	return f.encoding
}

// MinLength answers the fewest octets that a text may hold: the one given, or 0. A Length does not
// change it, so a caller who wants the tightest bounds reads [Format.Length] first.
func (f *Format) MinLength() int64 {
	f.spec()
	return int64(f.limits.min)
}

// MaxLength answers the most octets that a text may hold, the figure that a refusal for MaxLength
// is handed: the one given, or 16,777,216 where none was, or 134,217,728 where a Length is set and
// a MaxLength is not.
func (f *Format) MaxLength() int64 {
	f.spec()
	return int64(f.limits.max)
}

// Length answers the exact number of octets that a text must hold, and false where none was set,
// since then no exact number is required.
func (f *Format) Length() (int64, bool) {
	f.spec()
	return int64(f.limits.length), f.limits.length >= 0
}

// AllowMissingPadding answers whether a base64 or base64url text's last quantum may be short of its
// padding: false unless it was set.
func (f *Format) AllowMissingPadding() bool {
	f.spec()
	return f.missing
}

// A ReadRefusal makes the error that a refused read of a [Format] returns, and the read returns it
// as it is. A format is made with one, or with nil for the library's own. A method is called only
// where a read refuses: never by a TryParse, a Valid or a Count. Each is handed the very string the
// read was given, the same string, and the range read; a read of a []byte hands the array up to the
// range's end, text[:to], as a new string made for the call alone, whose every byte is the array's,
// so that every index is an index into the array and nothing past the range is copied. Then the
// format that refused, and why. An error answered must not be nil: a nil one panics.
type ReadRefusal interface {
	// Syntax is the error for text[from:to], which is not of the format's encoding: why, and
	// where, as a byte index into text, counted from its start and not from from, or -1 for a
	// [ReasonLength], which names no place.
	Syntax(text string, from, to int, f *Format, reason Reason, index int) error
	// Length is the error for text[from:to], whose size says it holds count octets, which break
	// the constraint, the option of the format whose figure is bound: the first in the order of
	// MinLength, MaxLength and Length. It is judged before the text's form, so the text may be
	// none of the encoding.
	Length(text string, from, to int, f *Format, constraint Constraint, count, bound int64) error
}

// A WriteRefusal makes the error that a refused write of a [Format] returns, and the write returns
// it as it is, with the destination unchanged. A format is made with one, or with nil for the
// library's own. A method is called only where a write refuses: never by a Writable. Each is handed
// text and never the octets, then the format that refused, and why. An error answered must not be
// nil: a nil one panics.
type WriteRefusal interface {
	// Syntax is the error for text, a string written by [Format.AppendString], which the format's
	// read refuses for the reason at the byte index into text. It is the caller's own string.
	// [Format.Append] never calls it: every octet has a text.
	Syntax(text string, f *Format, reason Reason, index int) error
	// Length is the error for a write of count octets, which break the constraint, the option of
	// the format whose figure is bound. Of a text it is the octets that its code points say it
	// holds. It is handed no text, of octets or of a string alike: octets and their text may be
	// 128 MiB, and the caller has them at the call.
	Length(f *Format, constraint Constraint, count, bound int64) error
}

// judged is why a text is refused, or nothing where it is read. Beside a constraint the count is
// the number it breaks; beside a reason the index is into the text judged, and the length is the
// code points of a ReasonLength. Of a text read the count is its octets.
type judged struct {
	count      int
	constraint Constraint
	reason     Reason
	index      int
	length     int
}

func (j judged) ok() bool { return j.constraint == "" && j.reason == "" }

// judge says why a text is refused: the options first, from its size, then its length and its
// characters. A text that is read is ASCII, so the count of its bytes is its count.
func judge[T text](f *Format, text T) judged {
	s := f.spec()
	count, characters, constraint := judgeText(s, text, f.limits)
	if constraint != "" {
		return judged{count: count, constraint: constraint}
	}
	reason, index, length := refusal(s, text, characters, f.missing)
	return judged{count: count, reason: reason, index: index, length: length}
}

// at is an index of the range moved to the text given, but -1, which names no place.
func at(from, index int) int {
	if index < 0 {
		return index
	}
	return from + index
}

// refuseRead makes the error of a read refused. The library's own is made with nothing copied.
func refuseRead[T text](f *Format, text T, from, to int, j judged) error {
	if f.read == nil {
		if j.constraint != "" {
			return &ConstraintError{Constraint: j.constraint, Count: int64(j.count), Bound: f.limits.bound(j.constraint)}
		}
		return &SyntaxError{Reason: j.reason, Index: at(from, j.index), length: j.length}
	}
	// The very string, or the octets up to the range's end, copied: every index into them is an
	// index into the array, and nothing past the range is copied.
	handed, ok := any(text).(string)
	if !ok {
		handed = string(any(text).([]byte)[:to])
	}
	if j.constraint != "" {
		return answered(f.read.Length(handed, from, to, f, j.constraint, int64(j.count), f.limits.bound(j.constraint)),
			"ReadRefusal", "Length")
	}
	return answered(f.read.Syntax(handed, from, to, f, j.reason, at(from, j.index)), "ReadRefusal", "Syntax")
}

// within answers text[from:to], and panics where that is no range of the text, before any octet is
// read. The range is held to len(text) here, since a slice of a []byte is held to its capacity
// alone and would read octets past its length, which the caller never passed.
func within[T text](text T, from, to int) T {
	if from < 0 || to < from || to > len(text) {
		panic(fmt.Sprintf("octets: the range [%d, %d) is out of range of a text of %d bytes", from, to, len(text)))
	}
	return text[from:to]
}

func answered(err error, refusal, method string) error {
	if err == nil {
		panic("octets: the " + refusal + "'s " + method + " answered a nil error")
	}
	return err
}

// tried says whether a quiet read reads the text, and the octets it holds: valid judges the
// options from the text's size, which is its count where it is read, and reads no text that they
// refuse.
func tried[T text](f *Format, text T) (int, bool) {
	s := f.spec()
	if !valid(s, text, f.limits, f.missing) {
		return 0, false
	}
	return s.octetsOf(len(text), padding(s, text)), true
}

func parse[T text](f *Format, text T, from, to int) ([]byte, error) {
	part := within(text, from, to)
	j := judge(f, part)
	if !j.ok() {
		return nil, refuseRead(f, text, from, to, j)
	}
	octets := make([]byte, j.count)
	decodeText(f.encoding.spec(), octets, part)
	return octets, nil
}

func tryParse[T text](f *Format, text T, from, to int) ([]byte, bool) {
	part := within(text, from, to)
	n, ok := tried(f, part)
	if !ok {
		return nil, false
	}
	octets := make([]byte, n)
	decodeText(f.encoding.spec(), octets, part)
	return octets, true
}

// Parse reads text as the format's encoding writes it, and answers its octets, a new slice of
// exactly their number that the caller owns. A text whose octets break an option is refused first,
// from its size and before any character is judged; a text that is not of the encoding is refused
// for its length, then for its first fault from the left (base32's run of padding first). The
// refusal is the format's ReadRefusal's, by default a [*ConstraintError] or a [*SyntaxError], and
// the octets beside it are nil. The octets of the empty text are empty and not nil.
func (f *Format) Parse(text string) ([]byte, error) { return parse(f, text, 0, len(text)) }

// ParseRange reads text[from:to] as [Format.Parse] reads a text. An index of a refusal counts from
// the start of text, and not from from. A range out of the text panics, before any of it is read.
func (f *Format) ParseRange(text string, from, to int) ([]byte, error) {
	return parse(f, text, from, to)
}

// ParseBytes reads text[from:to], ASCII octets, as [Format.Parse] reads a text. It judges the
// octets where they are, and counts their characters as UTF-8 decodes them, each maximal subpart
// of an ill-formed sequence one. An index counts octets from the start of text. A range out of the
// array panics, held to its length and not its capacity: every read of octets reads no octet past
// len(text), which the caller did not pass.
func (f *Format) ParseBytes(text []byte, from, to int) ([]byte, error) {
	return parse(f, text, from, to)
}

// TryParse reads text as [Format.Parse] does, and answers false where Parse refuses, with nil
// octets. It calls no refusal and makes no error, and judges no refused text twice.
func (f *Format) TryParse(text string) ([]byte, bool) { return tryParse(f, text, 0, len(text)) }

// TryParseRange reads text[from:to] as [Format.ParseRange] does, and answers false where it
// refuses.
func (f *Format) TryParseRange(text string, from, to int) ([]byte, bool) {
	return tryParse(f, text, from, to)
}

// TryParseBytes reads text[from:to] as [Format.ParseBytes] does, and answers false where it
// refuses.
func (f *Format) TryParseBytes(text []byte, from, to int) ([]byte, bool) {
	return tryParse(f, text, from, to)
}

func parseString[T text](f *Format, text T, from, to int) (string, error) {
	part := within(text, from, to)
	if j := judge(f, part); !j.ok() {
		return "", refuseRead(f, text, from, to, j)
	}
	return stringOf(part), nil
}

func tryParseString[T text](f *Format, text T, from, to int) (string, bool) {
	part := within(text, from, to)
	if _, ok := tried(f, part); !ok {
		return "", false
	}
	return stringOf(part), true
}

// ParseString reads text as [Format.Parse] does, judged by every option alike, and answers the text
// as it was given, the same string, with no octet decoded.
func (f *Format) ParseString(text string) (string, error) {
	return parseString(f, text, 0, len(text))
}

// ParseStringRange reads text[from:to] as [Format.ParseString] does, and answers that slice of the
// text.
func (f *Format) ParseStringRange(text string, from, to int) (string, error) {
	return parseString(f, text, from, to)
}

// ParseStringBytes reads text[from:to] as [Format.ParseString] does, and answers its octets as a
// new string.
func (f *Format) ParseStringBytes(text []byte, from, to int) (string, error) {
	return parseString(f, text, from, to)
}

// TryParseString reads text as [Format.ParseString] does, and answers false where it refuses.
func (f *Format) TryParseString(text string) (string, bool) {
	return tryParseString(f, text, 0, len(text))
}

// TryParseStringRange reads text[from:to] as [Format.ParseStringRange] does, and answers false
// where it refuses.
func (f *Format) TryParseStringRange(text string, from, to int) (string, bool) {
	return tryParseString(f, text, from, to)
}

// TryParseStringBytes reads text[from:to] as [Format.ParseStringBytes] does, and answers false
// where it refuses.
func (f *Format) TryParseStringBytes(text []byte, from, to int) (string, bool) {
	return tryParseString(f, text, from, to)
}

// Valid reports whether [Format.Parse] reads text. It makes nothing, allocates nothing, and calls
// no refusal. A text that it accepts is ASCII, so it judges the options from the text's size, and
// scans only a text that they admit.
func (f *Format) Valid(text string) bool { _, ok := tried(f, text); return ok }

// ValidRange reports whether [Format.ParseRange] reads text[from:to].
func (f *Format) ValidRange(text string, from, to int) bool {
	_, ok := tried(f, within(text, from, to))
	return ok
}

// ValidBytes reports whether [Format.ParseBytes] reads text[from:to].
func (f *Format) ValidBytes(text []byte, from, to int) bool {
	_, ok := tried(f, within(text, from, to))
	return ok
}

// room panics where dst holds fewer octets than the text, before any is written: the caller's
// destination is too short, which [Format.Count] would have told it.
func room(dst []byte, n int) {
	if len(dst) < n {
		panic(fmt.Sprintf("octets: the text holds %d octets, and the destination has room for %d", n, len(dst)))
	}
}

func parseInto[T text](f *Format, dst []byte, text T, from, to int) (int, error) {
	part := within(text, from, to)
	j := judge(f, part)
	if !j.ok() {
		return 0, refuseRead(f, text, from, to, j)
	}
	room(dst, j.count)
	decodeText(f.encoding.spec(), dst[:j.count], part)
	return j.count, nil
}

func tryParseInto[T text](f *Format, dst []byte, text T, from, to int) (int, bool) {
	part := within(text, from, to)
	n, ok := tried(f, part)
	if !ok {
		return 0, false
	}
	room(dst, n)
	decodeText(f.encoding.spec(), dst[:n], part)
	return n, true
}

// ParseInto reads text as [Format.Parse] does, and writes its octets into dst from its start, in
// place of a new slice, and answers their number: dst[:n] holds them. The text is judged whole
// before an octet is written, so a refused read writes nothing. A dst too short for the octets of
// a text that is read panics, before anything is written; [Format.Count] says how many a text
// holds, so that dst can be sized first. A caller who writes from an offset passes dst[offset:].
func (f *Format) ParseInto(dst []byte, text string) (int, error) {
	return parseInto(f, dst, text, 0, len(text))
}

// ParseIntoRange reads text[from:to] into dst as [Format.ParseInto] reads a text.
func (f *Format) ParseIntoRange(dst []byte, text string, from, to int) (int, error) {
	return parseInto(f, dst, text, from, to)
}

// ParseIntoBytes reads the octets text[from:to] into dst as [Format.ParseInto] reads a text. The
// two must not overlap.
func (f *Format) ParseIntoBytes(dst, text []byte, from, to int) (int, error) {
	return parseInto(f, dst, text, from, to)
}

// TryParseInto reads text into dst as [Format.ParseInto] does, and answers false where it refuses,
// with nothing written. A dst too short for a text that is read panics, as it does there.
func (f *Format) TryParseInto(dst []byte, text string) (int, bool) {
	return tryParseInto(f, dst, text, 0, len(text))
}

// TryParseIntoRange reads text[from:to] into dst as [Format.ParseIntoRange] does, and answers false
// where it refuses.
func (f *Format) TryParseIntoRange(dst []byte, text string, from, to int) (int, bool) {
	return tryParseInto(f, dst, text, from, to)
}

// TryParseIntoBytes reads the octets text[from:to] into dst as [Format.ParseIntoBytes] does, and
// answers false where it refuses.
func (f *Format) TryParseIntoBytes(dst, text []byte, from, to int) (int, bool) {
	return tryParseInto(f, dst, text, from, to)
}

// Count answers the number of octets that text holds if the format reads it, known from its length
// and its padding alone, unread, so that a destination can be sized for [Format.ParseInto]; and
// false where those already refuse it. Under AllowMissingPadding a last quantum short of its
// padding is counted as the quantum padded. The options are not judged, and a text counted may
// still be refused.
func (f *Format) Count(text string) (int, bool) { return count(f.spec(), text, f.missing) }

// CountRange answers [Format.Count] of text[from:to].
func (f *Format) CountRange(text string, from, to int) (int, bool) {
	return count(f.spec(), within(text, from, to), f.missing)
}

// CountBytes answers [Format.Count] of the octets text[from:to].
func (f *Format) CountBytes(text []byte, from, to int) (int, bool) {
	return count(f.spec(), within(text, from, to), f.missing)
}

func parseValue[T text, V any](f *Format, text T, from, to int, value func(octets []byte) V) (V, error) {
	if value == nil {
		panic("octets: the value function is nil")
	}
	octets, err := parse(f, text, from, to)
	if err != nil {
		var zero V
		return zero, err
	}
	return value(octets), nil
}

func tryParseValue[T text, V any](f *Format, text T, from, to int, value func(octets []byte) V) (V, bool) {
	if value == nil {
		panic("octets: the value function is nil")
	}
	octets, ok := tryParse(f, text, from, to)
	if !ok {
		var zero V
		return zero, false
	}
	return value(octets), true
}

// ParseValue reads text as [Format.Parse] does, and answers what the function makes of the octets:
// a new slice of exactly their number, which is the caller's to keep. It is called once, after the
// whole text is judged, and never for a text refused; what it answers is the read's. Beside a
// refusal the value is V's zero.
func ParseValue[V any](f *Format, text string, value func(octets []byte) V) (V, error) {
	return parseValue(f, text, 0, len(text), value)
}

// ParseValueRange reads text[from:to] as [ParseValue] reads a text.
func ParseValueRange[V any](f *Format, text string, from, to int, value func(octets []byte) V) (V, error) {
	return parseValue(f, text, from, to, value)
}

// ParseValueBytes reads the octets text[from:to] as [ParseValue] reads a text.
func ParseValueBytes[V any](f *Format, text []byte, from, to int, value func(octets []byte) V) (V, error) {
	return parseValue(f, text, from, to, value)
}

// TryParseValue reads text as [ParseValue] does, and answers false where it refuses, never calling
// the function then.
func TryParseValue[V any](f *Format, text string, value func(octets []byte) V) (V, bool) {
	return tryParseValue(f, text, 0, len(text), value)
}

// TryParseValueRange reads text[from:to] as [ParseValueRange] does, and answers false where it
// refuses.
func TryParseValueRange[V any](f *Format, text string, from, to int, value func(octets []byte) V) (V, bool) {
	return tryParseValue(f, text, from, to, value)
}

// TryParseValueBytes reads the octets text[from:to] as [ParseValueBytes] does, and answers false
// where it refuses.
func TryParseValueBytes[V any](f *Format, text []byte, from, to int, value func(octets []byte) V) (V, bool) {
	return tryParseValue(f, text, from, to, value)
}

// Append appends the text of the octets in the format's encoding to dst, and answers the longer
// slice: padded where the encoding pads, also under AllowMissingPadding, base32 in upper case and
// base16 in lower case, and the bits after the last octet zero, which the format's read reads back
// as the same octets. The number of octets is held to the format's options, as a read's is, so
// [Standard] refuses more than 16 MiB, through the WriteRefusal's Length, handed no octets. A
// refused write answers dst unchanged, with nothing written past its length either, and the
// refusal's error. Every octet has a text, so nothing else is refused. dst and octets must not
// overlap.
func (f *Format) Append(dst, octets []byte) ([]byte, error) {
	f.spec()
	if c := f.limits.judge(len(octets)); c != "" {
		if f.write == nil {
			return dst, &ConstraintError{Constraint: c, Count: int64(len(octets)), Bound: f.limits.bound(c)}
		}
		return dst, answered(f.write.Length(f, c, int64(len(octets)), f.limits.bound(c)), "WriteRefusal", "Length")
	}
	return f.encoding.appendText(dst, octets), nil
}

// Writable reports whether [Format.Append] writes the octets: whether the options admit their
// number. It makes nothing and calls no refusal.
func (f *Format) Writable(octets []byte) bool {
	f.spec()
	return f.limits.judge(len(octets)) == ""
}

// AppendString appends text as it is to dst, where [Format.ParseString] reads it, and refuses it
// where that read does, for the same reason at the same index, or the same constraint and count,
// through the WriteRefusal: its Length, handed no text, or its Syntax, handed the caller's own
// string. A refused write answers dst unchanged.
func (f *Format) AppendString(dst []byte, text string) ([]byte, error) {
	j := judge(f, text)
	if j.ok() {
		return append(dst, text...), nil
	}
	if f.write == nil {
		if j.constraint != "" {
			return dst, &ConstraintError{Constraint: j.constraint, Count: int64(j.count), Bound: f.limits.bound(j.constraint)}
		}
		return dst, &SyntaxError{Reason: j.reason, Index: j.index, length: j.length}
	}
	if j.constraint != "" {
		return dst, answered(f.write.Length(f, j.constraint, int64(j.count), f.limits.bound(j.constraint)),
			"WriteRefusal", "Length")
	}
	return dst, answered(f.write.Syntax(text, f, j.reason, j.index), "WriteRefusal", "Syntax")
}

// WritableString reports whether [Format.AppendString] writes text, which is where [Format.Valid]
// reads it.
func (f *Format) WritableString(text string) bool { return f.Valid(text) }
