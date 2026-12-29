package octets_test

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"

	octets "ltr8.io/bytes"
)

// generatedFormat makes a format of random options, and answers nil where they make none.
func generatedFormat(r *rand.Rand) *octets.Format {
	figure := func() *int64 {
		if r.IntN(2) == 0 {
			return nil
		}
		return new(int64(r.IntN(12)))
	}
	f, err := octets.NewFormat(octets.Options{Encoding: octets.Encodings()[r.IntN(4)], MinLength: figure(),
		MaxLength: figure(), Length: figure(), AllowMissingPadding: r.IntN(3) == 0})
	if err != nil {
		return nil
	}
	return f
}

// generatedText is a text of the format's encoding with one thing changed, or not, or one made of
// pieces that a text goes wrong with: characters beyond U+FFFF and octets that are no UTF-8 among
// them.
func generatedText(r *rand.Rand, e octets.Encoding) string {
	pieces := []string{"A", "Q", "z", "0", "7", "+", "/", "-", "_", "=", "==", "$", " ", "\n", "\u00e9",
		"\U0001F600", "\xff", "\x80", "\xe2\x82", "\xed\xa0\x80", "TWFu", "MY======", "6f"}
	if r.IntN(2) == 0 {
		raw := make([]byte, r.IntN(12))
		for i := range raw {
			raw[i] = byte(r.Uint32())
		}
		text := textOf(e, raw)
		if r.IntN(2) == 0 && text != "" {
			i := r.IntN(len(text))
			text = text[:i] + pieces[r.IntN(len(pieces))] + text[i+1:]
		}
		if r.IntN(4) == 0 {
			text = strings.TrimRight(text, "=")
		}
		return text
	}
	var b strings.Builder
	for range r.IntN(10) {
		b.WriteString(pieces[r.IntN(len(pieces))])
	}
	return b.String()
}

// The checks do no refusal's work: Valid, ValidRange, ValidBytes, Writable and WritableString
// answer true exactly where the read or the write of the same text or octets answers, under
// generated options, over generated texts and octets, and each allocates nothing.
func TestTheChecksAnswerExactlyWhereTheReadsAndWritesDo(t *testing.T) {
	r := rand.New(rand.NewPCG(31, 4648))
	asked, read, written := 0, 0, 0
	for range 100000 {
		f := generatedFormat(r)
		if f == nil {
			continue
		}
		asked++
		text := generatedText(r, f.Encoding())
		before, after := "\U0001F600~", "=\xff"
		padded := before + text + after
		from, to := len(before), len(before)+len(text)
		array := []byte(padded)
		_, err := f.Parse(text)
		ok := err == nil
		if ok {
			read++
		}
		_, errRange := f.ParseRange(padded, from, to)
		_, errBytes := f.ParseBytes(array, from, to)
		_, errString := f.AppendString(nil, text)
		for name, check := range map[string]bool{
			"ValidRange vs ParseRange":   f.ValidRange(padded, from, to) == (errRange == nil),
			"ValidBytes vs ParseBytes":   f.ValidBytes(array, from, to) == (errBytes == nil),
			"Valid vs Parse":             f.Valid(text) == ok,
			"WritableString vs Append":   f.WritableString(text) == (errString == nil),
			"the forms answer one thing": (errRange == nil) == ok && (errBytes == nil) == ok,
		} {
			if !check {
				t.Fatalf("%q, %+v: %s parts", text, f, name)
			}
		}
		raw := make([]byte, r.IntN(14))
		for i := range raw {
			raw[i] = byte(r.Uint32())
		}
		out, err := f.Append(nil, raw)
		if f.Writable(raw) != (err == nil) {
			t.Fatalf("%x, %+v: Writable is %v and Append %q, %v", raw, f, f.Writable(raw), out, err)
		}
		if err == nil {
			written++
		}
	}
	t.Logf("%d formats asked, %d texts read and %d octets written", asked, read, written)
	if asked < 50000 || read < 5000 || read > asked-5000 || written < 5000 || written > asked-5000 {
		t.Errorf("%d formats asked, %d texts read and %d octets written", asked, read, written)
	}

	// No check allocates, of a text read, refused for its form or for its length, beyond ASCII or
	// no UTF-8, or of octets written or refused.
	f, err := octets.NewFormat(octets.Options{MinLength: new(int64(1)), MaxLength: new(int64(30))})
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("these octets, more than thirty of them")
	for _, text := range []string{"TWFu", "TWFu\U0001F600AAA", "TW\xe2\x82=", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ""} {
		array := []byte(text)
		for name, check := range map[string]func(){
			"Valid":          func() { f.Valid(text) },
			"ValidRange":     func() { f.ValidRange(text, 0, len(text)) },
			"ValidBytes":     func() { f.ValidBytes(array, 0, len(array)) },
			"WritableString": func() { f.WritableString(text) },
			"Writable":       func() { f.Writable(raw[:len(text)%len(raw)]) },
		} {
			if n := testing.AllocsPerRun(20, check); n != 0 {
				t.Errorf("%s of %q allocates %v times", name, text, n)
			}
		}
	}
}

// figures is a caller's refusal that keeps no state, so that it may be shared as a format is.
type figures struct{}

func (figures) Syntax(text string, from, to int, f *octets.Format, r octets.Reason, i int) error {
	return fmt.Errorf("read [%d, %d): %s at %d", from, to, r, i)
}

func (figures) Length(text string, from, to int, f *octets.Format, c octets.Constraint, count, bound int64) error {
	return fmt.Errorf("read [%d, %d): %s, %d of %d", from, to, c, count, bound)
}

type writeFigures struct{}

func (writeFigures) Syntax(text string, f *octets.Format, r octets.Reason, i int) error {
	return fmt.Errorf("write: %s at %d", r, i)
}

func (writeFigures) Length(f *octets.Format, c octets.Constraint, count, bound int64) error {
	return fmt.Errorf("write: %s, %d of %d", c, count, bound)
}

// A format is immutable and safe for concurrent use: eight goroutines that read and write through
// one format, the standard one and one of options and a caller's refusals, answer what one did
// alone. Run with -race, the detector holds that no read or write changes what the format holds.
// Two formats made of the same options are two formats, each equal to itself alone, as two
// pointers are, and answer alike.
func TestAFormatIsSafeForConcurrentUse(t *testing.T) {
	own, err := octets.NewFormat(octets.Options{Encoding: octets.Base64URL, MinLength: new(int64(1)),
		MaxLength: new(int64(9)), AllowMissingPadding: true, ReadRefusal: figures{}, WriteRefusal: writeFigures{}})
	if err != nil {
		t.Fatal(err)
	}
	formats := []*octets.Format{octets.Standard, octets.StandardBase32, own}
	r := rand.New(rand.NewPCG(5, 4648))
	type question struct {
		f    *octets.Format
		text string
		raw  []byte
	}
	var questions []question
	for range 300 {
		f := formats[r.IntN(len(formats))]
		raw := make([]byte, r.IntN(12))
		for i := range raw {
			raw[i] = byte(r.Uint32())
		}
		questions = append(questions, question{f, generatedText(r, f.Encoding()), raw})
	}
	answer := func(q question) string {
		got, err := q.f.Parse(q.text)
		padded := "\u00e9" + q.text + "$"
		ranged, errRange := q.f.ParseRange(padded, 2, 2+len(q.text))
		of, errBytes := q.f.ParseBytes([]byte(padded), 2, 2+len(q.text))
		n, ok := q.f.Count(q.text)
		out, errOut := q.f.Append([]byte("ab"), q.raw)
		text, errText := q.f.AppendString(nil, q.text)
		return fmt.Sprintf("%x %v | %x %v | %x %v | %v | %d %v | %q %v %v | %q %v %v", got, err, ranged, errRange,
			of, errBytes, q.f.Valid(q.text), n, ok, out, errOut, q.f.Writable(q.raw), text, errText,
			q.f.WritableString(q.text))
	}
	want := make([]string, len(questions))
	for i, q := range questions {
		want[i] = answer(q)
	}
	var group sync.WaitGroup
	for g := range 8 {
		group.Go(func() {
			for round := range 20 {
				for i := range questions {
					// Each goroutine asks in an order of its own, so that they meet in each.
					j := (i*(g+1) + round) % len(questions)
					if got := answer(questions[j]); got != want[j] {
						t.Errorf("goroutine %d: %q answers %s, and alone %s", g, questions[j].text, got, want[j])
						return
					}
				}
			}
		})
	}
	group.Wait()

	options := octets.Options{Encoding: octets.Base32, Length: new(int64(5))}
	a, errA := octets.NewFormat(options)
	b, errB := octets.NewFormat(options)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	if a == b || a != a || octets.Standard == own {
		t.Error("two formats of the same options are one, or a format is not itself")
	}
	for _, text := range []string{"AAAAAAAA", "AAAA====", "aaaaaaaa", ""} {
		x, errX := a.Parse(text)
		y, errY := b.Parse(text)
		if !bytes.Equal(x, y) || fmt.Sprint(errX) != fmt.Sprint(errY) {
			t.Errorf("%q: the two answer %x, %v and %x, %v", text, x, errX, y, errY)
		}
	}
}

// Nothing of the caller's is kept or changed. A read of octets keeps no reference into the array:
// what it answered, and what a caller's refusal was handed, stay as they were when the array is
// written over. A write leaves the destination below its length as it was, and the octets it was
// given.
func TestAReadKeepsNothingOfTheArray(t *testing.T) {
	text := "\U0001F600TWFuTWE=$"
	array := []byte(text)
	from, to := len("\U0001F600"), len(text)-1
	f := octets.Standard
	got, err := f.ParseBytes(array, from, to)
	quiet, ok := f.TryParseBytes(array, from, to)
	s, errS := f.ParseStringBytes(array, from, to)
	quietS, okS := f.TryParseStringBytes(array, from, to)
	value, errV := octets.ParseValueBytes(f, array, from, to, func(o []byte) []byte { return o })
	dst := make([]byte, 5)
	n, errInto := f.ParseIntoBytes(dst, array, from, to)
	if err != nil || !ok || errS != nil || !okS || errV != nil || errInto != nil || n != 5 {
		t.Fatal(err, ok, errS, okS, errV, errInto, n)
	}
	h := &keeps{}
	g, err := octets.NewFormat(octets.Options{ReadRefusal: h})
	if err != nil {
		t.Fatal(err)
	}
	refusedArray := []byte(text + "TWFu")
	if _, err := g.ParseBytes(refusedArray, from, len(refusedArray)); !errors.Is(err, errOwn) {
		t.Fatalf("%v", err)
	}
	handedText := h.text
	for i := range array {
		array[i] = 'X'
	}
	for i := range refusedArray {
		refusedArray[i] = 'X'
	}
	for name, kept := range map[string]bool{
		"ParseBytes":          string(got) == "ManMa",
		"TryParseBytes":       string(quiet) == "ManMa",
		"ParseStringBytes":    s == "TWFuTWE=",
		"TryParseStringBytes": quietS == "TWFuTWE=",
		"ParseValueBytes":     string(value) == "ManMa",
		"ParseIntoBytes":      string(dst) == "ManMa",
		"the refusal's text":  handedText == text+"TWFu",
	} {
		if !kept {
			t.Errorf("%s answers what the array holds after the read", name)
		}
	}

	// A write appends after the destination's length, and changes nothing below it, nor the octets.
	raw := []byte("Man")
	for name, write := range map[string]func([]byte) ([]byte, error){
		"Append":       func(dst []byte) ([]byte, error) { return f.Append(dst, raw) },
		"AppendString": func(dst []byte) ([]byte, error) { return f.AppendString(dst, "TWFu") },
	} {
		dst := make([]byte, 3, 16)
		copy(dst, "ab=")
		out, err := write(dst)
		if err != nil || string(out) != "ab=TWFu" || string(dst) != "ab=" || &out[0] != &dst[0] {
			t.Errorf("%s: %q, %v, and the destination is %q", name, out, err, dst)
		}
	}
	if string(raw) != "Man" {
		t.Errorf("the octets written are now %q", raw)
	}
}

// keeps is a caller's refusal that keeps the very text it is handed.
type keeps struct{ text string }

func (k *keeps) Syntax(text string, _, _ int, _ *octets.Format, _ octets.Reason, _ int) error {
	k.text = text
	return errOwn
}

func (k *keeps) Length(text string, _, _ int, _ *octets.Format, _ octets.Constraint, _, _ int64) error {
	k.text = text
	return errOwn
}

// typedNil is a caller's refusal whose methods take a nil receiver.
type typedNil struct{}

var errTypedNil = errors.New("a typed nil's own")

func (*typedNil) Syntax(string, int, int, *octets.Format, octets.Reason, int) error {
	return errTypedNil
}

func (*typedNil) Length(string, int, int, *octets.Format, octets.Constraint, int64, int64) error {
	return errTypedNil
}

// What a caller hands is not trusted, and nothing of it panics but the zero Format and a range out
// of the text, which their own tests hold: no octets and a nil array are no octets, a text that is
// no UTF-8 is refused as the read refuses it, an error made by a struct literal of any fields has a
// message, and an interface that holds a nil pointer is the caller's refusal, which is called, as
// Go calls a method of a nil pointer, and is not the library's own.
func TestWhatACallerHandsIsNotTrusted(t *testing.T) {
	for _, raw := range [][]byte{nil, {}} {
		out, err := octets.Standard.Append(nil, raw)
		if err != nil || len(out) != 0 || !octets.Standard.Writable(raw) {
			t.Errorf("%#v: %q, %v", raw, out, err)
		}
		out, err = octets.Standard.Append([]byte("ab"), raw)
		if err != nil || string(out) != "ab" {
			t.Errorf("%#v after ab: %q, %v", raw, out, err)
		}
		f, err := octets.NewFormat(octets.Options{MinLength: new(int64(1))})
		if err != nil {
			t.Fatal(err)
		}
		want := octets.ConstraintError{Constraint: octets.ConstraintMinLength, Count: 0, Bound: 1}
		if out, err := f.Append([]byte("ab"), raw); string(out) != "ab" || !isConstraint(err, want) || f.Writable(raw) {
			t.Errorf("%#v under a MinLength: %q, %v", raw, out, err)
		}
	}
	for _, array := range [][]byte{nil, {}} {
		got, err := octets.Standard.ParseBytes(array, 0, 0)
		if err != nil || got == nil || len(got) != 0 || !octets.Standard.ValidBytes(array, 0, 0) {
			t.Errorf("%#v: %#v, %v", array, got, err)
		}
	}
	for _, text := range []string{"TWF\xff", "\xed\xa0\x80A", "TW\xe2\x82"} {
		_, read := octets.Standard.Parse(text)
		out, write := octets.Standard.AppendString([]byte("ab"), text)
		if read == nil || fmt.Sprint(read) != fmt.Sprint(write) || string(out) != "ab" ||
			octets.Standard.WritableString(text) {
			t.Errorf("%q: read %v, write %q, %v", text, read, out, write)
		}
	}
	for _, err := range []error{
		&octets.SyntaxError{}, &octets.SyntaxError{Reason: "NONE", Index: -9},
		&octets.SyntaxError{Reason: octets.ReasonLength, Index: 3},
		&octets.ConstraintError{}, &octets.ConstraintError{Constraint: "None", Count: -1, Bound: -5},
	} {
		if err.Error() == "" {
			t.Errorf("%#v has no message", err)
		}
	}
	var nilRefusal *typedNil
	f, err := octets.NewFormat(octets.Options{ReadRefusal: nilRefusal})
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"TQ", "$$$$"} {
		if _, err := f.Parse(text); err != errTypedNil {
			t.Errorf("%q through a typed nil: %v", text, err)
		}
	}
}

func isConstraint(err error, want octets.ConstraintError) bool {
	got, ok := err.(*octets.ConstraintError)
	return ok && *got == want
}

// An index and a count are compared exactly, in octets of the text read, past a character beyond
// U+FFFF and a part that is no UTF-8 before the fault: base32 judges its run of "=" before its
// characters, so its PADDING stands after them, and an option of length counts the octets that
// the text's code points hold, each maximal subpart of an ill-formed sequence one. Every form of
// a read and the write of a text answer alike, and a caller's refusal is handed the same figures,
// its index counted from the start of the text it is handed.
func TestAnIndexAndACountPastACharacterBeyondUFFFFAndOctetsThatAreNoUTF8(t *testing.T) {
	for _, tc := range []struct {
		options octets.Options
		text    string
		want    error
	}{
		{octets.Options{Encoding: octets.Base32}, "\U0001F600\xe2\x82AAAA==",
			&octets.SyntaxError{Reason: octets.ReasonPadding, Index: 10}},
		{octets.Options{Encoding: octets.Base32}, "\xed\xa0\x80\U0001F600AA==",
			&octets.SyntaxError{Reason: octets.ReasonPadding, Index: 9}},
		{octets.Options{Encoding: octets.Base32, MaxLength: new(int64(0))}, "\U0001F600\xe2\x82AAAA==",
			&octets.ConstraintError{Constraint: octets.ConstraintMaxLength, Count: 3, Bound: 0}},
		{octets.Options{Encoding: octets.Base16, MaxLength: new(int64(1))}, "\U0001F600\xe2\x82AB",
			&octets.ConstraintError{Constraint: octets.ConstraintMaxLength, Count: 2, Bound: 1}},
		{octets.Options{Length: new(int64(1))}, "\U0001F600\xed\xa0\x80A",
			&octets.ConstraintError{Constraint: octets.ConstraintLength, Count: 3, Bound: 1}},
		{octets.Options{AllowMissingPadding: true, MinLength: new(int64(4))}, "\U0001F600\xffA=",
			&octets.ConstraintError{Constraint: octets.ConstraintMinLength, Count: 2, Bound: 4}},
	} {
		f, err := octets.NewFormat(tc.options)
		if err != nil {
			t.Fatal(err)
		}
		before := "\u00e9\U0001F600~"
		padded := before + tc.text + "=\xff"
		from, to := len(before), len(before)+len(tc.text)
		shifted := tc.want
		if s, ok := tc.want.(*octets.SyntaxError); ok {
			shifted = &octets.SyntaxError{Reason: s.Reason, Index: s.Index + from}
		}
		for name, read := range map[string]struct {
			err  error
			want error
		}{
			"Parse":            {errorOf(f.Parse(tc.text)), tc.want},
			"ParseRange":       {errorOf(f.ParseRange(padded, from, to)), shifted},
			"ParseBytes":       {errorOf(f.ParseBytes([]byte(padded), from, to)), shifted},
			"ParseString":      {errorOf(f.ParseString(tc.text)), tc.want},
			"ParseStringRange": {errorOf(f.ParseStringRange(padded, from, to)), shifted},
			"ParseIntoBytes":   {errorOf(f.ParseIntoBytes(make([]byte, 8), []byte(padded), from, to)), shifted},
			"AppendString":     {errorOf(f.AppendString(nil, tc.text)), tc.want},
		} {
			if fmt.Sprintf("%#v", read.err) != fmt.Sprintf("%#v", read.want) {
				t.Errorf("%s of %q: %#v, want %#v", name, tc.text, read.err, read.want)
			}
		}
		o := tc.options
		o.ReadRefusal = figures{}
		g, err := octets.NewFormat(o)
		if err != nil {
			t.Fatal(err)
		}
		var want string
		switch w := shifted.(type) {
		case *octets.SyntaxError:
			want = fmt.Sprintf("read [%d, %d): %s at %d", from, to, w.Reason, w.Index)
		case *octets.ConstraintError:
			want = fmt.Sprintf("read [%d, %d): %s, %d of %d", from, to, w.Constraint, w.Count, w.Bound)
		}
		for name, err := range map[string]error{
			"ParseRange": errorOf(g.ParseRange(padded, from, to)),
			"ParseBytes": errorOf(g.ParseBytes([]byte(padded), from, to)),
		} {
			if fmt.Sprint(err) != want {
				t.Errorf("a caller's refusal of %s of %q: %v, want %s", name, tc.text, err, want)
			}
		}
	}
}

// errorOf is the error of a call that answers two things.
func errorOf[T any](_ T, err error) error { return err }
