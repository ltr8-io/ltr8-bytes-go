package octets_test

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	octets "ltr8.io/bytes"
)

// handed records what a caller's refusal is handed, and answers an error of its own.
type handed struct {
	calls []string
}

var errOwn = errors.New("the caller's own")

func (h *handed) Syntax(text string, from, to int, f *octets.Format, r octets.Reason, i int) error {
	h.calls = append(h.calls, fmt.Sprintf("read Syntax %q %d %d %v %s %d", text, from, to, f.Encoding(), r, i))
	return errOwn
}

func (h *handed) Length(text string, from, to int, f *octets.Format, c octets.Constraint, count, bound int64) error {
	h.calls = append(h.calls, fmt.Sprintf("read Length %q %d %d %v %s %d %d", text, from, to, f.Encoding(), c, count, bound))
	return errOwn
}

// writes records what a caller's write refusal is handed.
type writes struct{ h *handed }

func (w writes) Syntax(text string, f *octets.Format, r octets.Reason, i int) error {
	w.h.calls = append(w.h.calls, fmt.Sprintf("write Syntax %q %v %s %d", text, f.Encoding(), r, i))
	return errOwn
}

func (w writes) Length(f *octets.Format, c octets.Constraint, count, bound int64) error {
	w.h.calls = append(w.h.calls, fmt.Sprintf("write Length %v %s %d %d", f.Encoding(), c, count, bound))
	return errOwn
}

func recording(t *testing.T, o octets.Options) (*octets.Format, *handed) {
	t.Helper()
	h := &handed{}
	o.ReadRefusal, o.WriteRefusal = h, writes{h}
	f, err := octets.NewFormat(o)
	if err != nil {
		t.Fatal(err)
	}
	return f, h
}

// A caller's refusal is handed what the shape says, and its error is what the read or the write
// returns, unwrapped: a read's the text given and its range, an index from the text's start, and
// the length's count and bound, and a read of octets the array up to the range's end; a write's
// the text it would write, never the octets, and no text for a length. A read refused for its
// length names no place, and its index is -1 in every form.
func TestACallersRefusalIsHandedWhatItSays(t *testing.T) {
	f, h := recording(t, octets.Options{MinLength: new(int64(1)), MaxLength: new(int64(6))})
	g, k := recording(t, octets.Options{Encoding: octets.Base64URL, AllowMissingPadding: true, MaxLength: new(int64(3))})
	hexed := func(o []byte) string { return fmt.Sprintf("%x", o) }
	for _, tc := range []struct {
		name string
		call func() error
		h    *handed
		want string
	}{
		{"Parse", func() error { _, err := f.Parse("Zm9v$mFy"); return err }, h,
			`read Syntax "Zm9v$mFy" 0 8 base64 CHARACTER 4`},
		{"Parse, a length", func() error { _, err := f.Parse("Zm9vY"); return err }, h,
			`read Syntax "Zm9vY" 0 5 base64 LENGTH -1`},
		{"ParseRange", func() error { _, err := f.ParseRange("x:Zm9v$mFy;", 2, 10); return err }, h,
			`read Syntax "x:Zm9v$mFy;" 2 10 base64 CHARACTER 6`},
		{"ParseRange, a length", func() error { _, err := f.ParseRange("x:Zm9vY;", 2, 7); return err }, h,
			`read Syntax "x:Zm9vY;" 2 7 base64 LENGTH -1`},
		{"ParseBytes", func() error { _, err := f.ParseBytes([]byte("x:Zm9v$mFy;"), 2, 10); return err }, h,
			`read Syntax "x:Zm9v$mFy" 2 10 base64 CHARACTER 6`},
		{"ParseBytes, a maximum", func() error { _, err := f.ParseBytes([]byte("Zm9vYmFyYg==!!"), 0, 12); return err }, h,
			`read Length "Zm9vYmFyYg==" 0 12 base64 MaxLength 7 6`},
		{"ParseRange, a minimum", func() error { _, err := f.ParseRange("x:;", 2, 2); return err }, h,
			`read Length "x:;" 2 2 base64 MinLength 0 1`},
		{"ParseString, a maximum", func() error { _, err := f.ParseString("Zm9vYmFyYg=="); return err }, h,
			`read Length "Zm9vYmFyYg==" 0 12 base64 MaxLength 7 6`},
		{"ParseStringBytes", func() error { _, err := f.ParseStringBytes([]byte("Zm9vYm=yYg==;;"), 4, 12); return err }, h,
			`read Syntax "Zm9vYm=yYg==" 4 12 base64 PADDING 6`},
		{"ParseInto", func() error { _, err := f.ParseInto(nil, "Zm=v"); return err }, h,
			`read Syntax "Zm=v" 0 4 base64 PADDING 2`},
		{"ParseIntoRange", func() error { _, err := f.ParseIntoRange(nil, "..Zm=v", 2, 6); return err }, h,
			`read Syntax "..Zm=v" 2 6 base64 PADDING 4`},
		{"ParseIntoBytes", func() error { _, err := f.ParseIntoBytes(nil, []byte("..Zm=v.."), 2, 6); return err }, h,
			`read Syntax "..Zm=v" 2 6 base64 PADDING 4`},
		{"ParseValue", func() error { _, err := octets.ParseValue(f, "Zg==Zg==", hexed); return err }, h,
			`read Syntax "Zg==Zg==" 0 8 base64 TRAILING 4`},
		{"ParseValueRange", func() error { _, err := octets.ParseValueRange(f, "-Zg==Zg==", 1, 9, hexed); return err }, h,
			`read Syntax "-Zg==Zg==" 1 9 base64 TRAILING 5`},
		{"ParseValueBytes", func() error { _, err := octets.ParseValueBytes(f, []byte("-Zg=A-"), 1, 5, hexed); return err }, h,
			`read Syntax "-Zg=A" 1 5 base64 PADDING 3`},
		{"Parse of a short quantum", func() error { _, err := g.Parse("Zm9vYg"); return err }, k,
			`read Length "Zm9vYg" 0 6 base64url MaxLength 4 3`},
		{"Parse of a short quantum, a length", func() error { _, err := g.Parse("Zm9vY"); return err }, k,
			`read Syntax "Zm9vY" 0 5 base64url LENGTH -1`},
		{"Append, a maximum", func() error { _, err := f.Append(nil, make([]byte, 7)); return err }, h,
			`write Length base64 MaxLength 7 6`},
		{"Append, a minimum", func() error { _, err := f.Append(nil, nil); return err }, h,
			`write Length base64 MinLength 0 1`},
		{"Append of a format of missing padding", func() error { _, err := g.Append(nil, []byte{1, 2, 3, 4}); return err }, k,
			`write Length base64url MaxLength 4 3`},
		{"AppendString", func() error { _, err := f.AppendString(nil, "Zm9v$mFy"); return err }, h,
			`write Syntax "Zm9v$mFy" base64 CHARACTER 4`},
		{"AppendString, a length", func() error { _, err := f.AppendString(nil, "Zm9"); return err }, h,
			`write Syntax "Zm9" base64 LENGTH -1`},
		{"AppendString, a maximum", func() error { _, err := f.AppendString(nil, "Zm9vYmFyYg=="); return err }, h,
			`write Length base64 MaxLength 7 6`},
	} {
		tc.h.calls = nil
		if err := tc.call(); err != errOwn || len(tc.h.calls) != 1 || tc.h.calls[0] != tc.want {
			t.Errorf("%s: %v, handed %q, want %q", tc.name, err, tc.h.calls, tc.want)
		}
	}
	// A write refused through the caller's refusal answers the destination as it was.
	dst := []byte("ab")
	if out, err := f.Append(dst, make([]byte, 7)); err != errOwn || string(out) != "ab" || len(out) != 2 {
		t.Errorf("Append: %q, %v", out, err)
	}
	if out, err := f.AppendString(dst, "Zm9v$mFy"); err != errOwn || string(out) != "ab" || len(out) != 2 {
		t.Errorf("AppendString: %q, %v", out, err)
	}
	if out, err := f.AppendString(dst, "Zm9vYmFyYg=="); err != errOwn || string(out) != "ab" || len(out) != 2 {
		t.Errorf("AppendString of a length: %q, %v", out, err)
	}
}

// The quiet reads and the checks call no refusal, and neither does a read or a write that
// succeeds, nor a count.
func TestTheQuietReadsCallNoRefusal(t *testing.T) {
	f, h := recording(t, octets.Options{MaxLength: new(int64(4))})
	hexed := func(o []byte) string { return fmt.Sprintf("%x", o) }
	dst := make([]byte, 16)
	for _, text := range []string{"Z", "Zm9v$mFy", "Zm9vYmFy", "Zg==Zg==", "\xff\xff\xff\xff", "\u00e9\u00e9"} {
		array := []byte(text)
		f.TryParse(text)
		f.TryParseRange(text, 0, len(text))
		f.TryParseBytes(array, 0, len(text))
		f.TryParseString(text)
		f.TryParseStringRange(text, 0, len(text))
		f.TryParseStringBytes(array, 0, len(text))
		f.TryParseInto(dst, text)
		f.TryParseIntoRange(dst, text, 0, len(text))
		f.TryParseIntoBytes(dst, array, 0, len(text))
		octets.TryParseValue(f, text, hexed)
		octets.TryParseValueRange(f, text, 0, len(text), hexed)
		octets.TryParseValueBytes(f, array, 0, len(text), hexed)
		f.Valid(text)
		f.ValidRange(text, 0, len(text))
		f.ValidBytes(array, 0, len(text))
		f.WritableString(text)
		f.Writable(array)
		f.Count(text)
		f.CountRange(text, 0, len(text))
		f.CountBytes(array, 0, len(text))
	}
	if _, err := f.Parse("Zm9v"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Append(nil, []byte("foo")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.AppendString(nil, "Zm9v"); err != nil {
		t.Fatal(err)
	}
	if len(h.calls) != 0 {
		t.Errorf("a refusal was called: %q", h.calls)
	}
}

// nilRefusal answers nil, which is the caller's fault.
type nilRefusal struct{}

func (nilRefusal) Syntax(string, int, int, *octets.Format, octets.Reason, int) error {
	return nil
}

func (nilRefusal) Length(string, int, int, *octets.Format, octets.Constraint, int64, int64) error {
	return nil
}

type nilWrite struct{}

func (nilWrite) Syntax(string, *octets.Format, octets.Reason, int) error { return nil }

func (nilWrite) Length(*octets.Format, octets.Constraint, int64, int64) error { return nil }

// A refusal that answers a nil error panics, naming its method: a nil error would be a success.
func TestARefusalThatAnswersNilPanics(t *testing.T) {
	f, err := octets.NewFormat(octets.Options{MaxLength: new(int64(3)), ReadRefusal: nilRefusal{}, WriteRefusal: nilWrite{}})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		call func()
		want string
	}{
		"a read's syntax":   {func() { _, _ = f.Parse("Zm9") }, "octets: the ReadRefusal's Syntax answered a nil error"},
		"a read's length":   {func() { _, _ = f.Parse("Zm9vYmFy") }, "octets: the ReadRefusal's Length answered a nil error"},
		"a read of octets":  {func() { _, _ = f.Parse("Zm9v") }, ""},
		"a write's syntax":  {func() { _, _ = f.AppendString(nil, "Zm9") }, "octets: the WriteRefusal's Syntax answered a nil error"},
		"a write's length":  {func() { _, _ = f.Append(nil, make([]byte, 4)) }, "octets: the WriteRefusal's Length answered a nil error"},
		"a text's length":   {func() { _, _ = f.AppendString(nil, "Zm9vYmFy") }, "octets: the WriteRefusal's Length answered a nil error"},
		"a write of octets": {func() { _, _ = f.Append(nil, make([]byte, 3)) }, ""},
		"a nil function":    {func() { _, _ = octets.ParseValue[int](f, "Zm9v", nil) }, "octets: the value function is nil"},
		"a quiet nil function": {func() { _, _ = octets.TryParseValue[int](f, "Zm9v", nil) },
			"octets: the value function is nil"},
	} {
		func() {
			defer func() {
				if got := recover(); tc.want != "" && fmt.Sprint(got) != tc.want || tc.want == "" && got != nil {
					t.Errorf("%s: %v, want %q", name, got, tc.want)
				}
			}()
			tc.call()
		}()
	}
}

// The accessors answer what holds in the format, the defaults among it, and a format made again
// from them reads and writes as the first does.
func TestTheAccessorsMakeTheFormatAgain(t *testing.T) {
	r := rand.New(rand.NewPCG(4648, 55))
	for _, o := range []octets.Options{
		{}, {Encoding: octets.Base32}, {MinLength: new(int64(3))}, {MaxLength: new(int64(5))},
		{Encoding: octets.Base64URL, AllowMissingPadding: true, MinLength: new(int64(2)), MaxLength: new(int64(9))},
		{Encoding: octets.Base16, Length: new(int64(4))}, {AllowMissingPadding: true, Length: new(int64(3))},
		{Length: new(int64(0))}, {Encoding: octets.Base32, Length: new(int64(0)), MaxLength: new(int64(0))},
	} {
		f, err := octets.NewFormat(o)
		if err != nil {
			t.Fatal(err)
		}
		min, max := f.MinLength(), f.MaxLength()
		again := octets.Options{Encoding: f.Encoding(), MinLength: &min, MaxLength: &max,
			AllowMissingPadding: f.AllowMissingPadding()}
		if length, ok := f.Length(); ok {
			again.Length = &length
		}
		g, err := octets.NewFormat(again)
		if err != nil {
			t.Fatal(err)
		}
		for range 4000 {
			text := randomText(r, f.Encoding())
			raw := make([]byte, r.IntN(12))
			_, err1 := f.Parse(text)
			_, err2 := g.Parse(text)
			w1, werr1 := f.Append(nil, raw)
			w2, werr2 := g.Append(nil, raw)
			if fmt.Sprint(err1) != fmt.Sprint(err2) || !bytes.Equal(w1, w2) || fmt.Sprint(werr1) != fmt.Sprint(werr2) {
				t.Fatalf("%q: %v and %v", text, err1, err2)
			}
		}
	}
	for f, want := range map[*octets.Format]octets.Encoding{
		octets.Standard: octets.Base64, octets.StandardBase64URL: octets.Base64URL,
		octets.StandardBase32: octets.Base32, octets.StandardBase16: octets.Base16,
	} {
		length, set := f.Length()
		if f.Encoding() != want || f.MinLength() != 0 || f.MaxLength() != 16<<20 || set || length != -1 ||
			f.AllowMissingPadding() {
			t.Errorf("the standard format of %v: %v %d %d %d %v %v", want, f.Encoding(), f.MinLength(), f.MaxLength(),
				length, set, f.AllowMissingPadding())
		}
	}
	// An exact Length of 0 is set, and is no Length unset.
	if f, err := octets.NewFormat(octets.Options{Length: new(int64(0))}); err != nil {
		t.Fatal(err)
	} else if length, set := f.Length(); length != 0 || !set {
		t.Errorf("a Length of 0: %d, %v", length, set)
	}
	// A Length set and a MaxLength not is a maximum of 128 MiB, which the accessor answers:
	// ltr8-io/ltr8-bytes#58.
	f, err := octets.NewFormat(octets.Options{Length: new(int64(5))})
	if err != nil {
		t.Fatal(err)
	}
	if length, set := f.Length(); length != 5 || !set || f.MaxLength() != 128<<20 || f.MinLength() != 0 {
		t.Errorf("a Length of 5: %d %v, MaxLength %d", length, set, f.MaxLength())
	}
}

// The write rule: what a format writes, its read reads back as the same octets, and what its read
// would refuse of the octets' number, the write refuses for the same constraint and bound. A text
// is written exactly where it is read, as it is, and refused for the read's reason at its index. A
// refused write leaves the destination as it was, to its capacity.
func TestTheWriteRule(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 4648))
	var formats []*octets.Format
	for _, o := range []octets.Options{
		{}, {Encoding: octets.Base64URL}, {Encoding: octets.Base32}, {Encoding: octets.Base16},
		{MinLength: new(int64(4)), MaxLength: new(int64(10))}, {Encoding: octets.Base32, Length: new(int64(5))},
		{AllowMissingPadding: true, MinLength: new(int64(2)), MaxLength: new(int64(8))},
		{Encoding: octets.Base64URL, AllowMissingPadding: true},
	} {
		f, err := octets.NewFormat(o)
		if err != nil {
			t.Fatal(err)
		}
		formats = append(formats, f)
	}
	written, refused, texts := 0, 0, 0
	for range 20000 {
		raw := make([]byte, r.IntN(14))
		for i := range raw {
			raw[i] = byte(r.Uint32())
		}
		for _, f := range formats {
			dst := make([]byte, 2, 64)
			copy(dst, "ab")
			copy(dst[2:64], strings.Repeat("z", 62))
			out, err := f.Append(dst, raw)
			if err != nil {
				refused++
				if string(out) != "ab" || len(out) != 2 || string(dst[:64][2:]) != strings.Repeat("z", 62) {
					t.Fatalf("%x: a refused write wrote %q", raw, dst[:64])
				}
				if f.Writable(raw) {
					t.Fatalf("%x: refused, and writable", raw)
				}
				// The read of the text it would write refuses it alike.
				text := textOf(f.Encoding(), raw)
				write, _ := err.(*octets.ConstraintError)
				read, _ := errors.AsType[*octets.ConstraintError](func() error { _, err := f.Parse(text); return err }())
				if write == nil || read == nil || write.Constraint != read.Constraint || write.Count != read.Count ||
					write.Bound != read.Bound {
					t.Fatalf("%x: the write refuses with %v, the read of %q with %v", raw, err, text, read)
				}
				continue
			}
			written++
			if !f.Writable(raw) {
				t.Fatalf("%x: written, and not writable", raw)
			}
			text := string(out[2:])
			back, err := f.Parse(text)
			if err != nil || !bytes.Equal(back, raw) {
				t.Fatalf("%x: written %q, read back %x, %v", raw, text, back, err)
			}
			if same, err := f.AppendString(nil, text); err != nil || string(same) != text {
				t.Fatalf("%q: AppendString %q, %v", text, same, err)
			}
		}
		// A text, of the encoding or not, is written where it is read and refused alike.
		for _, f := range formats {
			text := randomText(r, f.Encoding())
			texts++
			_, readErr := f.Parse(text)
			out, err := f.AppendString([]byte("ab"), text)
			if fmt.Sprint(readErr) != fmt.Sprint(err) || f.WritableString(text) != (err == nil) {
				t.Fatalf("%q: the read refuses with %v, the write with %v", text, readErr, err)
			}
			if err == nil && string(out) != "ab"+text || err != nil && string(out) != "ab" {
				t.Fatalf("%q: written %q, %v", text, out, err)
			}
		}
	}
	if written < 50000 || refused < 20000 || texts < 100000 {
		t.Errorf("%d written and %d refused, %d texts: the octets ask too little", written, refused, texts)
	}
}

// The library's refusal of a write is the read's, in its fields and its one message, so the error
// a caller makes of the same fields, as the README tells a WriteRefusal to, equals the library's.
func TestAWritesRefusalIsTheReads(t *testing.T) {
	f, err := octets.NewFormat(octets.Options{Encoding: octets.Base16, MinLength: new(int64(2))})
	if err != nil {
		t.Fatal(err)
	}
	const message = "octets: the text holds 1 octets, which MinLength refuses"
	want := octets.ConstraintError{Constraint: octets.ConstraintMinLength, Count: 1, Bound: 2}
	_, wrote := f.Append(nil, []byte{1})
	_, wroteText := f.AppendString(nil, "01")
	_, read := f.Parse("01")
	for name, err := range map[string]error{"Append": wrote, "AppendString": wroteText, "Parse": read} {
		refused, ok := err.(*octets.ConstraintError)
		if !ok {
			t.Fatalf("%s: %#v", name, err)
		}
		if *refused != want || err.Error() != message || want.Error() != message {
			t.Errorf("%s: %+v, %q", name, *refused, err)
		}
	}
}

// A read into a caller's array writes the octets from its start and nothing past them, a refused
// read writes nothing, and a destination too short for a text read panics before anything is
// written. The text is judged whole before the room, so a refused text with no room is refused.
func TestAReadIntoTheCallersArray(t *testing.T) {
	dst := []byte("0123456789")
	n, err := octets.Standard.ParseInto(dst[2:], "Zm9vYg==")
	if err != nil || n != 4 || string(dst) != "01foob6789" {
		t.Errorf("%d, %v: %q", n, err, dst)
	}
	n, err = octets.Standard.ParseInto(dst[2:], "Zm9vYg=")
	if _, ok := err.(*octets.SyntaxError); !ok || n != 0 || string(dst) != "01foob6789" {
		t.Errorf("%d, %v: %q", n, err, dst)
	}
	if n, ok := octets.Standard.TryParseIntoRange(dst, "..Zm9v..", 2, 6); !ok || n != 3 || string(dst) != "foooob6789" {
		t.Errorf("%d, %v: %q", n, ok, dst)
	}
	if n, err := octets.Standard.ParseInto(nil, ""); n != 0 || err != nil {
		t.Errorf("the empty text into nothing: %d, %v", n, err)
	}
	for name, read := range map[string]func(){
		"ParseInto":         func() { _, _ = octets.Standard.ParseInto(dst[:3], "Zm9vYg==") },
		"TryParseInto":      func() { octets.Standard.TryParseInto(dst[:3], "Zm9vYg==") },
		"ParseIntoBytes":    func() { _, _ = octets.Standard.ParseIntoBytes(dst[:3], []byte("Zm9vYg=="), 0, 8) },
		"TryParseIntoRange": func() { octets.Standard.TryParseIntoRange(dst[:0], "Zm9v", 0, 4) },
	} {
		before := string(dst)
		func() {
			defer func() {
				if got := fmt.Sprint(recover()); !strings.HasPrefix(got, "octets: the text holds ") ||
					!strings.Contains(got, " octets, and the destination has room for ") {
					t.Errorf("%s: %q", name, got)
				}
			}()
			read()
		}()
		if string(dst) != before {
			t.Errorf("%s wrote %q before it panicked", name, dst)
		}
	}
	if n, err := octets.Standard.ParseInto(nil, "Zm9v$mFy"); n != 0 || err == nil {
		t.Errorf("a refused text with no room: %d, %v", n, err)
	}
	if got := fmt.Sprint(func() (got any) {
		defer func() { got = recover() }()
		_, _ = octets.Standard.ParseInto(make([]byte, 5), "Zm9vYmFy")
		return nil
	}()); got != "octets: the text holds 6 octets, and the destination has room for 5" {
		t.Errorf("%q", got)
	}
}

// Count answers the octets of a text from its length and padding, unread, and false where those
// refuse it; under AllowMissingPadding a short quantum counts as one padded.
func TestCount(t *testing.T) {
	missing, err := octets.NewFormat(octets.Options{AllowMissingPadding: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		f    *octets.Format
		text string
		n    int
		ok   bool
	}{
		{octets.Standard, "", 0, true}, {octets.Standard, "Zm9v", 3, true}, {octets.Standard, "Zm9vYg==", 4, true},
		{octets.Standard, "Zm9vYmE=", 5, true}, {octets.Standard, "Zm9vYg=", 0, false}, {octets.Standard, "$$$$", 3, true},
		{octets.Standard, "Zm9vYmFy", 6, true}, {octets.Standard, "Zm9vY===", 4, true},
		{missing, "Zm9vYg", 4, true}, {missing, "Zm9vYg=", 4, true}, {missing, "Zm9vYmE", 5, true},
		{missing, "Zm9vY", 0, false}, {missing, "Zm9vY=", 0, false}, {missing, "Zm9vYmF", 5, true}, {missing, "Zm9vYg==", 4, true},
		{octets.StandardBase32, "MZXW6===", 3, true}, {octets.StandardBase32, "MY======", 1, true},
		{octets.StandardBase32, "MZXQ====", 2, true}, {octets.StandardBase32, "MZXW6YQ=", 4, true},
		{octets.StandardBase32, "MZXW6YTB", 5, true}, {octets.StandardBase32, "MZXW6Y==", 0, false},
		{octets.StandardBase32, "M=======", 0, false}, {octets.StandardBase32, "========", 0, false},
		{octets.StandardBase32, "MZXW6", 0, false},
		{octets.StandardBase16, "6f6F", 2, true}, {octets.StandardBase16, "6f6", 0, false},
	} {
		n, ok := tc.f.Count(tc.text)
		if n != tc.n || ok != tc.ok {
			t.Errorf("%v %q: %d, %v, want %d, %v", tc.f.Encoding(), tc.text, n, ok, tc.n, tc.ok)
		}
		if m, ok2 := tc.f.CountRange("["+tc.text+"]", 1, 1+len(tc.text)); m != n || ok2 != ok {
			t.Errorf("%v %q: the range counts %d, %v", tc.f.Encoding(), tc.text, m, ok2)
		}
		if m, ok2 := tc.f.CountBytes([]byte("["+tc.text+"]"), 1, 1+len(tc.text)); m != n || ok2 != ok {
			t.Errorf("%v %q: the octets count %d, %v", tc.f.Encoding(), tc.text, m, ok2)
		}
		// A text read holds what Count says.
		if raw, err := tc.f.Parse(tc.text); err == nil && (!ok || len(raw) != n) {
			t.Errorf("%v %q: reads %d octets, and counts %d, %v", tc.f.Encoding(), tc.text, len(raw), n, ok)
		}
	}
	// Over random texts, a text read is counted as its octets.
	r := rand.New(rand.NewPCG(1, 4648))
	for range 50000 {
		for _, f := range []*octets.Format{octets.Standard, missing, octets.StandardBase32, octets.StandardBase16} {
			text := randomText(r, f.Encoding())
			if raw, ok := f.TryParse(text); ok {
				if n, counted := f.Count(text); !counted || n != len(raw) {
					t.Fatalf("%v %q: reads %d octets, and counts %d, %v", f.Encoding(), text, len(raw), n, counted)
				}
			}
		}
	}
}

// A value function is called once, with the octets of a read, which are the caller's, and never for
// a text refused; what it answers is the read's.
func TestTheValueFunction(t *testing.T) {
	calls := 0
	count := func(o []byte) int { calls++; o[0] = 'x'; return len(o) }
	if n, err := octets.ParseValue(octets.Standard, "Zm9v", count); n != 3 || err != nil || calls != 1 {
		t.Errorf("%d, %v, %d calls", n, err, calls)
	}
	if n, err := octets.ParseValueRange(octets.Standard, "Zm9v$", 0, 5, count); n != 0 || err == nil || calls != 1 {
		t.Errorf("%d, %v, %d calls", n, err, calls)
	}
	if n, ok := octets.TryParseValueBytes(octets.Standard, []byte("..Zm9v"), 2, 6, count); n != 3 || !ok || calls != 2 {
		t.Errorf("%d, %v, %d calls", n, ok, calls)
	}
	if n, ok := octets.TryParseValue(octets.Standard, "Zm9", count); n != 0 || ok || calls != 2 {
		t.Errorf("%d, %v, %d calls", n, ok, calls)
	}
}

// A refusal of a read of a range counts its index from the start of the text given, and a range
// out of the text panics as slicing does.
func TestARangeOutOfTheTextPanics(t *testing.T) {
	for name, tc := range map[string]struct {
		read func()
		want string
	}{
		"ParseRange past the end": {func() { _, _ = octets.Standard.ParseRange("Zm9v", 0, 5) }, "[0, 5) is out of range of a text of 4"},
		"ParseBytes backwards":    {func() { _, _ = octets.Standard.ParseBytes([]byte("Zm9v"), 3, 2) }, "[3, 2) is out of range of a text of 4"},
		"ValidRange below 0":      {func() { octets.Standard.ValidRange("Zm9v", -1, 2) }, "[-1, 2) is out of range of a text of 4"},
		"CountRange past the end": {func() { octets.Standard.CountRange("Zm9v", 5, 5) }, "[5, 5) is out of range of a text of 4"},
		"TryParseIntoRange":       {func() { octets.Standard.TryParseIntoRange(nil, "Zm9v", 2, 9) }, "[2, 9) is out of range of a text of 4"},
	} {
		func() {
			defer func() {
				if got := recover(); fmt.Sprint(got) != "octets: the range "+tc.want+" bytes" {
					t.Errorf("%s: %v", name, got)
				}
			}()
			tc.read()
		}()
	}
}

// Every read of octets is held to the array's length, and not to its capacity, which a slice
// expression alone would allow: a range past len(text) panics, with the library's message, before
// any octet is read, also where the octets past the length are of the encoding, as a pooled
// buffer's stale tail is, and also where a caller's refusal would be called.
func TestARangePastTheLengthOfAnArrayPanics(t *testing.T) {
	calling, err := octets.NewFormat(octets.Options{ReadRefusal: &handed{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tail := range []string{"SECR", "SE!!", "S=", ""} {
		backing := make([]byte, 4, 16)
		copy(backing, "TWFu")
		copy(backing[4:16], tail)
		for _, to := range []int{5, 8, 16} {
			want := fmt.Sprintf("octets: the range [0, %d) is out of range of a text of 4 bytes", to)
			for _, f := range []*octets.Format{octets.Standard, calling} {
				dst := make([]byte, 16)
				for name, read := range map[string]func(){
					"ParseBytes":          func() { _, _ = f.ParseBytes(backing, 0, to) },
					"TryParseBytes":       func() { _, _ = f.TryParseBytes(backing, 0, to) },
					"ParseStringBytes":    func() { _, _ = f.ParseStringBytes(backing, 0, to) },
					"TryParseStringBytes": func() { _, _ = f.TryParseStringBytes(backing, 0, to) },
					"ValidBytes":          func() { f.ValidBytes(backing, 0, to) },
					"ParseIntoBytes":      func() { _, _ = f.ParseIntoBytes(dst, backing, 0, to) },
					"TryParseIntoBytes":   func() { _, _ = f.TryParseIntoBytes(dst, backing, 0, to) },
					"CountBytes":          func() { f.CountBytes(backing, 0, to) },
					"ParseValueBytes": func() {
						_, _ = octets.ParseValueBytes(f, backing, 0, to, func(o []byte) int { return len(o) })
					},
					"TryParseValueBytes": func() {
						_, _ = octets.TryParseValueBytes(f, backing, 0, to, func(o []byte) int { return len(o) })
					},
				} {
					func() {
						defer func() {
							if got := recover(); fmt.Sprint(got) != want {
								t.Errorf("%s of %q past its length to %d: %v", name, tail, to, got)
							}
						}()
						read()
						t.Errorf("%s of %q past its length to %d answered", name, tail, to)
					}()
				}
				if !bytes.Equal(dst, make([]byte, 16)) {
					t.Errorf("a read past the length wrote %q", dst)
				}
			}
		}
	}
	// The range that ends at the length is read.
	backing := []byte("TWFuSECRET!!")[:4]
	if got, err := octets.Standard.ParseBytes(backing, 0, 4); err != nil || string(got) != "Man" {
		t.Errorf("%q, %v", got, err)
	}
}

// The library's own refusal for a length holds the count of the text in octets, worked out from
// its code points, beside the bound, in every form of a read and in a write of a text: a character
// beyond U+FFFF is one code point of four bytes, so a count of bytes would be four times as many.
func TestALengthRefusalHoldsItsCountAndBound(t *testing.T) {
	emoji := "\U0001F600"
	for _, tc := range []struct {
		options octets.Options
		text    string
		want    octets.ConstraintError
	}{
		{octets.Options{Encoding: octets.Base16, MaxLength: new(int64(1))}, strings.Repeat(emoji, 4),
			octets.ConstraintError{Constraint: octets.ConstraintMaxLength, Count: 2, Bound: 1}},
		{octets.Options{Encoding: octets.Base16, MinLength: new(int64(3))}, strings.Repeat(emoji, 4),
			octets.ConstraintError{Constraint: octets.ConstraintMinLength, Count: 2, Bound: 3}},
		{octets.Options{Encoding: octets.Base16, Length: new(int64(3))}, "AB" + strings.Repeat(emoji, 2),
			octets.ConstraintError{Constraint: octets.ConstraintLength, Count: 2, Bound: 3}},
		{octets.Options{MaxLength: new(int64(5))}, strings.Repeat(emoji, 8),
			octets.ConstraintError{Constraint: octets.ConstraintMaxLength, Count: 6, Bound: 5}},
		{octets.Options{Length: new(int64(4)), AllowMissingPadding: true}, "TQ" + emoji + emoji + "=",
			octets.ConstraintError{Constraint: octets.ConstraintLength, Count: 3, Bound: 4}},
	} {
		f, err := octets.NewFormat(tc.options)
		if err != nil {
			t.Fatal(err)
		}
		padded := "\u00e9~" + tc.text + "=$"
		from, to := len("\u00e9~"), len("\u00e9~")+len(tc.text)
		for name, call := range map[string]func() error{
			"Parse":        func() error { _, err := f.Parse(tc.text); return err },
			"ParseRange":   func() error { _, err := f.ParseRange(padded, from, to); return err },
			"ParseBytes":   func() error { _, err := f.ParseBytes([]byte(padded), from, to); return err },
			"ParseInto":    func() error { _, err := f.ParseInto(nil, tc.text); return err },
			"AppendString": func() error { _, err := f.AppendString(nil, tc.text); return err },
		} {
			err := call()
			if refused, ok := err.(*octets.ConstraintError); !ok || refused.Constraint != tc.want.Constraint ||
				refused.Count != tc.want.Count || refused.Bound != tc.want.Bound {
				t.Errorf("%s of %q: %#v, want %+v", name, tc.text, err, tc.want)
			}
		}
	}
}
