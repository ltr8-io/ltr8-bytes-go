package hubsuite_test

// The adapter of ltr8-bytes: the one file of the reader that names the library, stating it as the
// shared files ask it (adapter.md of the reader's notes lists what an adapter states).

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"

	octets "ltr8.io/bytes"
)

// The commit of the hub the figures are of, which scripts/fetch-references.sh fetches.
const octHubPin = "7fbb08b269a10f7857ae947cf3e348bba341a493"

// The four formats, by the hub's names, with the encoding each is made of and its standard.
var octEncodings = map[string]octets.Encoding{
	"base64": octets.Base64, "base64url": octets.Base64URL, "base32": octets.Base32, "base16": octets.Base16,
}

var octStandards = map[string][2]any{
	"base64":    {"Standard", octets.Standard},
	"base64url": {"StandardBase64URL", octets.StandardBase64URL},
	"base32":    {"StandardBase32", octets.StandardBase32},
	"base16":    {"StandardBase16", octets.StandardBase16},
}

// 128 MiB, the ceiling of every option of length.
const octCeiling = int64(128 << 20)

func octIsInt(v any) bool  { _, ok := v.(int64); return ok }
func octIsBool(v any) bool { _, ok := v.(bool); return ok }

// octIsHex is a value: octets written as lower-case base16, two digits an octet.
func octIsHex(v any) bool {
	s, ok := v.(string)
	if !ok || len(s)%2 != 0 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// octReasons is the reasons of a format, each with whether a case of it states an index.
func octReasons(format string) map[string]bool {
	out := map[string]bool{"LENGTH": false, "CHARACTER": true}
	switch format {
	case "base64", "base64url":
		out["PADDING"], out["TRAILING"] = true, true
	case "base32":
		out["PADDING"] = true
	}
	return out
}

func octListing(format string) Listing {
	return Listing{
		Options: map[string]Shape{"min_length": octIsInt, "max_length": octIsInt, "length": octIsInt,
			"allow_missing_padding": octIsBool},
		Reasons:      octReasons(format),
		Constraints:  []string{"min_length", "max_length", "length"},
		Value:        octIsHex,
		Defaults:     []string{"max_length"},
		Writes:       true,
		WritesValue:  true,
		ValueLengths: []string{"min_length", "max_length", "length"},
	}
}

func octIntOption(options map[string]any, name string) *int64 {
	if n, ok := options[name].(int64); ok {
		return &n
	}
	return nil
}

func octOptionsOf(format string) func(map[string]any, *Callers) (any, error) {
	return func(options map[string]any, callers *Callers) (any, error) {
		o := octets.Options{Encoding: octEncodings[format], MinLength: octIntOption(options, "min_length"),
			MaxLength: octIntOption(options, "max_length"), Length: octIntOption(options, "length"),
			AllowMissingPadding: options["allow_missing_padding"] == true}
		if callers != nil {
			if r, ok := callers.Read.(octets.ReadRefusal); ok {
				o.ReadRefusal = r
			}
			if w, ok := callers.Write.(octets.WriteRefusal); ok {
				o.WriteRefusal = w
			}
		}
		return o, nil
	}
}

// ── the value ───────────────────────────────────────────────────────────────────────────────

func octValue(fields any) (any, error) {
	s, ok := fields.(string)
	if !ok {
		return nil, fmt.Errorf("a value of octets is a string of base16, and not a %T", fields)
	}
	return hex.DecodeString(s)
}

func octFields(v any) (any, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("a read answered a %T, and not octets", v)
	}
	return hex.EncodeToString(b), nil
}

// octThroughString is ParseString's answer, the text as it was given, which a case's accepted asks
// of the text itself.
func octThroughString(v any, _ *Calls) (any, error) {
	s, ok := v.(string)
	if !ok {
		return nil, fmt.Errorf("ParseString answered a %T", v)
	}
	return s, nil
}

func octAsGiven(_ any, text string) any { return text }

// octAnswered marks a value function's answer, which a read through it answers.
type octAnswered struct{}

// octValueFunction records the octets it is handed, a copy of them, since the library may lend
// them for the call alone.
func octValueFunction(calls *Calls) []any {
	return []any{func(o []byte) any {
		calls.Of = append(calls.Of, []any{bytes.Clone(o)})
		return octAnswered{}
	}}
}

func octThroughCalls(v any, calls *Calls) (any, error) {
	if _, ok := v.(octAnswered); !ok || len(calls.Of) != 1 {
		return nil, fmt.Errorf("the value function was called %d times", len(calls.Of))
	}
	return hex.EncodeToString(calls.Of[0][0].([]byte)), nil
}

func octReads() []Read {
	return []Read{
		{Name: "Parse", Kind: Raising},
		{Name: "TryParse", Kind: Quiet},
		{Name: "Valid", Kind: Whether},
		{Name: "ParseString", Kind: Raising, Answer: octThroughString, Expected: octAsGiven},
		{Name: "TryParseString", Kind: Quiet, Answer: octThroughString, Expected: octAsGiven},
		{Name: "ParseValue", Func: [3]any{octets.ParseValue[any], octets.ParseValueRange[any], octets.ParseValueBytes[any]},
			Kind: Raising, Extra: octValueFunction, Answer: octThroughCalls},
		{Name: "TryParseValue", Func: [3]any{octets.TryParseValue[any], octets.TryParseValueRange[any], octets.TryParseValueBytes[any]},
			Kind: Quiet, Extra: octValueFunction, Answer: octThroughCalls},
	}
}

func octWrites() []Write {
	return []Write{{"Append", func(_, held any) ([]any, bool) { return []any{held}, held != nil }, "Writable", nil}}
}

// octSpelling is the text a write of the value would write: the library's own write under no
// bound but the ceiling, which every value of the suite is far short of.
func octSpelling(format string) func(*Case, any) (string, bool) {
	widest, err := octets.NewFormat(octets.Options{Encoding: octEncodings[format], MaxLength: new(octCeiling)})
	if err != nil {
		panic(err)
	}
	return func(_ *Case, fields any) (string, bool) {
		v, err := octValue(fields)
		if err != nil {
			return "", false
		}
		out, err := widest.Append(nil, v.([]byte))
		return string(out), err == nil
	}
}

// ── what else a case asks: the reads into a destination, and the count ─────────────────────

// octFormatOf is the format of a case's options, made with the library's own refusals; nil where
// the options make none.
func octFormatOf(c *Case) *octets.Format {
	o, _ := octOptionsOf(c.Format)(c.Options, nil)
	f, err := octets.NewFormat(o.(octets.Options))
	if err != nil {
		return nil
	}
	return f
}

// octSame says how a read into a destination differs from the read that answers new octets of
// the same text: in its verdict, its octets, or its refusal, the library's own of each, whose index
// a read of a range counts from the start of all it was given, shift before the range.
func octSame(name string, got []any, dst []byte, want []byte, wantErr error, shift int) []string {
	n, _ := got[0].(int)
	var err error
	ok := true
	switch last := got[1].(type) {
	case error:
		err = last
	case bool:
		ok = last
	}
	if wantErr != nil {
		if name[:3] == "Try" {
			if ok {
				return []string{fmt.Sprintf("%s answers %d octets where Parse refuses", name, n)}
			}
			return nil
		}
		if err == nil {
			return []string{fmt.Sprintf("%s answers %d octets where Parse refuses", name, n)}
		}
		a, okA := octRefusal(err)
		b, _ := octRefusal(wantErr)
		if b.Index >= 0 {
			b.Index += shift
		}
		if !okA || a.Kind != b.Kind || a.Name != b.Name || a.Index != b.Index || a.Count != b.Count {
			return []string{fmt.Sprintf("%s refuses with %v where Parse refuses with %v", name, err, wantErr)}
		}
		return nil
	}
	if err != nil || !ok {
		return []string{fmt.Sprintf("%s refuses where Parse reads %d octets", name, len(want))}
	}
	if n != len(want) || !bytes.Equal(dst[:n], want) {
		return []string{fmt.Sprintf("%s writes %x where Parse reads %x", name, dst[:min(n, len(dst))], want)}
	}
	return nil
}

// octMore asks each read into a destination, of a string, of a range of one and of a range of
// octets, and the count of each form, of every case's text under its options: each read must
// answer what Parse answers, and a text read must count as many octets as it holds.
func octMore(c *Case, ask *Asker) []string {
	f := octFormatOf(c)
	if f == nil || (!c.HasInput && !c.HasOctets) {
		return nil
	}
	var text []byte
	if c.HasInput {
		text = []byte(c.Text())
	} else {
		text = c.Octets
	}
	want, wantErr := f.ParseBytes(text, 0, len(text))
	before, after := "\U0001F40D\xff", "\xfe\U0001F980"
	padded := before + string(text) + after
	from, to := len(before), len(before)+len(text)
	array := []byte(padded)
	var out []string
	call := func(fn any, args ...any) []any {
		got, err := ask.Call(fn, args...)
		if err != nil {
			out = append(out, fmt.Sprintf("%s panics: %v", qualifiedName(fn), err))
			return nil
		}
		return got
	}
	into := func(name string, fn any, form func(dst []byte) []any) {
		dst := make([]byte, len(text))
		shift := 0
		if strings.HasSuffix(name, "Range") || strings.HasSuffix(name, "Bytes") {
			shift = from
		}
		if got := call(fn, form(dst)...); got != nil {
			out = append(out, octSame(name, got, dst, want, wantErr, shift)...)
		}
	}
	if c.HasInput {
		s := string(text)
		into("ParseInto", (*octets.Format).ParseInto, func(d []byte) []any { return []any{f, d, s} })
		into("ParseIntoRange", (*octets.Format).ParseIntoRange, func(d []byte) []any { return []any{f, d, padded, from, to} })
		into("TryParseInto", (*octets.Format).TryParseInto, func(d []byte) []any { return []any{f, d, s} })
		into("TryParseIntoRange", (*octets.Format).TryParseIntoRange, func(d []byte) []any { return []any{f, d, padded, from, to} })
	}
	into("ParseIntoBytes", (*octets.Format).ParseIntoBytes, func(d []byte) []any { return []any{f, d, array, from, to} })
	into("TryParseIntoBytes", (*octets.Format).TryParseIntoBytes, func(d []byte) []any { return []any{f, d, array, from, to} })
	counted := func(name string, got []any) {
		if got == nil || wantErr != nil {
			return
		}
		if n, ok := got[0].(int), got[1].(bool); !ok || n != len(want) {
			out = append(out, fmt.Sprintf("%s counts %d octets, %v, of a text that holds %d", name, n, ok, len(want)))
		}
	}
	if c.HasInput {
		counted("Count", call((*octets.Format).Count, f, string(text)))
		counted("CountRange", call((*octets.Format).CountRange, f, padded, from, to))
	}
	counted("CountBytes", call((*octets.Format).CountBytes, f, array, from, to))
	return out
}

func octMoreRequired(c *Case) []string {
	if octFormatOf(c) == nil || (!c.HasInput && !c.HasOctets) {
		return nil
	}
	both := []string{"Format.ParseIntoBytes", "Format.TryParseIntoBytes", "Format.CountBytes"}
	if !c.HasInput {
		return both
	}
	return append([]string{"Format.ParseInto", "Format.ParseIntoRange", "Format.TryParseInto",
		"Format.TryParseIntoRange", "Format.Count", "Format.CountRange"}, both...)
}

// ── the refusals ────────────────────────────────────────────────────────────────────────────

func octHanded(method string, h map[string]any) PortRefusal {
	p := PortRefusal{Index: -1, Count: -1}
	switch method {
	case "Syntax":
		index, _ := h["index"].(int)
		p.Kind, p.Name, p.Index = KindSyntax, fmt.Sprint(h["reason"]), index
	case "Length":
		count, _ := h["count"].(int64)
		p.Kind, p.Name, p.Count, p.Bound = KindConstraint, fmt.Sprint(h["constraint"]), count, h["bound"]
	default:
		p.Kind, p.Name = "no refusal of the library", method
	}
	return p
}

func octRefusal(err error) (PortRefusal, bool) {
	switch e := err.(type) {
	case *octets.SyntaxError:
		return PortRefusal{Kind: KindSyntax, Name: string(e.Reason), Index: e.Index, Count: -1}, true
	case *octets.ConstraintError:
		return PortRefusal{Kind: KindConstraint, Name: string(e.Constraint), Index: -1, Count: e.Count, Bound: e.Bound}, true
	}
	return PortRefusal{}, false
}

var octRefusalTypes = map[Kind]reflect.Type{
	KindSyntax:     reflect.TypeFor[*octets.SyntaxError](),
	KindConstraint: reflect.TypeFor[*octets.ConstraintError](),
}

type octCallerRead struct{ c *Caller }

func (r octCallerRead) Syntax(text string, from, to int, f *octets.Format, reason octets.Reason, index int) error {
	return r.c.Call("Syntax", text, from, to, f, reason, index)
}

func (r octCallerRead) Length(text string, from, to int, f *octets.Format, constraint octets.Constraint, count, bound int64) error {
	return r.c.Call("Length", text, from, to, f, constraint, count, bound)
}

type octCallerWrite struct{ c *Caller }

func (w octCallerWrite) Syntax(text string, f *octets.Format, reason octets.Reason, index int) error {
	return w.c.Call("Syntax", text, f, reason, index)
}

func (w octCallerWrite) Length(f *octets.Format, constraint octets.Constraint, count, bound int64) error {
	return w.c.Call("Length", f, constraint, count, bound)
}

func octCallers(r, w *Caller) (any, any) { return octCallerRead{r}, octCallerWrite{w} }

// octFirstTwo is the first two code points of a case's input, which a refusal holds nothing of.
func octFirstTwo(c *Case) []string { return []string{string(c.Input[:min(2, len(c.Input))])} }

const octAccessor = "an accessor of an option, which the format the case's options make holds"

func octFormat(format string) *FormatAdapter {
	return &FormatAdapter{
		Listing:        octListing(format),
		Factory:        octets.NewFormat,
		Options:        octOptionsOf(format),
		StandardName:   octStandards[format][0].(string),
		Standard:       octStandards[format][1],
		Reads:          octReads(),
		Writes:         octWrites(),
		WriteText:      &WriteText{"AppendString", "WritableString"},
		Refusals:       [2]reflect.Type{reflect.TypeFor[octets.ReadRefusal](), reflect.TypeFor[octets.WriteRefusal]()},
		Callers:        octCallers,
		Handed:         octHanded,
		RefusalTypes:   octRefusalTypes,
		OptionsRefusal: reflect.TypeOf(errors.New("")),
		Value:          octValue,
		Fields:         octFields,
		Around:         [2]string{"\U0001F40D\xff", "\xfe\U0001F980"},
		AroundOctets:   [2][]byte{[]byte("\xc2\xa7\xff"), []byte("\xfe\xe2\x80\xa0")},
		Continues:      octContinues[format],
		Spelling:       octSpelling(format),
		HiddenParts:    octFirstTwo,
		More:           octMore,
		MoreRequired:   octMoreRequired,
		Unasked:        octUnasked(),
	}
}

const octByMore = "a read into the caller's destination, or its count, which the adapter's More asks of " +
	"every case's text against Parse, since the destination comes before the text"

func octUnasked() map[string]string {
	out := map[string]string{"Encoding": octAccessor, "MinLength": octAccessor, "MaxLength": octAccessor,
		"Length": octAccessor, "AllowMissingPadding": octAccessor}
	for _, name := range []string{"ParseInto", "ParseIntoRange", "ParseIntoBytes", "TryParseInto",
		"TryParseIntoRange", "TryParseIntoBytes", "Count", "CountRange", "CountBytes"} {
		out[name] = octByMore
	}
	return out
}

// Characters of each alphabet, which a read that strays past its range takes in.
var octContinues = map[string][2]string{
	"base64": {"A", "A"}, "base64url": {"A", "A"}, "base32": {"A", "A"}, "base16": {"0", "0"},
}

func octOwnPadding(c *Case) bool {
	_, ok := c.Options["allow_missing_padding"]
	return ok || strings.HasPrefix(c.ID, "choice-missing-padding.")
}

func portAdapter() *Adapter {
	formats := map[string]*FormatAdapter{}
	for format := range octEncodings {
		formats[format] = octFormat(format)
	}
	return &Adapter{
		Hub: "ltr8-bytes", Pin: octHubPin, Root: "..", Fetched: ".references/hubs/ltr8-bytes",
		Script: "../scripts/fetch-references.sh", Source: "..",
		Formats: formats,
		Counts:  octCounts,
		Refusal: octRefusal,
		Declared: map[string]string{
			capLone: "a Go string is of bytes, and holds no lone surrogate; the port reads octets, " +
				"whose cases run, and TestBytesThatAreNoUTF8 holds them; TestWhatLooksLikeALoneSurrogate " +
				"asks the cases skipped with U+FFFD in place of each surrogate",
		},
		Own: map[string]func(*Case) bool{"allow_missing_padding": octOwnPadding},
		Sections: map[string]Section{
			"The options": {Why: "the sizes no case holds: a text and a write of " +
				"16 MiB and of 128 MiB and one octet more, which TestTheSizesTheHubStates of the port " +
				"makes and holds to each bound and count"},
			"What a refusal holds": {Why: "the contract's rule, which the reader holds of every refusal"},
			"A write":              {Why: "the writes of each value case, asked as every write is"},
			"Missing padding": {Why: "the option allow_missing_padding, asked through each case that " +
				"sets it; its table's texts are cases of choice-missing-padding"},
			"The choices": {Why: "the choices within families, asked through their cases"},
			"The tools":   {Why: "the hub's tools, of which the shared tests run the plants"},
		},
		SetAside: map[string]string{
			"Encodings": "the list of the four encodings, which no case states; TestEncodings",
		},
	}
}

// The figures at the pin: the cases judged, those each declaration skips, and each entry point's
// questions over them.
var octCounts = Counts{
	Run:     6726,
	Skipped: map[string]int{capLone: 64},
	Asked: map[string]int{
		"Append(into a full slice)":                          7862,
		"Append(into a full slice) again":                    597,
		"Append(into room)":                                  7862,
		"Append(into room) again":                            597,
		"AppendString(into a full slice)":                    19336,
		"AppendString(into room)":                            19336,
		"Format.Count":                                       5223,
		"Format.CountBytes":                                  6082,
		"Format.CountRange":                                  5223,
		"Format.ParseInto":                                   5223,
		"Format.ParseIntoBytes":                              6082,
		"Format.ParseIntoRange":                              5223,
		"Format.TryParseInto":                                5223,
		"Format.TryParseIntoBytes":                           6082,
		"Format.TryParseIntoRange":                           5223,
		"NewFormat":                                          80,
		"NewFormat with the reader's read refusal alone":     80,
		"NewFormat with the reader's refusals":               80,
		"NewFormat with the reader's write refusal alone":    80,
		"Parse(a string)":                                    22522,
		"ParseBytes(among octets of no UTF-8)":               22522,
		"ParseBytes(among what it reads)":                    22522,
		"ParseBytes(cut at its end)":                         22522,
		"ParseBytes(whole)":                                  22522,
		"ParseBytes(with room past it)":                      22522,
		"ParseRange(among characters past U+FFFF)":           22522,
		"ParseRange(among no UTF-8)":                         22522,
		"ParseRange(among what it reads)":                    22522,
		"ParseString(a string)":                              22522,
		"ParseStringBytes(among octets of no UTF-8)":         22522,
		"ParseStringBytes(among what it reads)":              22522,
		"ParseStringBytes(cut at its end)":                   22522,
		"ParseStringBytes(whole)":                            22522,
		"ParseStringBytes(with room past it)":                22522,
		"ParseStringRange(among characters past U+FFFF)":     22522,
		"ParseStringRange(among no UTF-8)":                   22522,
		"ParseStringRange(among what it reads)":              22522,
		"ParseValue(a string)":                               22522,
		"ParseValueBytes(among octets of no UTF-8)":          22522,
		"ParseValueBytes(among what it reads)":               22522,
		"ParseValueBytes(cut at its end)":                    22522,
		"ParseValueBytes(whole)":                             22522,
		"ParseValueBytes(with room past it)":                 22522,
		"ParseValueRange(among characters past U+FFFF)":      22522,
		"ParseValueRange(among no UTF-8)":                    22522,
		"ParseValueRange(among what it reads)":               22522,
		"TryParse(a string)":                                 22522,
		"TryParseBytes(among octets of no UTF-8)":            22522,
		"TryParseBytes(among what it reads)":                 22522,
		"TryParseBytes(cut at its end)":                      22522,
		"TryParseBytes(whole)":                               22522,
		"TryParseBytes(with room past it)":                   22522,
		"TryParseRange(among characters past U+FFFF)":        22522,
		"TryParseRange(among no UTF-8)":                      22522,
		"TryParseRange(among what it reads)":                 22522,
		"TryParseString(a string)":                           22522,
		"TryParseStringBytes(among octets of no UTF-8)":      22522,
		"TryParseStringBytes(among what it reads)":           22522,
		"TryParseStringBytes(cut at its end)":                22522,
		"TryParseStringBytes(whole)":                         22522,
		"TryParseStringBytes(with room past it)":             22522,
		"TryParseStringRange(among characters past U+FFFF)":  22522,
		"TryParseStringRange(among no UTF-8)":                22522,
		"TryParseStringRange(among what it reads)":           22522,
		"TryParseValue(a string)":                            22522,
		"TryParseValueBytes(among octets of no UTF-8)":       22522,
		"TryParseValueBytes(among what it reads)":            22522,
		"TryParseValueBytes(cut at its end)":                 22522,
		"TryParseValueBytes(whole)":                          22522,
		"TryParseValueBytes(with room past it)":              22522,
		"TryParseValueRange(among characters past U+FFFF)":   22522,
		"TryParseValueRange(among no UTF-8)":                 22522,
		"TryParseValueRange(among what it reads)":            22522,
		"Valid(a string)":                                    22522,
		"ValidBytes(among octets of no UTF-8)":               22522,
		"ValidBytes(among what it reads)":                    22522,
		"ValidBytes(cut at its end)":                         22522,
		"ValidBytes(whole)":                                  22522,
		"ValidBytes(with room past it)":                      22522,
		"ValidRange(among characters past U+FFFF)":           22522,
		"ValidRange(among no UTF-8)":                         22522,
		"ValidRange(among what it reads)":                    22522,
		"Writable":                                           7862,
		"Writable again":                                     597,
		"WritableString":                                     19336,
		"by NewFormat":                                       405951,
		"by NewFormat with the reader's read refusal alone":  22785,
		"by NewFormat with the reader's refusals":            405951,
		"by NewFormat with the reader's write refusal alone": 383166,
		"by Standard":                                        98130,
		"by StandardBase16":                                  53388,
		"by StandardBase32":                                  50385,
		"by StandardBase64URL":                               82515,
		"read again":                                         650,
		"read again, nothing read":                           451,
		"read back":                                          1609,
	},
}
