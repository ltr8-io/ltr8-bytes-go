package octets_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	octets "ltr8.io/bytes"
)

var encodings = map[string]octets.Encoding{
	"base64": octets.Base64, "base64url": octets.Base64URL, "base32": octets.Base32, "base16": octets.Base16,
}

func formatOf(reasons ...string) suiteFormat {
	return suiteFormat{
		options:     []string{"length", "min_length", "max_length", "allow_missing_padding"},
		reasons:     reasons,
		constraints: []string{"min_length", "max_length", "length"},
		defaults:    []string{"max_length"},
	}
}

var formats = map[string]suiteFormat{
	"base64":    formatOf("LENGTH", "CHARACTER", "PADDING", "TRAILING"),
	"base64url": formatOf("LENGTH", "CHARACTER", "PADDING", "TRAILING"),
	"base32":    formatOf("LENGTH", "CHARACTER", "PADDING"),
	"base16":    formatOf("LENGTH", "CHARACTER"),
}

// The cases of the suite at the commit that scripts/fetch-references.sh pins, by family and by
// format, as the hub's README counts them. A moved pin changes them, and shows here what it brings.
var wantCases = map[string]int{
	"alphabets": 554, "beyond-ascii": 320, "choice-length-limit": 411, "choice-missing-padding": 927,
	"choice-trailing-bits": 62, "first-fault": 35, "host-decoders": 149, "lengths": 70, "long-texts": 324,
	"missing-padding": 896, "module-tables": 48, "no-utf8": 555, "octets": 724, "options": 226, "padding": 145,
	"rfc-vectors": 28, "sampled": 600,
}

var wantFormats = map[string]int{"base64": 2224, "base64url": 1961, "base32": 922, "base16": 967}

const (
	wantCasesTotal = 6074
	// wantLoneSurrogates is the cases of the one capability this port declares that it lacks: a Go
	// string is bytes, and a lone surrogate has none. TestWhatLooksLikeALoneSurrogate asks them
	// with the three bytes of U+FFFD, which count as a lone surrogate does, and the answers are
	// theirs.
	wantLoneSurrogates = 64
	// wantNegative is the cases that state an option below 0, which this port's int64 holds, and
	// refuses: the contract's twelve, run and not skipped.
	wantNegative = 12
	// wantOctets is the cases of the capability this port has: a case that holds octets, which
	// the reads of a []byte serve, and the reads of a string too, since a Go string holds any
	// octets. They are run, and their number is asserted.
	wantOctets = 755
	// wantMissingPadding is the cases of the hub's own capability, which this port has: a case
	// whose options name allow_missing_padding. They are run, and their number is asserted.
	wantMissingPadding = 927
)

type result struct {
	files, cases, run, skipped, passed, negative, octets, missing int
	perFormat, perFamily                                          map[string]int
	failures                                                      []string
	faults                                                        []string
}

// judgeHub asks the library every case of the suite of the hub checked out at hub but those of a
// lone surrogate. With lone set, it asks those too, which the reader's text holds as U+FFFD.
func judgeHub(hub string, lone bool) (*result, error) {
	cases, err := readSuite(hub, formats)
	res := &result{cases: len(cases), perFamily: map[string]int{}, perFormat: map[string]int{}}
	if err != nil {
		res.faults = strings.Split(err.Error(), "\n")
	}
	entries, dirErr := os.ReadDir(filepath.Join(hub, "conformance", "cases"))
	if dirErr != nil {
		return nil, dirErr
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") {
			res.files++
		}
	}
	for _, c := range cases {
		family, _, _ := strings.Cut(c.id, ".")
		res.perFamily[family]++
		res.perFormat[c.format]++
		if c.ofOctets {
			res.octets++
		}
		if _, ok := c.options["allow_missing_padding"]; ok {
			res.missing++
		}
		if c.loneSurrogate && !lone {
			res.skipped++
			continue
		}
		res.run++
		negative, err := ask(c)
		if negative {
			res.negative++
		}
		if err != nil {
			res.failures = append(res.failures, fmt.Sprintf("%s: %v", c.id, err))
			continue
		}
		res.passed++
	}
	return res, nil
}

func TestHub(t *testing.T) {
	hub := hubDirectory(t, "ltr8-bytes", "LTR8_HUB_BYTES")
	res, err := judgeHub(hub, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range res.faults {
		t.Errorf("the suite is at fault: %s", fault)
	}
	for _, failure := range res.failures {
		t.Error(failure)
	}
	for _, problem := range countsFault(res) {
		t.Error(problem)
	}
	readme, err := os.ReadFile(filepath.Join(hub, "conformance", "cases", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	checkAgainstReadme(t, string(readme))
	t.Logf("%d files, %d cases: %d ran, %d passed, and %d were skipped for lone_surrogates",
		res.files, res.cases, res.run, res.passed, res.skipped)
}

// countsFault says where the suite is not the one these counts are of: a moved pin, or a suite of
// which a file is gone.
func countsFault(res *result) (problems []string) {
	if !maps.Equal(res.perFamily, wantCases) {
		problems = append(problems, fmt.Sprintf("the cases by family:\n got %v\nwant %v", res.perFamily, wantCases))
	}
	if !maps.Equal(res.perFormat, wantFormats) {
		problems = append(problems, fmt.Sprintf("the cases by format:\n got %v\nwant %v", res.perFormat, wantFormats))
	}
	if res.files != len(wantCases) {
		problems = append(problems, fmt.Sprintf("%d files, want %d", res.files, len(wantCases)))
	}
	if res.cases != wantCasesTotal {
		problems = append(problems, fmt.Sprintf("%d cases, want %d", res.cases, wantCasesTotal))
	}
	if res.skipped != wantLoneSurrogates {
		problems = append(problems, fmt.Sprintf("%d cases skipped, want %d", res.skipped, wantLoneSurrogates))
	}
	if res.run != wantCasesTotal-wantLoneSurrogates {
		problems = append(problems, fmt.Sprintf("%d cases ran, want %d", res.run, wantCasesTotal-wantLoneSurrogates))
	}
	if res.missing != wantMissingPadding {
		problems = append(problems, fmt.Sprintf("%d cases of allow_missing_padding, want %d", res.missing, wantMissingPadding))
	}
	if res.octets != wantOctets {
		problems = append(problems, fmt.Sprintf("%d cases of octets, want %d", res.octets, wantOctets))
	}
	if res.negative != wantNegative {
		problems = append(problems, fmt.Sprintf("%d cases of an option below 0 ran, want %d", res.negative, wantNegative))
	}
	return problems
}

// The README of the hub counts what these constants count, so a moved pin that changes one and not
// the other is found.
func checkAgainstReadme(t *testing.T, readme string) {
	t.Helper()
	assertNoLimits(t, readme)
	families := map[string]int{}
	for _, m := range regexp.MustCompile("(?m)^\\| \\[`([^`]+)`\\]\\([^)]+\\) \\| ([0-9,]+) \\|").
		FindAllStringSubmatch(readme, -1) {
		families[m[1]], _ = strconv.Atoi(strings.ReplaceAll(m[2], ",", ""))
	}
	if !maps.Equal(families, wantCases) {
		t.Errorf("the README's families:\n got %v\nwant %v", families, wantCases)
	}
	if m := regexp.MustCompile(`(?m)^\| Total \| ([0-9,]+) \|`).FindStringSubmatch(readme); m == nil ||
		strings.ReplaceAll(m[1], ",", "") != strconv.Itoa(wantCasesTotal) {
		t.Errorf("the README's total is %v, want %d", m, wantCasesTotal)
	}
	capabilities := map[string]int{}
	for _, m := range regexp.MustCompile("(?m)^\\| `([^`]+)` \\| ([0-9]+) \\|").FindAllStringSubmatch(readme, -1) {
		capabilities[m[1]], _ = strconv.Atoi(m[2])
	}
	if want := map[string]int{"octets": wantOctets, "lone_surrogates": wantLoneSurrogates,
		"allow_missing_padding": wantMissingPadding}; !maps.Equal(capabilities, want) {
		t.Errorf("the README's capabilities:\n got %v\nwant %v", capabilities, want)
	}
}

// The suite is the commit that the script pins, unless a directory is named to try a change to the
// suite before it is pinned.
func TestTheSuiteIsAtItsPin(t *testing.T) {
	if os.Getenv("LTR8_HUB_BYTES") != "" {
		t.Log("another checkout of the hub is named, which the pin does not hold")
		return
	}
	script, err := os.ReadFile(filepath.Join("scripts", "fetch-references.sh"))
	if err != nil {
		t.Fatal(err)
	}
	pin := regexp.MustCompile(`(?m)^HUB_PIN="([0-9a-f]{40})"$`).FindSubmatch(script)
	if pin == nil {
		t.Fatal("the script pins no commit by its full SHA")
	}
	dir := hubDirectory(t, "ltr8-bytes", "LTR8_HUB_BYTES")
	head, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("the suite is no checkout of the hub: %v", err)
	}
	if got := strings.TrimSpace(string(head)); got != string(pin[1]) {
		t.Errorf("the suite is at %s, and the script pins %s", got, pin[1])
	}
}

// A suite that is not there is a failure and not a pass, and a failure and not a skip.
func TestAMissingSuiteFails(t *testing.T) {
	empty := t.TempDir()
	if err := os.MkdirAll(filepath.Join(empty, "conformance", "cases"), 0o755); err != nil {
		t.Fatal(err)
	}
	if res, err := judgeHub(empty, false); err == nil && len(res.faults) == 0 {
		t.Error("a suite with no README passed")
	}
	readme := "The cases are written to version 2 of the case format.\n"
	if err := os.WriteFile(filepath.Join(empty, "conformance", "cases", "README.md"), []byte(readme), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := judgeHub(empty, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.faults) == 0 || len(countsFault(res)) == 0 {
		t.Error("a suite of no case passed")
	}
	// A directory with no checkout is an error, which hubDirectory fails the test with, and does
	// not skip it for.
	t.Setenv("LTR8_HUB_BYTES", "")
	t.Chdir(t.TempDir())
	if dir, err := findHub("ltr8-bytes", "LTR8_HUB_BYTES"); err == nil || dir != "" ||
		!strings.Contains(err.Error(), "fetch-references.sh fetches it") {
		t.Errorf("a suite that is not fetched is %q, %v", dir, err)
	}
	var seen recorder
	if got := hubDirectory(&seen, "ltr8-bytes", "LTR8_HUB_BYTES"); got != "" || seen.failed != 1 || seen.skipped != 0 {
		t.Errorf("hubDirectory gives %q, fails %d times and skips %d, want none, once and never",
			got, seen.failed, seen.skipped)
	}
	t.Setenv("LTR8_HUB_BYTES", empty)
	if dir, err := findHub("ltr8-bytes", "LTR8_HUB_BYTES"); err != nil || dir != empty {
		t.Errorf("a named checkout is %q, %v", dir, err)
	}
}

// ask asks the library one case through every read and write it has, of the format of the case's
// options, and of the standard format of the encoding too where the case sets none. It says whether
// the case states an option below 0.
func ask(c suiteCase) (negative bool, err error) {
	encoding := encodings[c.format]
	options, negative, err := optionsOf(c)
	if err != nil {
		return negative, err
	}
	options.Encoding = encoding
	format, err := octets.NewFormat(options)
	if c.refusesOption {
		switch err.(type) {
		case nil:
			return negative, errors.New("the options make a format, and the case refuses them")
		case *octets.SyntaxError, *octets.ConstraintError:
			return negative, fmt.Errorf("the refusal of options is an error of a text: %w", err)
		}
		if format != nil {
			return negative, errors.New("a format beside the refusal of options")
		}
		return negative, nil
	}
	if err != nil {
		return negative, fmt.Errorf("the options are refused: %w", err)
	}
	asked := []*octets.Format{format}
	if len(c.options) == 0 || string(c.options["allow_missing_padding"]) == "false" && len(c.options) == 1 {
		asked = append(asked, standard(encoding))
	}
	for _, f := range asked {
		if err := askFormat(c, f); err != nil {
			name := "the format of the options"
			if f == standard(encoding) {
				name = "the standard format"
			}
			return negative, fmt.Errorf("%s: %w", name, err)
		}
	}
	return negative, nil
}

// optionsOf reads a case's options.
func optionsOf(c suiteCase) (options octets.Options, negative bool, err error) {
	for name, field := range map[string]**int64{
		"min_length": &options.MinLength, "max_length": &options.MaxLength, "length": &options.Length,
	} {
		raw, ok := c.options[name]
		if !ok {
			continue
		}
		var n int64
		if err := json.Unmarshal(raw, &n); err != nil {
			return options, false, err
		}
		negative = negative || n < 0
		*field = &n
	}
	if raw, ok := c.options["allow_missing_padding"]; ok {
		if err := json.Unmarshal(raw, &options.AllowMissingPadding); err != nil {
			return options, false, fmt.Errorf("allow_missing_padding: %w", err)
		}
	}
	return options, negative, nil
}

// pad is put about a text that a range is read of: bytes beyond ASCII, a character of no alphabet
// and one of base64's, so that a read that strays from the range strays into a fault.
const pad = "\u00e9~%A="

// readsOf asks a format each read of a text, every spelling and every form of it, and answers what
// each says as the octets, the error and the index by which the range was shifted. A quiet read's
// false is errQuiet.
func readsOf(f *octets.Format, text string) map[string]answer {
	padded := pad + text + pad
	from, to := len(pad), len(pad)+len(text)
	array := []byte(padded)
	hexed := func(o []byte) string { return hex.EncodeToString(o) }
	quiet := func(o []byte, ok bool) ([]byte, error) {
		if !ok {
			return nil, errQuiet
		}
		return o, nil
	}
	quietString := func(s string, ok bool) ([]byte, error) {
		if !ok {
			return nil, errQuiet
		}
		return []byte(s), nil
	}
	asString := func(s string, err error) ([]byte, error) {
		if err != nil {
			return nil, err
		}
		return []byte(s), nil
	}
	ofValue := func(s string, err error) ([]byte, error) {
		if err != nil {
			return nil, err
		}
		return hex.DecodeString(s)
	}
	quietValue := func(s string, ok bool) ([]byte, error) {
		if !ok {
			return nil, errQuiet
		}
		return hex.DecodeString(s)
	}
	valid := func(ok bool) ([]byte, error) { return quiet(nil, ok) }
	into := func(read func(dst []byte) (int, error)) ([]byte, error) {
		// A refused read writes nothing and asks no room, so it is given none, and a read is given
		// the room that Count says, in an array that is longer, which nothing past must touch.
		n, counted := f.Count(text)
		if !counted {
			n = 0
		}
		dst := bytes.Repeat([]byte{0xa5}, n+3)
		got, err := read(dst[:n])
		if err != nil {
			if !bytes.Equal(dst, bytes.Repeat([]byte{0xa5}, n+3)) {
				return nil, errors.New("a refused read wrote into the destination")
			}
			return nil, err
		}
		if got != n || !bytes.Equal(dst[n:], []byte{0xa5, 0xa5, 0xa5}) {
			return nil, fmt.Errorf("a read into the destination answers %d of the %d counted", got, n)
		}
		return dst[:n], nil
	}
	quietInto := func(read func(dst []byte) (int, bool)) ([]byte, error) {
		return into(func(dst []byte) (int, error) {
			n, ok := read(dst)
			if !ok {
				return 0, errQuiet
			}
			return n, nil
		})
	}
	shift := len(pad)
	return map[string]answer{
		"Parse":               ans(f.Parse(text)),
		"ParseRange":          ans(f.ParseRange(padded, from, to)).by(shift),
		"ParseBytes":          ans(f.ParseBytes(array, from, to)).by(shift),
		"TryParse":            ans(quiet(f.TryParse(text))),
		"TryParseRange":       ans(quiet(f.TryParseRange(padded, from, to))),
		"TryParseBytes":       ans(quiet(f.TryParseBytes(array, from, to))),
		"ParseString":         ans(asString(f.ParseString(text))).asText(),
		"ParseStringRange":    ans(asString(f.ParseStringRange(padded, from, to))).asText().by(shift),
		"ParseStringBytes":    ans(asString(f.ParseStringBytes(array, from, to))).asText().by(shift),
		"TryParseString":      ans(quietString(f.TryParseString(text))).asText(),
		"TryParseStringRange": ans(quietString(f.TryParseStringRange(padded, from, to))).asText(),
		"TryParseStringBytes": ans(quietString(f.TryParseStringBytes(array, from, to))).asText(),
		"Valid":               ans(valid(f.Valid(text))).asCheck(),
		"ValidRange":          ans(valid(f.ValidRange(padded, from, to))).asCheck(),
		"ValidBytes":          ans(valid(f.ValidBytes(array, from, to))).asCheck(),
		"WritableString":      ans(valid(f.WritableString(text))).asCheck(),
		"ParseInto":           ans(into(func(dst []byte) (int, error) { return f.ParseInto(dst, text) })),
		"ParseIntoRange": ans(into(func(dst []byte) (int, error) {
			return f.ParseIntoRange(dst, padded, from, to)
		})).by(shift),
		"ParseIntoBytes": ans(into(func(dst []byte) (int, error) {
			return f.ParseIntoBytes(dst, array, from, to)
		})).by(shift),
		"TryParseInto": ans(quietInto(func(dst []byte) (int, bool) { return f.TryParseInto(dst, text) })),
		"TryParseIntoRange": ans(quietInto(func(dst []byte) (int, bool) {
			return f.TryParseIntoRange(dst, padded, from, to)
		})),
		"TryParseIntoBytes": ans(quietInto(func(dst []byte) (int, bool) {
			return f.TryParseIntoBytes(dst, array, from, to)
		})),
		"ParseValue":         ans(ofValue(octets.ParseValue(f, text, hexed))),
		"ParseValueRange":    ans(ofValue(octets.ParseValueRange(f, padded, from, to, hexed))).by(shift),
		"ParseValueBytes":    ans(ofValue(octets.ParseValueBytes(f, array, from, to, hexed))).by(shift),
		"TryParseValue":      ans(quietValue(octets.TryParseValue(f, text, hexed))),
		"TryParseValueRange": ans(quietValue(octets.TryParseValueRange(f, padded, from, to, hexed))),
		"TryParseValueBytes": ans(quietValue(octets.TryParseValueBytes(f, array, from, to, hexed))),
		"AppendString":       ans(asString(appendString(f, text))).asText(),
	}
}

// appendString writes text after a prefix, which a refused write leaves as it was, and a write
// keeps.
func appendString(f *octets.Format, text string) (string, error) {
	prefix := []byte("prefix")
	got, err := f.AppendString(prefix[:len(prefix):len(prefix)], text)
	if err != nil {
		if string(got) != "prefix" {
			return "", fmt.Errorf("a refused write answers %q, and not the destination", got)
		}
		return "", err
	}
	rest, ok := strings.CutPrefix(string(got), "prefix")
	if !ok {
		return "", errors.New("a write lost what the destination held")
	}
	return rest, nil
}

// errQuiet is a quiet read's false, which a case refused answers.
var errQuiet = errors.New("refused, quietly")

// An answer is what one read says.
type answer struct {
	octets []byte
	err    error
	shift  int  // The bytes before the range, which an index of a refusal counts too.
	text   bool // The read answers the text and not its octets.
	check  bool // The read answers whether it reads, and nothing else.
}

func ans(octets []byte, err error) answer { return answer{octets: octets, err: err} }
func (a answer) by(shift int) answer      { a.shift = shift; return a }
func (a answer) asText() answer           { a.text = true; return a }
func (a answer) asCheck() answer          { a.check = true; return a }
func (a answer) quiet() bool              { return errors.Is(a.err, errQuiet) }

// askFormat asks a format every read and write of a case, and holds each to its answer.
func askFormat(c suiteCase, f *octets.Format) error {
	reads := readsOf(f, c.text)
	for _, name := range slices.Sorted(maps.Keys(reads)) {
		if err := judge(c, f, reads[name]); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if c.accepted == nil {
		return nil
	}
	if n, ok := f.Count(c.text); !ok || n != len(mustHex(c.accepted)) {
		return fmt.Errorf("Count answers %d, %v, of a text of %d octets", n, ok, len(mustHex(c.accepted)))
	}
	return nil
}

func mustHex(raw json.RawMessage) []byte {
	var digits string
	if err := json.Unmarshal(raw, &digits); err != nil {
		panic(err)
	}
	o, err := hex.DecodeString(digits)
	if err != nil {
		panic(err)
	}
	return o
}

func judge(c suiteCase, f *octets.Format, a answer) error {
	if c.accepted == nil && a.quiet() {
		return nil
	}
	if a.check {
		if a.quiet() != (c.accepted == nil) {
			return fmt.Errorf("answers %v", !a.quiet())
		}
		return nil
	}
	var syntax *octets.SyntaxError
	var constraint *octets.ConstraintError
	isSyntax, isConstraint := errors.As(a.err, &syntax), errors.As(a.err, &constraint)
	switch {
	case c.reason != "":
		if !isSyntax || isConstraint {
			return fmt.Errorf("got %v, want a refusal for %s", a.err, c.reason)
		}
		want := c.index
		if want >= 0 {
			want += a.shift
		}
		if string(syntax.Reason) != c.reason || syntax.Index != want {
			return fmt.Errorf("refused for %s at %d, want %s at %d", syntax.Reason, syntax.Index, c.reason, want)
		}
	case c.constraint != "":
		if !isConstraint || isSyntax {
			return fmt.Errorf("got %v, want a refusal by %s", a.err, c.constraint)
		}
		if string(constraint.Constraint) != camel(c.constraint) {
			return fmt.Errorf("refused by %s, want %s", constraint.Constraint, camel(c.constraint))
		}
		// Where the text is of the encoding, a write of the octets that it holds breaks the same
		// option.
		if raw, err := widestOf(f).Parse(c.text); err == nil {
			if named, ok := violation(f, raw); !ok || string(named) != camel(c.constraint) {
				return fmt.Errorf("the octets of the text break %q, %v, want %s", named, ok, camel(c.constraint))
			}
		}
	default:
		if a.err != nil {
			return fmt.Errorf("refused: %w", a.err)
		}
		if a.text {
			if string(a.octets) != c.text {
				return errors.New("the text answered is not the text read")
			}
			return nil
		}
		return judgeValue(c, f, a.octets)
	}
	if a.octets != nil {
		return errors.New("octets beside a refusal")
	}
	return nil
}

// widestOf is a format of the encoding and the padding of f, and of the greatest maximum, which
// reads the octets of any text of the encoding.
func widestOf(f *octets.Format) *octets.Format {
	wide, err := octets.NewFormat(octets.Options{Encoding: f.Encoding(), MaxLength: new(int64(topMax)),
		AllowMissingPadding: f.AllowMissingPadding()})
	if err != nil {
		panic(err)
	}
	return wide
}

// camel names an option as the contract spells it, and the port in its own casing.
func camel(name string) string {
	var out strings.Builder
	for part := range strings.SplitSeq(name, "_") {
		out.WriteString(strings.ToUpper(part[:1]) + part[1:])
	}
	return out.String()
}

func judgeValue(c suiteCase, f *octets.Format, got []byte) error {
	var want string
	if err := json.Unmarshal(c.accepted, &want); err != nil {
		return fmt.Errorf("accepted: %w", err)
	}
	if got == nil {
		return errors.New("nil octets of an accepted text, which are empty and not nil")
	}
	if hexed := hex.EncodeToString(got); hexed != want {
		return fmt.Errorf("octets %s, want %s", hexed, want)
	}
	if c.written == nil {
		return errors.New("an accepted case that holds no written")
	}
	// The format writes the octets that it read, as the case writes them, after what the
	// destination held: the write rule.
	written, err := f.Append([]byte("prefix"), got)
	if err != nil || string(written) != "prefix"+*c.written || !f.Writable(got) {
		return fmt.Errorf("written %q, %v, want %s", written, err, *c.written)
	}
	if again, err := f.Parse(*c.written); err != nil || !bytes.Equal(again, got) {
		return fmt.Errorf("the text written reads %x, %v", again, err)
	}
	return nil
}

// The cases of a lone surrogate are not asked of this port, whose text is bytes. A text that holds
// U+FFFD in its place has the same bytes in number, the same characters and the same index of the
// character, and so the same answer, which the cases state.
func TestWhatLooksLikeALoneSurrogate(t *testing.T) {
	hub := hubDirectory(t, "ltr8-bytes", "LTR8_HUB_BYTES")
	res, err := judgeHub(hub, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.run != wantCasesTotal || res.skipped != 0 {
		t.Errorf("%d cases ran and %d were skipped", res.run, res.skipped)
	}
	for _, failure := range res.failures {
		t.Error(failure)
	}
}

// A path to the checkout of the hub that a planted copy is made of.
func plantedHub(t *testing.T, edit func(dir string)) *result {
	t.Helper()
	src := filepath.Join(hubDirectory(t, "ltr8-bytes", "LTR8_HUB_BYTES"), "conformance", "cases")
	hub := t.TempDir()
	dir := filepath.Join(hub, "conformance", "cases")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(src, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, entry.Name()), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	edit(dir)
	res, err := judgeHub(hub, false)
	if err != nil {
		t.Fatalf("the planted suite is not read: %v", err)
	}
	return res
}

// change replaces the first old of a file with replacement, and fails where it is not there.
func change(t *testing.T, dir, file, old, replacement string) {
	t.Helper()
	path := filepath.Join(dir, file)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), old) {
		t.Fatalf("%s holds no %q to change", file, old)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), old, replacement, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A reader that passed a wrong answer would hold the library to nothing. Each test plants one in a
// copy of the cases, and the reader must fail it, where it passes the cases as they are.
func TestAPlantedWrongAnswerFailsTheReader(t *testing.T) {
	control := plantedHub(t, func(string) {})
	if len(control.failures) != 0 || len(control.faults) != 0 || len(countsFault(control)) != 0 {
		t.Fatalf("the copy fails before anything is planted: %v %v %v", control.failures, control.faults, countsFault(control))
	}
	for _, tc := range []struct {
		name, file, old, replacement string
	}{
		{"an index", "padding.json", `"reason": "PADDING", "index": 2`, `"reason": "PADDING", "index": 1`},
		{"a reason", "padding.json", `"reason": "PADDING", "index": 2`, `"reason": "TRAILING", "index": 2`},
		{"a reason of length", "lengths.json", `"reason": "LENGTH"`, `"reason": "CHARACTER", "index": 0`},
		{"an accepted", "rfc-vectors.json", `"accepted": "666f`, `"accepted": "666e`},
		{"an accepted that is empty", "rfc-vectors.json", `"accepted": ""`, `"accepted": "00"`},
		{"a written", "rfc-vectors.json", `"written": "Zm9v"`, `"written": "Zm9w"`},
		{"a written in the wrong case", "rfc-vectors.json", `"written": "666f6f"`, `"written": "666F6F"`},
		{"a verdict, accepted for refused", "padding.json", `"refused": {"reason": "PADDING", "index": 2}`,
			`"accepted": "00", "written": "AA=="`},
		{"a verdict, refused for accepted", "rfc-vectors.json", `"input": "Zm9v", "accepted": "666f6f", "written": "Zm9v"`,
			`"input": "Zm9v", "refused": {"reason": "LENGTH"}`},
		{"a constraint", "options.json", `"refused": {"constraint": "length"}`, `"refused": {"constraint": "max_length"}`},
		{"options that make a parser", "options.json", `"options": {"min_length": -1}, "refused"`,
			`"options": {"min_length": 1}, "refused"`},
		{"options that break nothing", "options.json", `"options": {"length": 1}, "input": ""`,
			`"options": {"length": 0}, "input": ""`},
		{"an option of padding unset", "choice-missing-padding.json",
			`"options": {"allow_missing_padding": true}, "input": "TQ", "accepted"`,
			`"options": {"allow_missing_padding": false}, "input": "TQ", "accepted"`},
		{"an option of padding set", "choice-missing-padding.json",
			`"options": {"allow_missing_padding": false}, "input": "TQ", "refused"`,
			`"options": {"allow_missing_padding": true}, "input": "TQ", "refused"`},
		{"a padding that makes a format", "choice-missing-padding.json",
			`"format": "base32", "options": {"allow_missing_padding": true}, "refused": {"options": true}`,
			`"format": "base64", "options": {"allow_missing_padding": true}, "refused": {"options": true}`},
		{"a written short of its padding", "choice-missing-padding.json", `"input": "TQ", "accepted": "4d", "written": "TQ=="`,
			`"input": "TQ", "accepted": "4d", "written": "TQ"`},
		{"an index of a long text", "long-texts.json", `"index": 20`, `"index": 19`},
		{"an option of padding that is no boolean", "choice-missing-padding.json", `"allow_missing_padding": true`,
			`"allow_missing_padding": 1`},
	} {
		t.Run("failure/"+tc.name, func(t *testing.T) {
			res := plantedHub(t, func(dir string) { change(t, dir, tc.file, tc.old, tc.replacement) })
			if len(res.failures) == 0 {
				t.Errorf("the reader passed a wrong answer; faults %v", res.faults)
			}
		})
	}
	for _, tc := range []struct {
		name, file, old, replacement string
	}{
		{"a byte past ASCII", "lengths.json", `"about": "`, "\"about\": \"\u00e9"},
		{"a family that is not the file's", "lengths.json", `{"family": "lengths"`, `{"family": "length"`},
		{"a key the contract does not name", "lengths.json", `{"id": `, `{"planted": 1, "id": `},
		{"a format the hub does not list", "lengths.json", `"format": "base64"`, `"format": "base58"`},
		{"a null", "lengths.json", `"about": "`, `"planted": null, "about": "`},
		{"an id of another family", "lengths.json", `{"id": "lengths.`, `{"id": "length.`},
		{"an index outside the text", "padding.json", `"reason": "PADDING", "index": 2`, `"reason": "PADDING", "index": 99`},
		{"a reason the hub does not list", "lengths.json", `"reason": "LENGTH"`, `"reason": "END"`},
		{"a reason that the format does not list", "padding.json", `"input": "4d==", "refused": {"reason": "CHARACTER"`,
			`"input": "4d==", "refused": {"reason": "TRAILING"`},
		{"an option the hub does not list", "options.json", `"options": {"length": 0}`, `"options": {"planted": 0}`},
		{"a constraint no option sets", "options.json", `"refused": {"constraint": "length"}`, `"refused": {"constraint": "min_length"}`},
		{"an array that holds no lone surrogate", "lengths.json", `"input": "`, `"input": [49]}, {"planted": "`},
	} {
		t.Run("fault/"+tc.name, func(t *testing.T) {
			res := plantedHub(t, func(dir string) { change(t, dir, tc.file, tc.old, tc.replacement) })
			if len(res.faults) == 0 {
				t.Errorf("the reader passed a fault of the suite; failures %v", res.failures)
			}
		})
	}
	t.Run("count/a file gone", func(t *testing.T) {
		res := plantedHub(t, func(dir string) {
			if err := os.Remove(filepath.Join(dir, "padding.json")); err != nil {
				t.Fatal(err)
			}
		})
		if len(countsFault(res)) == 0 {
			t.Error("a suite without a family passed")
		}
	})
	t.Run("count/a case gone", func(t *testing.T) {
		res := plantedHub(t, func(dir string) {
			raw, err := os.ReadFile(filepath.Join(dir, "rfc-vectors.json"))
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(string(raw), "\n")
			lines = slices.Delete(lines, 2, 3)
			if err := os.WriteFile(filepath.Join(dir, "rfc-vectors.json"), []byte(strings.Join(lines, "\n")), 0o644); err != nil {
				t.Fatal(err)
			}
		})
		if len(countsFault(res)) == 0 {
			t.Error("a suite with a case less passed")
		}
	})
}

// recorder is a failer that keeps what it is told, so that a test can see that hubDirectory fails
// and does not skip.
type recorder struct{ failed, skipped int }

func (*recorder) Helper()        {}
func (r *recorder) Fatal(...any) { r.failed++ }
func (r *recorder) Skip(...any)  { r.skipped++ }
