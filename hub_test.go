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
		lengths:     []string{"min_length", "max_length", "length"},
		unplaced:    []string{"LENGTH"},
	}
}

var formats = map[string]suiteFormat{
	"base64":    formatOf("LENGTH", "CHARACTER", "PADDING", "TRAILING"),
	"base64url": formatOf("LENGTH", "CHARACTER", "PADDING", "TRAILING"),
	"base32":    formatOf("LENGTH", "CHARACTER", "PADDING"),
	"base16":    formatOf("LENGTH", "CHARACTER"),
}

// declared is the capabilities this port declares it lacks: a Go string is bytes, and a lone
// surrogate has none. It has every other capability that the suite marks, and declares none of
// them: it reads octets, its write takes every option, its write's refusal carries its constraint,
// its count and its bound, and it has allow_missing_padding.
var declared = []string{"lone_surrogates"}

// answerCapabilities are the capabilities of an answer, which skip no case.
var answerCapabilities = []string{"write_reasons", "count"}

// The cases of the suite at the commit that scripts/fetch-references.sh pins, by family, by format
// and by capability, as the hub's README counts them. A moved pin changes them, and shows here what
// it brings.
var (
	wantCases = map[string]int{
		"alphabets": 554, "beyond-ascii": 320, "choice-length-limit": 471, "choice-missing-padding": 985,
		"choice-trailing-bits": 62, "first-fault": 35, "host-decoders": 149, "lengths": 70, "long-texts": 324,
		"missing-padding": 942, "module-tables": 48, "no-utf8": 659, "octets": 724, "options": 226, "padding": 145,
		"rfc-vectors": 28, "sampled": 600, "writing": 424,
	}
	wantFormats = map[string]int{"base64": 2418, "base64url": 2155, "base32": 1074, "base16": 1119}
	wantMarked  = map[string]int{
		"octets": 859, "lone_surrogates": 64, "write_options": 508, "write_reasons": 252, "count": 932,
		"allow_missing_padding": 985,
	}
	wantSkipped = map[string]int{"lone_surrogates": 64}
)

const (
	wantCasesTotal = 6766
	// wantNegative is the cases that state an option below 0, which this port's int64 holds, and
	// refuses: the contract's twelve, run and not skipped.
	wantNegative = 12
	// wantValues is the cases that hold a value, which the writes are asked; 508 of them under
	// options.
	wantValues = 564
)

// wantAsked is how many times the reader asks each entry point of the library over the suite, but
// the cases of a lone surrogate: a call taken out of the reader is seen here. Each read, the write
// of a text and the check of a write of a text are asked of every case of a text, of the format of
// its options and of the standard format where it sets none.
var wantAsked = func() map[string]int {
	asked := map[string]int{
		"NewFormat": 6702, "Count": 2900,
		"write of the octets read Append": 2900, "write of the octets read Writable": 2900,
		"write again Append": 199, "write again Writable": 199,
		"write of a value Append": 628, "write of a value Writable": 628,
	}
	for _, read := range []string{
		"Parse", "ParseRange", "ParseBytes", "TryParse", "TryParseRange", "TryParseBytes",
		"ParseString", "ParseStringRange", "ParseStringBytes", "TryParseString", "TryParseStringRange",
		"TryParseStringBytes", "Valid", "ValidRange", "ValidBytes", "ParseInto", "ParseIntoRange",
		"ParseIntoBytes", "TryParseInto", "TryParseIntoRange", "TryParseIntoBytes", "ParseValue",
		"ParseValueRange", "ParseValueBytes", "TryParseValue", "TryParseValueRange", "TryParseValueBytes",
		"AppendString", "WritableString",
	} {
		asked["read "+read] = 10373
	}
	return asked
}()

// wantHeld is how many times the reader compares each part of an answer that not every case
// states: a comparison taken out of the reader is seen here.
var wantHeld = map[string]int{
	"index": 53976, "count": 8797, "bound": 8797, "text written": 3276, "check of a write": 3727,
	"read back": 3276, "standard": 4367,
}

type result struct {
	files, cases, run, passed, negative, values int
	perFormat, perFamily, marked, skipped       map[string]int
	asked, held                                 map[string]int
	failures                                    []string
	faults                                      []string
}

func newResult() *result {
	return &result{perFamily: map[string]int{}, perFormat: map[string]int{}, marked: map[string]int{},
		skipped: map[string]int{}, asked: map[string]int{}, held: map[string]int{}}
}

// marksOf is the capabilities a case marks, as the hub's README says what marks each.
func marksOf(c suiteCase) []string {
	var marks []string
	if c.ofOctets {
		marks = append(marks, "octets")
	}
	if c.loneSurrogate {
		marks = append(marks, "lone_surrogates")
	}
	if c.value != nil && len(c.options) > 0 {
		marks = append(marks, "write_options")
	}
	if c.value != nil && (c.reason != "" || c.constraint != "") {
		marks = append(marks, "write_reasons")
	}
	if c.count >= 0 {
		marks = append(marks, "count")
	}
	_, padding := c.options["allow_missing_padding"]
	if family, _, _ := strings.Cut(c.id, "."); padding || family == "choice-missing-padding" {
		marks = append(marks, "allow_missing_padding")
	}
	return marks
}

// skipFor is the capability for which a case is skipped: the first it marks that this port
// declares it lacks, but a capability of an answer, which skips nothing. It is "" for a case run.
func skipFor(marks []string) string {
	for _, mark := range marks {
		if slices.Contains(declared, mark) && !slices.Contains(answerCapabilities, mark) {
			return mark
		}
	}
	return ""
}

// judgeHub asks the library every case of the suite of the hub checked out at hub but those of a
// capability declared. With lone set, it asks those of a lone surrogate too, which the reader's
// text holds as U+FFFD.
func judgeHub(hub string, lone bool) (*result, error) {
	cases, err := readSuite(hub, formats)
	res := newResult()
	res.cases = len(cases)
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
		marks := marksOf(c)
		for _, mark := range marks {
			res.marked[mark]++
		}
		if skip := skipFor(marks); skip != "" && !(lone && skip == "lone_surrogates") {
			res.skipped[skip]++
			continue
		}
		res.run++
		if c.value != nil {
			res.values++
		}
		negative, err := res.ask(c)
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
	t.Log(line(res))
}

// line is the reader's report: the files, the cases run and passed, and every skip, by the
// capability it is for.
func line(res *result) string {
	var skips []string
	for _, capability := range slices.Sorted(maps.Keys(res.skipped)) {
		skips = append(skips, fmt.Sprintf("%d for %s", res.skipped[capability], capability))
	}
	if len(skips) == 0 {
		skips = []string{"none"}
	}
	return fmt.Sprintf("%d files, %d cases: %d ran and %d passed; skipped %s, for what this port "+
		"declares it lacks; no capability of an answer declared; %d values written, %d counts and %d bounds held",
		res.files, res.cases, res.run, res.passed, strings.Join(skips, ", "), res.values,
		res.held["count"], res.held["bound"])
}

// countsFault says where the suite or the reader is not the one these counts are of: a moved pin,
// a suite of which a file is gone, or a call or a comparison taken out of the reader.
func countsFault(res *result) (problems []string) {
	for _, tc := range []struct {
		name      string
		got, want map[string]int
	}{
		{"the cases by family", res.perFamily, wantCases},
		{"the cases by format", res.perFormat, wantFormats},
		{"the cases by capability", res.marked, wantMarked},
		{"the cases skipped", res.skipped, wantSkipped},
		{"the entry points asked", res.asked, wantAsked},
		{"the comparisons made", res.held, wantHeld},
	} {
		if !maps.Equal(tc.got, tc.want) {
			problems = append(problems, fmt.Sprintf("%s:\n got %v\nwant %v", tc.name, tc.got, tc.want))
		}
	}
	skipped := 0
	for _, n := range wantSkipped {
		skipped += n
	}
	for _, tc := range []struct {
		name      string
		got, want int
	}{
		{"files", res.files, len(wantCases)},
		{"cases", res.cases, wantCasesTotal},
		{"cases ran", res.run, wantCasesTotal - skipped},
		{"cases of a value ran", res.values, wantValues},
		{"cases of an option below 0 ran", res.negative, wantNegative},
	} {
		if tc.got != tc.want {
			problems = append(problems, fmt.Sprintf("%d %s, want %d", tc.got, tc.name, tc.want))
		}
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
	for _, m := range regexp.MustCompile("(?m)^\\| `([^`]+)` \\| ([0-9,]+) \\|").FindAllStringSubmatch(readme, -1) {
		capabilities[m[1]], _ = strconv.Atoi(strings.ReplaceAll(m[2], ",", ""))
	}
	if !maps.Equal(capabilities, wantMarked) {
		t.Errorf("the README's capabilities:\n got %v\nwant %v", capabilities, wantMarked)
	}
	if !strings.Contains(readme, "\nNo option of this library is a writer's.\n") ||
		!strings.Contains(readme, "\nNo format of this library has a writer's reason.\n") {
		t.Error("the README lists a writer's option or a writer's reason, which this reader asks of none")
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

// A suite that is not there is a failure and not a pass, and a failure and not a skip; so is a
// suite of another version.
func TestAMissingSuiteFails(t *testing.T) {
	empty := t.TempDir()
	if err := os.MkdirAll(filepath.Join(empty, "conformance", "cases"), 0o755); err != nil {
		t.Fatal(err)
	}
	if res, err := judgeHub(empty, false); err == nil && len(res.faults) == 0 {
		t.Error("a suite with no README passed")
	}
	readme := filepath.Join(empty, "conformance", "cases", "README.md")
	for _, version := range []string{"2", "4"} {
		line := "The cases are written to version " + version + " of the case format.\n"
		if err := os.WriteFile(readme, []byte(line), 0o644); err != nil {
			t.Fatal(err)
		}
		if res, err := judgeHub(empty, false); err == nil && (len(res.faults) == 0 ||
			!strings.Contains(res.faults[0], "of version "+version+", and this reads version 3")) {
			t.Errorf("a suite of version %s: %v", version, res.faults)
		}
	}
	if err := os.WriteFile(readme, []byte("The cases are written to version 3 of the case format.\n"), 0o644); err != nil {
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
func (res *result) ask(c suiteCase) (negative bool, err error) {
	encoding := encodings[c.format]
	options, negative, err := optionsOf(c)
	if err != nil {
		return negative, err
	}
	options.Encoding = encoding
	res.asked["NewFormat"]++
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
		name := "the format of the options"
		if f == standard(encoding) {
			name = "the standard format"
			res.held["standard"]++
		}
		if c.hasText {
			err = res.askText(c, f, options)
		} else {
			err = res.askValue(c, f, options)
		}
		if err != nil {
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

// boundOf is the bound a refusal for a length is held to: the option the constraint names, as the
// case sets it, or the default the hub's README states, 16 MiB of max_length, and 128 MiB where
// length is set and max_length is not.
func boundOf(options octets.Options, constraint string) int64 {
	switch {
	case constraint == "min_length" && options.MinLength != nil:
		return *options.MinLength
	case constraint == "length" && options.Length != nil:
		return *options.Length
	case constraint != "max_length":
		return -1
	case options.MaxLength != nil:
		return *options.MaxLength
	case options.Length != nil:
		return topMax
	}
	return defMax
}

// A stated refusal is what a case says a read or a write refuses for: a reason and, where it is
// compared, an index; or a constraint, with its count and its bound.
type stated struct {
	reason       string
	index        int // -1 where none is compared.
	constraint   string
	count, bound int64 // -1 where the case states none.
}

// refusalOf is the refusal a case states, its bound built from the case's options.
func refusalOf(c suiteCase, options octets.Options) stated {
	r := stated{reason: c.reason, index: c.index, constraint: c.constraint, count: c.count, bound: -1}
	if c.constraint != "" {
		r.bound = boundOf(options, c.constraint)
	}
	return r
}

// askText asks a format every read of a case's text and the write of the text; of an accepted text,
// the count and every write of the octets read; and of a text refused for an option of length, the
// write again of the octets it holds, read with the lengths left out.
func (res *result) askText(c suiteCase, f *octets.Format, options octets.Options) error {
	reads := readsOf(f, c.text)
	want := refusalOf(c, options)
	for _, name := range slices.Sorted(maps.Keys(reads)) {
		res.asked["read "+name]++
		if err := res.judge(c, want, reads[name]); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	switch {
	case c.accepted != nil:
		raw := mustHex(c.accepted)
		res.asked["Count"]++
		n, ok := f.Count(c.text)
		if err := judgeCount(raw, n, ok); err != nil {
			return err
		}
		for name, w := range writesOf(f, raw) {
			res.asked["write of the octets read "+name]++
			if err := res.judgeWrite(stated{}, c.written, w); err != nil {
				return fmt.Errorf("%s of the octets read: %w", name, err)
			}
		}
		return res.readBack(f, c.written, raw)
	case c.constraint != "":
		raw, err := widestOf(f).Parse(c.text)
		if err != nil {
			return nil // A text not of the format gives no octets, and no write is asked.
		}
		for name, w := range writesOf(f, raw) {
			res.asked["write again "+name]++
			if err := res.judgeWrite(want, nil, w); err != nil {
				return fmt.Errorf("%s of the octets of a text refused: %w", name, err)
			}
		}
	}
	return nil
}

// askValue asks a format every write of a case's value.
func (res *result) askValue(c suiteCase, f *octets.Format, options octets.Options) error {
	raw, err := valueOf(c.value)
	if err != nil {
		return err
	}
	for name, w := range writesOf(f, raw) {
		res.asked["write of a value "+name]++
		if err := res.judgeWrite(refusalOf(c, options), c.written, w); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if c.written != nil {
		return res.readBack(f, c.written, raw)
	}
	return nil
}

// valueOf makes the port's value of a case's value: its octets, of lower-case base16.
func valueOf(raw json.RawMessage) ([]byte, error) {
	var digits string
	if err := json.Unmarshal(raw, &digits); err != nil {
		return nil, fmt.Errorf("a value that is no string: %w", err)
	}
	o, err := hex.DecodeString(digits)
	if err != nil || strings.ToLower(digits) != digits {
		return nil, fmt.Errorf("a value, %q, that is no lower-case base16", digits)
	}
	return o, nil
}

// readBack holds the write rule: the text written reads back, by the same format, as the octets
// written.
func (res *result) readBack(f *octets.Format, written *string, raw []byte) error {
	if written == nil {
		return errors.New("an accepted case that holds no written")
	}
	res.held["read back"]++
	if again, err := f.Parse(*written); err != nil || !bytes.Equal(again, raw) {
		return fmt.Errorf("the text written reads %x, %v, and not the octets written", again, err)
	}
	return nil
}

// judgeCount holds Count of an accepted text to the octets read.
func judgeCount(raw []byte, n int, ok bool) error {
	if !ok || n != len(raw) {
		return fmt.Errorf("Count answers %d, %v, of a text of %d octets", n, ok, len(raw))
	}
	return nil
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

func mustHex(raw json.RawMessage) []byte {
	o, err := valueOf(raw)
	if err != nil {
		panic(err)
	}
	return o
}

// judge holds one read of a case's text to the case.
func (res *result) judge(c suiteCase, want stated, a answer) error {
	refused := c.accepted == nil
	if a.check || a.quiet() {
		if a.quiet() != refused {
			return fmt.Errorf("answers %v, and the case is %s", !a.quiet(), verdict(refused))
		}
		if a.check || refused {
			return nil
		}
	}
	if refused {
		if a.err == nil {
			return fmt.Errorf("reads %x, and the case is refused", a.octets)
		}
		if a.octets != nil {
			return errors.New("octets beside a refusal")
		}
		if want.index >= 0 {
			want.index += a.shift
		}
		return res.judgeRefusal(want, a.err)
	}
	if a.err != nil {
		return fmt.Errorf("refused, and the case is accepted: %w", a.err)
	}
	if a.text {
		if string(a.octets) != c.text {
			return fmt.Errorf("answers the text %q, and not the text read", a.octets)
		}
		return nil
	}
	return judgeValue(c, a.octets)
}

func verdict(refused bool) string {
	if refused {
		return "refused"
	}
	return "accepted"
}

// judgeRefusal holds a refusal to the one a case states: of its kind, its reason and its index, or
// its constraint, its count and its bound.
func (res *result) judgeRefusal(want stated, err error) error {
	var syntax *octets.SyntaxError
	var constraint *octets.ConstraintError
	isSyntax, isConstraint := errors.As(err, &syntax), errors.As(err, &constraint)
	if want.reason != "" {
		if !isSyntax {
			return fmt.Errorf("refused with %T, %v, and not a *SyntaxError for %s", err, err, want.reason)
		}
		if string(syntax.Reason) != want.reason {
			return fmt.Errorf("refused for %s, want %s", syntax.Reason, want.reason)
		}
		if want.index >= 0 {
			res.held["index"]++
			if syntax.Index != want.index {
				return fmt.Errorf("refused at %d, want %d", syntax.Index, want.index)
			}
		}
		return nil
	}
	if !isConstraint {
		return fmt.Errorf("refused with %T, %v, and not a *ConstraintError for %s", err, err, want.constraint)
	}
	if string(constraint.Constraint) != camel(want.constraint) {
		return fmt.Errorf("refused by %s, want %s", constraint.Constraint, camel(want.constraint))
	}
	if want.count >= 0 {
		res.held["count"]++
		if constraint.Count != want.count {
			return fmt.Errorf("refused by %s with a count of %d, want %d", want.constraint, constraint.Count, want.count)
		}
	}
	if want.bound >= 0 {
		res.held["bound"]++
		if constraint.Bound != want.bound {
			return fmt.Errorf("refused by %s with a bound of %d, want %d", want.constraint, constraint.Bound, want.bound)
		}
	}
	return nil
}

// widestOf is a format of the encoding and the padding of f, and of the greatest maximum, which
// reads the octets of any text of the encoding: the case's options with each of a length left out.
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

// judgeValue holds the octets a read answers to the case's accepted.
func judgeValue(c suiteCase, got []byte) error {
	if got == nil {
		return errors.New("nil octets of an accepted text, which are empty and not nil")
	}
	if want := mustHex(c.accepted); !bytes.Equal(got, want) {
		return fmt.Errorf("octets %x, want %x", got, want)
	}
	return nil
}

// A write is what one write of octets answers: the text it appended, or its refusal; for the check
// of a write, errQuiet where it answers false; and what it did to its destination that it must not.
type write struct {
	text  string
	err   error
	check bool
	sink  error
}

// sentinel fills a destination's room past its length, which a refused write must leave as it was.
const sentinel = 0xa5

// writesOf asks a format each write of octets and its check. Append is given a destination that
// holds a prefix and has room for the text past it, so that a write appends in place, and a
// refused write that touches the room is seen.
func writesOf(f *octets.Format, raw []byte) map[string]write {
	w := sinkOf(func(dst []byte) ([]byte, error) { return f.Append(dst, raw) }, 2*len(raw)+16)
	checked := write{check: true}
	if !f.Writable(raw) {
		checked.err = errQuiet
	}
	return map[string]write{"Append": w, "Writable": checked}
}

// sinkOf makes a write into a destination that holds a prefix and room past it, and says what it
// answered and what it did to the destination that it must not.
func sinkOf(appendTo func(dst []byte) ([]byte, error), room int) write {
	backing := bytes.Repeat([]byte{sentinel}, len("prefix")+room)
	copy(backing, "prefix")
	out, err := appendTo(backing[:len("prefix")])
	w := write{err: err}
	switch {
	case err != nil && (len(out) != len("prefix") || string(out) != "prefix"):
		w.sink = fmt.Errorf("a refused write answers %q, and not the destination as it was", out)
	case err != nil && bytes.Count(backing, []byte{sentinel}) != len(backing)-len("prefix"):
		w.sink = errors.New("a refused write wrote into the destination's room")
	case err == nil && !bytes.HasPrefix(out, []byte("prefix")):
		w.sink = errors.New("a write lost what the destination held")
	case err == nil:
		w.text = string(out[len("prefix"):])
	}
	return w
}

// judgeWrite holds one write to what a case states: the text written, or the refusal.
func (res *result) judgeWrite(want stated, written *string, w write) error {
	if w.sink != nil {
		return w.sink
	}
	refused := written == nil
	if w.check {
		res.held["check of a write"]++
		if errors.Is(w.err, errQuiet) != refused {
			return fmt.Errorf("answers %v, and the write is %s", !errors.Is(w.err, errQuiet), verdict(refused))
		}
		return nil
	}
	if refused {
		if w.err == nil {
			return fmt.Errorf("writes %q, and the case refuses it", w.text)
		}
		want.index = -1 // A write's index is no part of the case.
		return res.judgeRefusal(want, w.err)
	}
	if w.err != nil {
		return fmt.Errorf("refused, and the case writes %q: %w", *written, w.err)
	}
	res.held["text written"]++
	if w.text != *written {
		return fmt.Errorf("writes %q, want %q", w.text, *written)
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
	if res.run != wantCasesTotal || len(res.skipped) != 0 {
		t.Errorf("%d cases ran and %v were skipped", res.run, res.skipped)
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
		{"a constraint", "options.json", `"refused": {"constraint": "length", "count": 0}`,
			`"refused": {"constraint": "max_length", "count": 0}`},
		{"a count", "options.json", `"refused": {"constraint": "length", "count": 0}`,
			`"refused": {"constraint": "length", "count": 1}`},
		{"a value written", "writing.json", `"value": "66", "written": "Zg=="`, `"value": "66", "written": "Zh=="`},
		{"a value of another octet", "writing.json", `"value": "66", "written": "Zg=="`, `"value": "67", "written": "Zg=="`},
		{"a value written for one refused", "writing.json",
			`"value": "", "refused": {"constraint": "min_length", "count": 0}`, `"value": "", "written": ""`},
		{"a value refused for one written", "writing.json", `"value": "66", "written": "Zg=="`,
			`"value": "66", "refused": {"constraint": "max_length", "count": 1}`},
		{"a value refused for another constraint", "writing.json",
			`"value": "", "refused": {"constraint": "min_length", "count": 0}`,
			`"value": "", "refused": {"constraint": "max_length", "count": 0}`},
		{"a value refused with another count", "writing.json",
			`"value": "", "refused": {"constraint": "min_length", "count": 0}`,
			`"value": "", "refused": {"constraint": "min_length", "count": 1}`},
		{"a write under missing padding short of its padding", "choice-missing-padding.json",
			`"value": "4d", "written": "TQ=="`, `"value": "4d", "written": "TQ"`},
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
		{"a constraint no option sets", "options.json", `"refused": {"constraint": "length", "count": 0}`,
			`"refused": {"constraint": "min_length", "count": 0}`},
		{"a refusal for a length without a count", "options.json", `"refused": {"constraint": "length", "count": 0}`,
			`"refused": {"constraint": "length"}`},
		{"a count beside a reason", "lengths.json", `"reason": "LENGTH"}`, `"reason": "LENGTH", "count": 1}`},
		{"an index beside a reason that names no position", "lengths.json", `"reason": "LENGTH"}`,
			`"reason": "LENGTH", "index": 0}`},
		{"no index beside a reason that names one", "padding.json", `"reason": "PADDING", "index": 2}`,
			`"reason": "PADDING"}`},
		{"a count that is no integer", "options.json", `"constraint": "length", "count": 0}`,
			`"constraint": "length", "count": 0.5}`},
		{"an index of a value", "writing.json", `"value": "", "refused": {"constraint": "min_length", "count": 0}`,
			`"value": "", "refused": {"reason": "LENGTH", "index": 0}`},
		{"a space more", "lengths.json", `", "format"`, `",  "format"`},
		{"keys out of their order", "lengths.json", `"format": "base64", "input": "T"`, `"input": "T", "format": "base64"`},
		{"an escape in upper case", "beyond-ascii.json", `\u00e9`, `\u00E9`},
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

// The hub's own tool plants wrong answers, wrong writes and breaches of the layout in copies of the
// suite, of three kinds, and the reader fails each copy: every case or file it names is a failure
// or a fault of the reader, or a count of it is wrong.
func TestTheHubsPlantsFailTheReader(t *testing.T) {
	hub := hubDirectory(t, "ltr8-bytes", "LTR8_HUB_BYTES")
	tool := filepath.Join(hub, "conformance", "tools", "ltr8cases.py")
	if _, err := os.Stat(tool); err != nil {
		t.Fatalf("the hub's tools are not here; ./scripts/fetch-references.sh fetches them: %v", err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("the hub's plants need Python 3.11 or later: %v", err)
	}
	for _, kind := range []string{"answer", "write", "layout"} {
		t.Run(kind, func(t *testing.T) {
			copied := t.TempDir()
			out := filepath.Join(copied, "conformance", "cases")
			planted, err := exec.Command(python, "-I", tool, "plant", "--kind", kind,
				"--cases", filepath.Join(hub, "conformance", "cases"), "--out", out).CombinedOutput()
			if err != nil {
				t.Fatalf("the hub's plant: %v\n%s", err, planted)
			}
			res, err := judgeHub(copied, false)
			if err != nil {
				t.Fatal(err)
			}
			said := strings.Join(append(append(slices.Clone(res.failures), res.faults...), countsFault(res)...), "\n")
			notes := strings.Split(strings.TrimSpace(string(planted)), "\n")
			if len(notes) < 3 {
				t.Fatalf("the hub planted %q", notes)
			}
			for _, note := range notes {
				// A note names a case, or a file and what was breached in it. Options put beside a
				// value that held none are seen as a case more of write_options, which the
				// reader counts.
				named, _, _ := strings.Cut(note, ":")
				if !strings.Contains(said, named+":") && !strings.Contains(said, named+`"`) &&
					!(kind == "write" && strings.Contains(note, "beside a value") &&
						strings.Contains(said, "the cases by capability")) {
					t.Errorf("planted %q, which the reader did not report", note)
				}
			}
		})
	}
}

// A comparison that no wrong answer fails compares nothing. Each part of an answer the reader
// compares is given wrong, in place of the library's, and the reader fails it; the library's own
// answer, given the same way, passes.
func TestTheReaderFailsAWrongAnswerOfEachKind(t *testing.T) {
	hub := hubDirectory(t, "ltr8-bytes", "LTR8_HUB_BYTES")
	cases, err := readSuite(hub, formats)
	if err != nil {
		t.Fatal(err)
	}
	find := func(id string) suiteCase {
		t.Helper()
		for _, c := range cases {
			if c.id == id {
				return c
			}
		}
		t.Fatalf("no case %s", id)
		return suiteCase{}
	}
	formatOfCase := func(c suiteCase) (*octets.Format, octets.Options) {
		t.Helper()
		options, _, err := optionsOf(c)
		if err != nil {
			t.Fatal(err)
		}
		options.Encoding = encodings[c.format]
		f, err := octets.NewFormat(options)
		if err != nil {
			t.Fatal(err)
		}
		return f, options
	}
	res := newResult()
	accepted := find("rfc-vectors.base64.4")  // "Zm9v", 666f6f
	reasoned := find("padding.base64.last.2") // a PADDING at an index
	bounded := find("options.base64.2")       // length 1, "": length, count 0
	if accepted.accepted == nil || reasoned.reason == "" || reasoned.index < 0 || bounded.count < 0 {
		t.Fatal("the cases chosen are not of the kinds wanted")
	}
	octetsOf := mustHex(accepted.accepted)
	for _, tc := range []struct {
		name string
		c    suiteCase
		a    answer
		pass bool
	}{
		{"the library's octets", accepted, ans(octetsOf, nil), true},
		{"the library's reason and index", reasoned, ans(nil, &octets.SyntaxError{Reason: octets.Reason(reasoned.reason), Index: reasoned.index}), true},
		{"the library's constraint, count and bound", bounded, ans(nil, &octets.ConstraintError{Constraint: octets.ConstraintLength, Count: 0, Bound: 1}), true},
		{"the library's text", accepted, ans([]byte(accepted.text), nil).asText(), true},
		{"the library's check", accepted, ans(nil, nil).asCheck(), true},
		{"a verdict: refused for accepted", accepted, ans(nil, &octets.SyntaxError{Reason: octets.ReasonLength, Index: -1}), false},
		{"a verdict: accepted for refused", reasoned, ans([]byte{1}, nil), false},
		{"a verdict: quiet true for refused", reasoned, ans(nil, nil), false},
		{"a verdict: quiet false for accepted", accepted, ans(nil, errQuiet), false},
		{"a check: true for refused", reasoned, ans(nil, nil).asCheck(), false},
		{"a check: false for accepted", accepted, ans(nil, errQuiet).asCheck(), false},
		{"a reason", reasoned, ans(nil, &octets.SyntaxError{Reason: octets.ReasonTrailing, Index: reasoned.index}), false},
		{"an index", reasoned, ans(nil, &octets.SyntaxError{Reason: octets.Reason(reasoned.reason), Index: reasoned.index + 1}), false},
		{"an index of a range, not moved", reasoned, ans(nil, &octets.SyntaxError{Reason: octets.Reason(reasoned.reason), Index: reasoned.index}).by(3), false},
		{"a kind: a constraint for a reason", reasoned, ans(nil, &octets.ConstraintError{Constraint: octets.ConstraintLength}), false},
		{"a kind: a reason for a constraint", bounded, ans(nil, &octets.SyntaxError{Reason: octets.ReasonLength, Index: -1}), false},
		{"a kind: an error of no kind", bounded, ans(nil, errors.New("planted")), false},
		{"a constraint", bounded, ans(nil, &octets.ConstraintError{Constraint: octets.ConstraintMaxLength, Count: 0, Bound: 1}), false},
		{"a count", bounded, ans(nil, &octets.ConstraintError{Constraint: octets.ConstraintLength, Count: 1, Bound: 1}), false},
		{"a bound", bounded, ans(nil, &octets.ConstraintError{Constraint: octets.ConstraintLength, Count: 0, Bound: 2}), false},
		{"the octets read", accepted, ans([]byte("fop"), nil), false},
		{"the octets read, nil for empty", find("rfc-vectors.base64.1"), ans(nil, nil), false},
		{"octets beside a refusal", reasoned, ans([]byte{1}, &octets.SyntaxError{Reason: octets.Reason(reasoned.reason), Index: reasoned.index}), false},
		{"the text answered", accepted, ans([]byte("Zm9w"), nil).asText(), false},
	} {
		_, options := formatOfCase(tc.c)
		if err := res.judge(tc.c, refusalOf(tc.c, options), tc.a); (err == nil) != tc.pass {
			t.Errorf("a read, %s: %v", tc.name, err)
		}
	}
	if judgeCount(octetsOf, len(octetsOf), true) != nil || judgeCount(octetsOf, len(octetsOf)+1, true) == nil ||
		judgeCount(octetsOf, len(octetsOf), false) == nil {
		t.Error("Count: a wrong count passes, or the right one fails")
	}

	value := find("writing.base64.plain.2")    // 66, written "Zg=="
	refused := find("writing.base64.bounds.2") // min_length 1 of "": min_length, count 0
	if value.written == nil || refused.count < 0 {
		t.Fatal("the cases chosen are not of the kinds wanted")
	}
	f, _ := formatOfCase(value)
	g, gOptions := formatOfCase(refused)
	if err := res.readBack(f, value.written, []byte{0x66}); err != nil {
		t.Errorf("the read back of the library's text: %v", err)
	}
	if err := res.readBack(f, value.written, []byte{0x67}); err == nil {
		t.Error("the read back of a text that reads other octets passes")
	}
	want := refusalOf(refused, gOptions)
	writes := writesOf(g, nil)
	for _, tc := range []struct {
		name    string
		want    stated
		written *string
		w       write
		pass    bool
	}{
		{"the library's text", stated{}, value.written, writesOf(f, []byte{0x66})["Append"], true},
		{"the library's check of a text", stated{}, value.written, writesOf(f, []byte{0x66})["Writable"], true},
		{"the library's refusal", want, nil, writes["Append"], true},
		{"the library's check of a refusal", want, nil, writes["Writable"], true},
		{"a text written", stated{}, value.written, write{text: "Zh=="}, false},
		{"a verdict: refused for written", stated{}, value.written, write{err: writes["Append"].err}, false},
		{"a verdict: written for refused", want, nil, write{text: ""}, false},
		{"a check: true for refused", want, nil, write{check: true}, false},
		{"a check: false for written", stated{}, value.written, write{check: true, err: errQuiet}, false},
		{"a constraint", want, nil, write{err: &octets.ConstraintError{Constraint: octets.ConstraintMaxLength, Count: 0, Bound: 1}}, false},
		{"a count", want, nil, write{err: &octets.ConstraintError{Constraint: octets.ConstraintMinLength, Count: 1, Bound: 1}}, false},
		{"a bound", want, nil, write{err: &octets.ConstraintError{Constraint: octets.ConstraintMinLength, Count: 0, Bound: 0}}, false},
		{"a kind", want, nil, write{err: &octets.SyntaxError{Reason: octets.ReasonLength, Index: -1}}, false},
		{"a refused write that appends to its sink", want, nil, write{err: writes["Append"].err, sink: errors.New("planted")}, false},
	} {
		if err := res.judgeWrite(tc.want, tc.written, tc.w); (err == nil) != tc.pass {
			t.Errorf("a write, %s: %v", tc.name, err)
		}
	}
	// A refused write that touches its destination is seen by writesOf, through a format whose
	// Append is the library's, of a WriteRefusal that returns the error and writes the destination.
	if w := writesOf(g, nil)["Append"]; w.sink != nil {
		t.Errorf("the library's refused write touches its sink: %v", w.sink)
	}
	for name, wrong := range map[string]func(dst []byte) ([]byte, error){
		"appended":        func(dst []byte) ([]byte, error) { return append(dst, 'x'), errors.New("planted") },
		"into the room":   func(dst []byte) ([]byte, error) { _ = append(dst, 'x'); return dst, errors.New("planted") },
		"emptied":         func(dst []byte) ([]byte, error) { return dst[:0], errors.New("planted") },
		"lost its prefix": func(dst []byte) ([]byte, error) { return []byte("Zg=="), nil },
	} {
		if w := sinkOf(wrong, 16); w.sink == nil {
			t.Errorf("a write that %s its sink is not seen", name)
		}
	}
}

// Each tally the reader keeps is held to its count: one taken out, or off by one, fails it.
func TestEachTallyIsHeld(t *testing.T) {
	control, err := judgeHub(hubDirectory(t, "ltr8-bytes", "LTR8_HUB_BYTES"), false)
	if err != nil {
		t.Fatal(err)
	}
	if problems := countsFault(control); len(problems) != 0 {
		t.Fatal(problems)
	}
	planted := 0
	plant := func(name string, edit func(*result)) {
		t.Helper()
		copied := *control
		for _, m := range []*map[string]int{&copied.perFamily, &copied.perFormat, &copied.marked,
			&copied.skipped, &copied.asked, &copied.held} {
			*m = maps.Clone(*m)
		}
		edit(&copied)
		planted++
		if len(countsFault(&copied)) == 0 {
			t.Errorf("a tally of %s planted wrong passes", name)
		}
	}
	plant("files", func(r *result) { r.files-- })
	plant("cases", func(r *result) { r.cases-- })
	plant("cases run", func(r *result) { r.run-- })
	plant("values", func(r *result) { r.values-- })
	plant("options below 0", func(r *result) { r.negative-- })
	for _, tally := range []struct {
		name string
		m    func(*result) map[string]int
	}{
		{"families", func(r *result) map[string]int { return r.perFamily }},
		{"formats", func(r *result) map[string]int { return r.perFormat }},
		{"capabilities", func(r *result) map[string]int { return r.marked }},
		{"skips", func(r *result) map[string]int { return r.skipped }},
		{"entry points", func(r *result) map[string]int { return r.asked }},
		{"comparisons", func(r *result) map[string]int { return r.held }},
	} {
		for _, key := range slices.Sorted(maps.Keys(tally.m(control))) {
			plant(tally.name+" "+key, func(r *result) { tally.m(r)[key]-- })
			plant(tally.name+" "+key+" gone", func(r *result) { delete(tally.m(r), key) })
		}
	}
	if planted < 100 {
		t.Errorf("%d tallies planted", planted)
	}
}

// The answers the reader expects are built from the case: the bound from its options and the
// defaults, the constraint's name in the port's casing, the octets of a value, the index moved by
// the range's start, and the capabilities a case marks.
func TestTheExpectedAnswersAreBuiltFromTheCase(t *testing.T) {
	n := func(v int64) *int64 { return &v }
	for _, tc := range []struct {
		options    octets.Options
		constraint string
		want       int64
	}{
		{octets.Options{}, "max_length", defMax},
		{octets.Options{Length: n(10)}, "max_length", topMax},
		{octets.Options{Length: n(10), MaxLength: n(20)}, "max_length", 20},
		{octets.Options{MaxLength: n(0)}, "max_length", 0},
		{octets.Options{MinLength: n(3)}, "min_length", 3},
		{octets.Options{Length: n(0)}, "length", 0},
		{octets.Options{Length: n(7), MinLength: n(2)}, "length", 7},
	} {
		if got := boundOf(tc.options, tc.constraint); got != tc.want {
			t.Errorf("the bound of %s under %+v: %d, want %d", tc.constraint, tc.options, got, tc.want)
		}
	}
	for name, want := range map[string]string{"min_length": "MinLength", "max_length": "MaxLength", "length": "Length"} {
		if camel(name) != want {
			t.Errorf("%s is %s", name, camel(name))
		}
	}
	if v, err := valueOf(json.RawMessage(`"00ff4d"`)); err != nil || !bytes.Equal(v, []byte{0, 0xff, 0x4d}) {
		t.Errorf("a value: %x, %v", v, err)
	}
	for _, raw := range []string{`"00FF"`, `"0"`, `"zz"`, `1`} {
		if _, err := valueOf(json.RawMessage(raw)); err == nil {
			t.Errorf("a value %s is read", raw)
		}
	}
	c := suiteCase{id: "padding.x", reason: "PADDING", index: 2, count: -1}
	got := stated{}
	res := newResult()
	if err := res.judge(c, refusalOf(c, octets.Options{}),
		ans(nil, &octets.SyntaxError{Reason: octets.ReasonPadding, Index: 2 + len(pad)}).by(len(pad))); err != nil {
		t.Errorf("an index moved by the range's start: %v", err)
	}
	if got = refusalOf(suiteCase{constraint: "length", count: 4}, octets.Options{Length: n(9)}); got !=
		(stated{constraint: "length", count: 4, bound: 9, index: 0}) {
		t.Errorf("the refusal of a case: %+v", got)
	}
	for _, tc := range []struct {
		c    suiteCase
		want []string
	}{
		{suiteCase{id: "a.1", ofOctets: true, count: -1}, []string{"octets"}},
		{suiteCase{id: "a.1", loneSurrogate: true, count: -1}, []string{"lone_surrogates"}},
		{suiteCase{id: "a.1", value: json.RawMessage(`""`), options: map[string]json.RawMessage{"length": nil}, count: -1}, []string{"write_options"}},
		{suiteCase{id: "a.1", value: json.RawMessage(`""`), constraint: "length", count: 0}, []string{"write_reasons", "count"}},
		{suiteCase{id: "choice-missing-padding.1", count: -1}, []string{"allow_missing_padding"}},
		{suiteCase{id: "a.1", options: map[string]json.RawMessage{"allow_missing_padding": nil}, count: -1}, []string{"allow_missing_padding"}},
		{suiteCase{id: "a.1", count: -1}, nil},
	} {
		if got := marksOf(tc.c); !slices.Equal(got, tc.want) {
			t.Errorf("%+v marks %v, want %v", tc.c, got, tc.want)
		}
	}
	if skipFor([]string{"octets", "lone_surrogates"}) != "lone_surrogates" || skipFor([]string{"count"}) != "" {
		t.Error("a case is skipped for a capability not declared, or not for one declared")
	}
}

// recorder is a failer that keeps what it is told, so that a test can see that hubDirectory fails
// and does not skip.
type recorder struct{ failed, skipped int }

func (*recorder) Helper()        {}
func (r *recorder) Fatal(...any) { r.failed++ }
func (r *recorder) Skip(...any)  { r.skipped++ }
