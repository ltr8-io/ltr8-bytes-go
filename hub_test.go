package octets_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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
		options:     []string{"length", "min_length", "max_length"},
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
	"alphabets": 554, "beyond-ascii": 320, "choice-length-limit": 411, "choice-trailing-bits": 62,
	"first-fault": 35, "host-decoders": 149, "lengths": 70, "module-tables": 48, "no-utf8": 555, "octets": 724,
	"options": 226, "padding": 145, "rfc-vectors": 28, "sampled": 600,
}

var wantFormats = map[string]int{"base64": 1156, "base64url": 893, "base32": 916, "base16": 962}

const (
	wantCasesTotal = 3927
	// wantLoneSurrogates is the cases of the one capability this port declares that it lacks: a Go
	// string is bytes, and a lone surrogate has none. TestWhatLooksLikeALoneSurrogate asks them
	// with the three bytes of U+FFFD, which count as a lone surrogate does, and the answers are
	// theirs.
	wantLoneSurrogates = 64
	// wantNegative is the cases that state an option below 0, which this port's int holds, and
	// refuses: the contract's twelve, run and not skipped.
	wantNegative = 12
	// wantOctets is the cases of the capability this port has: a case that holds octets, which
	// the one read of a string serves, since a Go string holds any octets. They are run, and
	// their number is asserted.
	wantOctets = 555
)

// The cases whose options an int of this platform cannot hold: the eight of 2^53 - 1 where an int
// has 32 bits. Its type refuses them, as the contract says, and the case is run, not skipped.
var wantUnholdable = map[int]int{64: 0, 32: 8}[strconv.IntSize]

type result struct {
	files, cases, run, skipped, passed, unholdable, negative, octets int
	perFamily, perFormat                                             map[string]int
	failures                                                         []string
	faults                                                           []string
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
		if c.loneSurrogate && !lone {
			res.skipped++
			continue
		}
		res.run++
		unholdable, negative, err := ask(c)
		if unholdable {
			res.unholdable++
		}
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
	if res.unholdable != wantUnholdable {
		problems = append(problems, fmt.Sprintf("%d cases of an option no int holds, want %d", res.unholdable, wantUnholdable))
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
	if want := map[string]int{"octets": wantOctets, "lone_surrogates": wantLoneSurrogates}; !maps.Equal(capabilities, want) {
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

// ask asks the library one case through every read it has. It says whether the case states an
// option that an int of this platform cannot hold, which the type refuses, and whether it states
// one below 0.
func ask(c suiteCase) (unholdable, negative bool, err error) {
	encoding := encodings[c.format]
	options, unholdable, negative, err := optionsOf(c)
	if err != nil {
		return false, false, err
	}
	if c.refusesOption {
		if unholdable {
			return true, negative, nil
		}
		parser, err := octets.NewParser(encoding, options)
		if err == nil {
			return false, negative, errors.New("the options make a parser, and the case refuses them")
		}
		if _, ok := err.(*octets.SyntaxError); ok {
			return false, negative, fmt.Errorf("the refusal of options is a SyntaxError: %w", err)
		}
		if _, ok := err.(*octets.ConstraintError); ok {
			return false, negative, fmt.Errorf("the refusal of options is a ConstraintError: %w", err)
		}
		if !isZeroParser(parser) {
			return false, negative, errors.New("a parser beside the refusal of options is not the zero one")
		}
		return false, negative, nil
	}
	if unholdable {
		return true, negative, errors.New("a case of an option no int holds does not refuse the options")
	}
	parser, err := octets.NewParser(encoding, options)
	if err != nil {
		return false, negative, fmt.Errorf("the options are refused: %w", err)
	}
	type read struct {
		by     string
		octets []byte
		err    error
		valid  bool
		asked  bool // Whether the read answers a boolean, and not an error.
	}
	var reads []read
	add := func(by string, octets []byte, err error, valid bool) {
		reads = append(reads, read{by + ".Parse", octets, err, false, false}, read{by + ".Valid", nil, nil, valid, true})
	}
	if len(c.options) == 0 {
		octets, err := encoding.Parse(c.text)
		add("the encoding", octets, err, encoding.Valid(c.text))
	}
	octets, err := parser.Parse(c.text)
	add("the parser", octets, err, parser.Valid(c.text))

	for _, r := range reads {
		if r.asked {
			if r.valid != (c.accepted != nil) {
				return false, negative, fmt.Errorf("%s answers %v", r.by, r.valid)
			}
			continue
		}
		if err := judge(c, encoding, parser, r.octets, r.err); err != nil {
			return false, negative, fmt.Errorf("%s: %w", r.by, err)
		}
	}
	return false, negative, nil
}

func isZeroParser(p octets.Parser) bool { return reflect.DeepEqual(p, octets.Parser{}) }

// optionsOf reads a case's options. A number that an int cannot hold is not made, and the case is
// then one whose parser cannot be asked for: the type refuses it.
func optionsOf(c suiteCase) (options octets.ParserOptions, unholdable, negative bool, err error) {
	for name, field := range map[string]**int{
		"min_length": &options.MinLength, "max_length": &options.MaxLength, "length": &options.Length,
	} {
		raw, ok := c.options[name]
		if !ok {
			continue
		}
		var n int64
		if err := json.Unmarshal(raw, &n); err != nil {
			return options, false, false, err
		}
		negative = negative || n < 0
		if int64(int(n)) != n {
			unholdable = true
			continue
		}
		*field = new(int(n))
	}
	return options, unholdable, negative, nil
}

func judge(c suiteCase, encoding octets.Encoding, parser octets.Parser, got []byte, err error) error {
	var syntax *octets.SyntaxError
	var constraint *octets.ConstraintError
	isSyntax, isConstraint := errors.As(err, &syntax), errors.As(err, &constraint)
	switch {
	case c.reason != "":
		if !isSyntax || isConstraint {
			return fmt.Errorf("got %v, want a refusal for %s", err, c.reason)
		}
		if string(syntax.Reason) != c.reason || syntax.Index != c.index {
			return fmt.Errorf("refused for %s at %d, want %s at %d", syntax.Reason, syntax.Index, c.reason, c.index)
		}
	case c.constraint != "":
		if !isConstraint || isSyntax {
			return fmt.Errorf("got %v, want a refusal by %s", err, c.constraint)
		}
		if string(constraint.Constraint) != camel(c.constraint) {
			return fmt.Errorf("refused by %s, want %s", constraint.Constraint, camel(c.constraint))
		}
		// Where the text is of the encoding, the octets that it holds break the same option.
		if raw, err := encoding.Parse(c.text); err == nil {
			if named, ok := parser.Violation(raw); !ok || string(named) != camel(c.constraint) {
				return fmt.Errorf("the octets of the text break %q, %v, want %s", named, ok, camel(c.constraint))
			}
		}
	default:
		if err != nil {
			return fmt.Errorf("refused: %w", err)
		}
		return judgeValue(c, encoding, parser, got)
	}
	if got != nil {
		return errors.New("octets beside a refusal")
	}
	return nil
}

// camel names an option as the contract spells it, and the port in its own casing.
func camel(name string) string {
	var out strings.Builder
	for part := range strings.SplitSeq(name, "_") {
		out.WriteString(strings.ToUpper(part[:1]) + part[1:])
	}
	return out.String()
}

func judgeValue(c suiteCase, encoding octets.Encoding, parser octets.Parser, got []byte) error {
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
	if text := encoding.Text(got); text != *c.written {
		return fmt.Errorf("written %s, want %s", text, *c.written)
	}
	// The judgement of the value by the options names nothing.
	if constraint, ok := parser.Violation(got); ok {
		return fmt.Errorf("the options refuse the octets read, by %s", constraint)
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
