package octets_test

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	octets "ltr8.io/bytes"
)

func Example() {
	raw, err := octets.Standard.Parse("Zm9vYmFy")
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s %x\n", raw, raw)
	base32, _ := octets.StandardBase32.Append(nil, raw)
	base16, _ := octets.StandardBase16.Append(nil, raw)
	fmt.Println(string(base32), string(base16))
	// Output:
	// foobar 666f6f626172
	// MZXW6YTBOI====== 666f6f626172
}

func ExampleFormat_Parse() {
	_, err := octets.Standard.Parse("Zm9v\n\n\n\n") // The standard library's decoders take these.
	if refusal, ok := errors.AsType[*octets.SyntaxError](err); ok {
		fmt.Println(refusal.Reason, refusal.Index)
	}
	_, err = octets.Standard.Parse("Zm9vYg=")
	fmt.Println(err)
	// Output:
	// CHARACTER 4
	// octets: the text's length, 7 code points, is not a whole number of quanta
}

func ExampleFormat_ParseRange() {
	line := "id=Zm9v$mFy;"
	raw, err := octets.Standard.ParseRange(line, 3, 7)
	fmt.Printf("%s %v\n", raw, err)
	_, err = octets.Standard.ParseRange(line, 3, 11) // An index counts from the start of line.
	if refusal, ok := errors.AsType[*octets.SyntaxError](err); ok {
		fmt.Println(refusal.Reason, refusal.Index)
	}
	// Output:
	// foo <nil>
	// CHARACTER 7
}

func ExampleFormat_Valid() {
	fmt.Println(octets.StandardBase16.Valid("DeadBeef"), octets.StandardBase32.Valid("mzxw6==="), octets.Standard.Valid(""))
	// Output:
	// true false true
}

func ExampleFormat_ParseInto() {
	text := "Zm9vYmFy"
	n, _ := octets.Standard.Count(text) // The octets a text holds, from its length.
	dst := make([]byte, 2+n)
	copy(dst, "> ")
	read, err := octets.Standard.ParseInto(dst[2:], text)
	fmt.Println(string(dst[:2+read]), err)
	// Output:
	// > foobar <nil>
}

func ExampleNewFormat() {
	text := strings.Repeat("A", (16<<20+2)/3*4) // 16 MiB and two octets.
	_, err := octets.Standard.Parse(text)
	if refusal, ok := errors.AsType[*octets.ConstraintError](err); ok {
		fmt.Println(refusal.Constraint, refusal.Count, refusal.Bound)
	}
	format, err := octets.NewFormat(octets.Options{MaxLength: new(int64(64 << 20))})
	if err != nil {
		panic(err)
	}
	raw, err := format.Parse(text)
	fmt.Println(len(raw), err)
	// Output:
	// MaxLength 16777218 16777216
	// 16777218 <nil>
}

func ExampleNewFormat_length() {
	key, err := octets.NewFormat(octets.Options{Encoding: octets.Base64URL, Length: new(int64(32))})
	if err != nil {
		panic(err)
	}
	_, err = key.Parse("c2hvcnQ=")
	fmt.Println(err)
	_, err = octets.NewFormat(octets.Options{Encoding: octets.Base64URL,
		MaxLength: new(int64(256 << 20))})
	fmt.Println(err)
	// Output:
	// octets: the text holds 5 octets, which Length refuses
	// octets: MaxLength is 268435456, above 134217728
}

func ExampleNewFormat_missingPadding() {
	format, err := octets.NewFormat(octets.Options{Encoding: octets.Base64URL,
		AllowMissingPadding: true})
	if err != nil {
		panic(err)
	}
	raw, err := format.Parse("Zm9vYg") // RFC 7515's base64url, which leaves "==" off.
	fmt.Printf("%s %v\n", raw, err)
	text, _ := format.Append(nil, raw) // A write pads.
	fmt.Println(string(text))
	// Output:
	// foob <nil>
	// Zm9vYg==
}

func ExampleFormat_Append() {
	format, err := octets.NewFormat(octets.Options{Encoding: octets.Base16, MaxLength: new(int64(2))})
	if err != nil {
		panic(err)
	}
	text, err := format.Append([]byte("0x"), []byte{0xbe, 0xef})
	fmt.Println(string(text), err)
	_, err = format.Append(nil, []byte{1, 2, 3})
	fmt.Println(err)
	fmt.Println(format.Writable([]byte{1, 2, 3}))
	// Output:
	// 0xbeef <nil>
	// octets: the text holds 3 octets, which MaxLength refuses
	// false
}

// tagged is a caller's own refusal, which says what it was reading.
type tagged struct{ field string }

func (r tagged) Syntax(_ string, _, _ int, _ *octets.Format, reason octets.Reason,
	index int) error {
	return fmt.Errorf("%s: %s at %d", r.field, reason, index)
}

func (r tagged) Length(_ string, _, _ int, _ *octets.Format, constraint octets.Constraint,
	count, bound int64) error {
	return fmt.Errorf("%s: %d octets, and %s is %d", r.field, count, constraint, bound)
}

func ExampleReadRefusal() {
	format, err := octets.NewFormat(octets.Options{Length: new(int64(4)), ReadRefusal: tagged{"key"}})
	if err != nil {
		panic(err)
	}
	_, err = format.Parse("Zm9v$m==")
	fmt.Println(err)
	_, err = format.Parse("Zm9vYmFy")
	fmt.Println(err)
	// Output:
	// key: CHARACTER at 4
	// key: 6 octets, and Length is 4
}

// The README's examples are these, which run: a block of the README that no example holds fails.
func TestReadmeExamplesAreRun(t *testing.T) {
	source, err := os.ReadFile("example_test.go")
	if err != nil {
		t.Fatal(err)
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	blocks := regexp.MustCompile("(?s)```go\n(.*?)```").FindAllStringSubmatch(string(readme), -1)
	if len(blocks) < 5 {
		t.Errorf("the README has %d examples", len(blocks))
	}
	unindented := regexp.MustCompile(`(?m)^[\t ]+`)
	run := unindented.ReplaceAllString(string(source), "")
	for _, block := range blocks {
		if !strings.Contains(run, unindented.ReplaceAllString(block[1], "")) {
			t.Errorf("no example test has this of the README:\n%s", block[1])
		}
	}
}
