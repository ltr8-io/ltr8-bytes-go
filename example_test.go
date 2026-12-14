package octets_test

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	octets "github.com/ltr8-io/ltr8-bytes-go"
)

func Example() {
	raw, err := octets.Base64.Parse("Zm9vYmFy")
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s %x\n", raw, raw)
	fmt.Println(octets.Base32.Text(raw), octets.Base16.Text(raw))
	// Output:
	// foobar 666f6f626172
	// MZXW6YTBOI====== 666f6f626172
}

func ExampleEncoding_Parse() {
	_, err := octets.Base64.Parse("Zm9v\n\n\n\n") // The standard library's decoders take these.
	if refusal, ok := errors.AsType[*octets.ParseError](err); ok {
		fmt.Println(refusal.Reason, refusal.Index)
	}
	_, err = octets.Base64.Parse("Zm9vYg=")
	fmt.Println(err)
	// Output:
	// CHARACTER 4
	// octets: the text's length is not a whole number of quanta
}

func ExampleEncoding_Parse_range() {
	line := "id=Zm9v$mFy;"
	raw, err := octets.Base64.Parse(line[3:7])
	fmt.Printf("%s %v\n", raw, err)
	_, err = octets.Base64.Parse(line[3:11]) // An index counts from the slice's start.
	if refusal, ok := errors.AsType[*octets.ParseError](err); ok {
		fmt.Println(refusal.Reason, refusal.Index)
	}
	// Output:
	// foo <nil>
	// CHARACTER 4
}

func ExampleEncoding_Valid() {
	fmt.Println(octets.Base16.Valid("DeadBeef"), octets.Base32.Valid("mzxw6==="), octets.Base64.Valid(""))
	// Output:
	// true false true
}

func ExampleNewParser() {
	text := octets.Base64.Text(make([]byte, 16<<20+1)) // 16 MiB and one octet.
	_, err := octets.Base64.Parse(text)
	if refusal, ok := errors.AsType[*octets.ConstraintError](err); ok {
		fmt.Println(refusal.Constraint, refusal.Count)
	}
	parser, err := octets.NewParser(octets.Base64, octets.ParserOptions{MaxLength: new(64 << 20)})
	if err != nil {
		panic(err)
	}
	raw, err := parser.Parse(text)
	fmt.Println(len(raw), err)
	// Output:
	// MaxLength 16777217
	// 16777217 <nil>
}

func ExampleNewParser_length() {
	key, err := octets.NewParser(octets.Base64URL, octets.ParserOptions{Length: new(32)})
	if err != nil {
		panic(err)
	}
	_, err = key.Parse("c2hvcnQ=")
	fmt.Println(err)
	_, err = octets.NewParser(octets.Base64URL, octets.ParserOptions{MaxLength: new(256 << 20)})
	fmt.Println(err)
	// Output:
	// octets: the text holds 5 octets, which Length refuses
	// octets: MaxLength is 268435456, above 134217728
}

func ExampleParser_Violation() {
	parser, err := octets.NewParser(octets.Base16, octets.ParserOptions{MinLength: new(2)})
	if err != nil {
		panic(err)
	}
	fmt.Println(parser.Violation([]byte{1}))
	fmt.Println(parser.Violation([]byte{1, 2}))
	// Output:
	// MinLength true
	//  false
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
