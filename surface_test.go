package octets_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	octets "ltr8.io/bytes"
)

// The surface is what the hub's docs/surface.md lists for the Go and nothing more: what is public
// after 1.0.0 cannot be taken away. A name added here is added to the hub's docs/surface.md too.
var wantSurface = []string{
	"Base16", "Base32", "Base64", "Base64URL",
	"Constraint", "ConstraintError", "ConstraintError.Constraint", "ConstraintError.Bound", "ConstraintError.Count", "ParserError",
	"ConstraintError.Error", "ConstraintLength", "ConstraintMaxLength", "ConstraintMinLength",
	"Encoding", "Encoding.Parse", "Encoding.String", "Encoding.Text", "Encoding.Valid", "Encodings",
	"NewParser",
	"SyntaxError", "SyntaxError.Error", "SyntaxError.Index", "SyntaxError.Reason",
	"Parser", "Parser.Parse", "Parser.Valid", "Parser.Violation",
	"ParserOptions", "ParserOptions.Length", "ParserOptions.MaxLength", "ParserOptions.MinLength",
	"Reason", "ReasonCharacter", "ReasonLength", "ReasonPadding", "ReasonTrailing",
}

// What the signatures are, which compile or do not.
var (
	_ func() []octets.Encoding                                           = octets.Encodings
	_ func(octets.Encoding, string) ([]byte, error)                      = octets.Encoding.Parse
	_ func(octets.Encoding, string) bool                                 = octets.Encoding.Valid
	_ func(octets.Encoding, []byte) string                               = octets.Encoding.Text
	_ func(octets.Encoding) string                                       = octets.Encoding.String
	_ func(octets.Encoding, octets.ParserOptions) (octets.Parser, error) = octets.NewParser
	_ func(octets.Parser, string) ([]byte, error)                        = octets.Parser.Parse
	_ func(octets.Parser, string) bool                                   = octets.Parser.Valid
	_ func(octets.Parser, []byte) (octets.Constraint, bool)              = octets.Parser.Violation
)

func sources(t *testing.T) (*token.FileSet, []*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	matches, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, name := range matches {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	return fset, files
}

// exported lists the exported names of the package, with the exported methods and fields of its
// types, and says which of them lack a doc comment.
func exported(t *testing.T) (names, undocumented []string) {
	t.Helper()
	_, files := sources(t)
	add := func(name string, documented bool) {
		names = append(names, name)
		if !documented {
			undocumented = append(undocumented, name)
		}
	}
	for _, file := range files {
		if file.Name.Name != "octets" {
			t.Errorf("the package is %s", file.Name.Name)
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				name := d.Name.Name
				if d.Recv != nil {
					typ := d.Recv.List[0].Type
					if star, ok := typ.(*ast.StarExpr); ok {
						typ = star.X
					}
					recv := typ.(*ast.Ident).Name
					if !ast.IsExported(recv) {
						continue
					}
					name = recv + "." + name
				}
				add(name, d.Doc != nil)
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if !s.Name.IsExported() {
							continue
						}
						add(s.Name.Name, d.Doc != nil || s.Doc != nil)
						if st, ok := s.Type.(*ast.StructType); ok {
							for _, field := range st.Fields.List {
								for _, fn := range field.Names {
									if fn.IsExported() {
										add(s.Name.Name+"."+fn.Name, field.Doc != nil || field.Comment != nil)
									}
								}
							}
						}
					case *ast.ValueSpec:
						for _, n := range s.Names {
							if n.IsExported() {
								add(n.Name, d.Doc != nil && !d.Lparen.IsValid() || s.Doc != nil)
							}
						}
					}
				}
			}
		}
	}
	slices.Sort(names)
	return names, undocumented
}

func TestThePublicSurface(t *testing.T) {
	names, undocumented := exported(t)
	want := slices.Sorted(slices.Values(wantSurface))
	if !slices.Equal(names, want) {
		t.Errorf("the exported names:\n got %v\nwant %v", names, want)
	}
	if len(undocumented) != 0 {
		t.Errorf("no doc comment: %v", undocumented)
	}
}

// A library's runtime dependencies are of the ltr8 family alone. This one has ltr8-unicode-units,
// at 1.0.0, so no source imports anything but the standard library and that module, and go.mod
// requires it and nothing else, with no replace.
func TestNoDependency(t *testing.T) {
	fset := token.NewFileSet()
	matches, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range matches {
		file, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			path, _ := strconv.Unquote(spec.Path.Value)
			first, _, _ := strings.Cut(path, "/")
			if strings.Contains(first, ".") && path != "ltr8.io/bytes" && path != "ltr8.io/unicode-units" {
				t.Errorf("%s imports %s", name, path)
			}
			if path == "unsafe" && name != "guard_test.go" || path == "reflect" && !strings.HasSuffix(name, "_test.go") {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mod), "replace") || strings.Count(string(mod), "require") != 1 ||
		!strings.Contains(string(mod), "\nrequire ltr8.io/unicode-units v1.0.1\n") {
		t.Errorf("go.mod holds a dependency other than ltr8.io/unicode-units v1.0.1:\n%s", mod)
	}
	if !strings.Contains(string(mod), "\ngo 1.26.0\n") {
		t.Errorf("go.mod does not name the oldest Go that the library needs, 1.26.0:\n%s", mod)
	}
	sum, err := os.ReadFile("go.sum")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(sum)), "\n") {
		if !strings.HasPrefix(line, "ltr8.io/unicode-units v1.0.1") {
			t.Errorf("go.sum holds %q, which is no line of ltr8.io/unicode-units v1.0.1", line)
		}
	}
}

// The surface is held by kind as well as by name: a type that is its own and not an alias, an error
// that is a pointer's, the fields of each struct exactly, none embedded, and a method that answers
// its own error unwrapped.
func TestTheKindOfEachName(t *testing.T) {
	const path = "ltr8.io/bytes"
	for _, tc := range []struct {
		typ  reflect.Type
		kind reflect.Kind
		name string
	}{
		{reflect.TypeFor[octets.Reason](), reflect.String, "Reason"},
		{reflect.TypeFor[octets.Constraint](), reflect.String, "Constraint"},
		{reflect.TypeFor[octets.Encoding](), reflect.Uint8, "Encoding"},
	} {
		if tc.typ.Kind() != tc.kind || tc.typ.PkgPath() != path || tc.typ.Name() != tc.name {
			t.Errorf("%v is %v, named %q of %q", tc.typ, tc.typ.Kind(), tc.typ.Name(), tc.typ.PkgPath())
		}
	}
	// The constants are of their types, and not of the untyped string or number.
	for _, c := range []struct {
		value any
		typ   reflect.Type
	}{
		{octets.ReasonLength, reflect.TypeFor[octets.Reason]()},
		{octets.ReasonCharacter, reflect.TypeFor[octets.Reason]()},
		{octets.ReasonPadding, reflect.TypeFor[octets.Reason]()},
		{octets.ReasonTrailing, reflect.TypeFor[octets.Reason]()},
		{octets.ConstraintMinLength, reflect.TypeFor[octets.Constraint]()},
		{octets.ConstraintMaxLength, reflect.TypeFor[octets.Constraint]()},
		{octets.ConstraintLength, reflect.TypeFor[octets.Constraint]()},
		{octets.Base64, reflect.TypeFor[octets.Encoding]()},
		{octets.Base64URL, reflect.TypeFor[octets.Encoding]()},
		{octets.Base32, reflect.TypeFor[octets.Encoding]()},
		{octets.Base16, reflect.TypeFor[octets.Encoding]()},
	} {
		if reflect.TypeOf(c.value) != c.typ {
			t.Errorf("%v is a %T, want %v", c.value, c.value, c.typ)
		}
	}
	errorType := reflect.TypeFor[error]()
	for _, value := range []any{octets.SyntaxError{}, octets.ConstraintError{}, octets.Parser{}, octets.ParserOptions{}, octets.Encoding(0)} {
		if reflect.TypeOf(value).Implements(errorType) {
			t.Errorf("a %T as a value is an error: only its pointer is", value)
		}
	}
	for _, value := range []any{&octets.SyntaxError{}, &octets.ConstraintError{}} {
		if !reflect.TypeOf(value).Implements(errorType) {
			t.Errorf("a %T is no error", value)
		}
		if reflect.TypeOf(value).Elem().NumMethod() != 0 {
			t.Errorf("a %T as a value has methods", value)
		}
	}
	type field struct {
		name string
		typ  reflect.Type
	}
	for _, tc := range []struct {
		typ    reflect.Type
		fields []field
	}{
		{reflect.TypeFor[octets.SyntaxError](), []field{
			{"Reason", reflect.TypeFor[octets.Reason]()}, {"Index", reflect.TypeFor[int]()}}},
		{reflect.TypeFor[octets.ConstraintError](), []field{
			{"Constraint", reflect.TypeFor[octets.Constraint]()}, {"Count", reflect.TypeFor[int]()},
			{"Bound", reflect.TypeFor[int]()}}},
		{reflect.TypeFor[octets.ParserOptions](), []field{
			{"MinLength", reflect.TypeFor[*int]()}, {"MaxLength", reflect.TypeFor[*int]()},
			{"Length", reflect.TypeFor[*int]()}}},
	} {
		// A SyntaxError holds one field besides, unexported, that only its message reads: the
		// length in code points of a text refused for its length.
		hidden := 0
		if tc.typ == reflect.TypeFor[octets.SyntaxError]() {
			hidden = 1
			if last := tc.typ.Field(tc.typ.NumField() - 1); last.Name != "length" || last.Type != reflect.TypeFor[int]() || last.IsExported() {
				t.Errorf("%v ends with %s %v, want an unexported int, length", tc.typ, last.Name, last.Type)
			}
		}
		if tc.typ.NumField() != len(tc.fields)+hidden {
			t.Errorf("%v has %d fields, want %d", tc.typ, tc.typ.NumField(), len(tc.fields)+hidden)
			continue
		}
		for i, want := range tc.fields {
			got := tc.typ.Field(i)
			if got.Name != want.name || got.Type != want.typ || got.Anonymous || !got.IsExported() {
				t.Errorf("%v field %d is %s %v, embedded %v", tc.typ, i, got.Name, got.Type, got.Anonymous)
			}
		}
	}
	// A Parser shows no field but the guard against ==, and its other fields are unexported.
	parserType := reflect.TypeFor[octets.Parser]()
	if guard := parserType.Field(0); guard.Name != "_" || guard.Type != reflect.TypeFor[[0]func()]() {
		t.Errorf("the first field of a Parser is %s %v", guard.Name, guard.Type)
	}
	for i := range parserType.NumField() {
		if parserType.Field(i).IsExported() || parserType.Field(i).Anonymous {
			t.Errorf("a Parser's field %s is exported or embedded", parserType.Field(i).Name)
		}
	}
	// Each method is on the receiver that the surface says: the value of an Encoding and of a
	// Parser, and the pointer of an error.
	for _, tc := range []struct {
		typ     reflect.Type
		methods []string
	}{
		{reflect.TypeFor[octets.Encoding](), []string{"Parse", "String", "Text", "Valid"}},
		{reflect.TypeFor[octets.Parser](), []string{"Parse", "Valid", "Violation"}},
		{reflect.TypeFor[*octets.SyntaxError](), []string{"Error"}},
		{reflect.TypeFor[*octets.ConstraintError](), []string{"Error"}},
	} {
		var got []string
		for i := range tc.typ.NumMethod() {
			got = append(got, tc.typ.Method(i).Name)
		}
		if !slices.Equal(got, tc.methods) {
			t.Errorf("%v has the methods %v, want %v", tc.typ, got, tc.methods)
		}
	}
	// A read answers its own error and not one that wraps it, as the type of the value itself.
	parser, _ := octets.NewParser(octets.Base16, octets.ParserOptions{MaxLength: new(0)})
	for name, tc := range map[string]struct {
		read func(string) error
		text string
		want reflect.Type
	}{
		"Encoding.Parse of a length": {func(text string) error { _, err := octets.Base16.Parse(text); return err }, "0",
			reflect.TypeFor[*octets.SyntaxError]()},
		"Encoding.Parse of a character": {func(text string) error { _, err := octets.Base16.Parse(text); return err }, "0g",
			reflect.TypeFor[*octets.SyntaxError]()},
		"Parser.Parse of a limit": {func(text string) error { _, err := parser.Parse(text); return err }, "00",
			reflect.TypeFor[*octets.ConstraintError]()},
		"Parser.Parse of a character": {func(text string) error { _, err := parser.Parse(text); return err }, "",
			nil},
	} {
		if err := tc.read(tc.text); reflect.TypeOf(err) != tc.want {
			t.Errorf("%s answers a %T, want %v", name, err, tc.want)
		}
	}
	// A parser is made by a function, and its error is no error of a text.
	if _, err := octets.NewParser(0, octets.ParserOptions{}); err == nil ||
		reflect.TypeOf(err) == reflect.TypeFor[*octets.SyntaxError]() ||
		reflect.TypeOf(err) == reflect.TypeFor[*octets.ConstraintError]() {
		t.Errorf("NewParser answers a %T for no encoding", err)
	}
}
