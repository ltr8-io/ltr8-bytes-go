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
	"Constraint", "ConstraintError", "ConstraintError.Bound", "ConstraintError.Constraint", "ConstraintError.Count",
	"ConstraintError.Error", "ConstraintLength", "ConstraintMaxLength", "ConstraintMinLength",
	"Encoding", "Encoding.String", "Encodings",
	"Format", "Format.AllowMissingPadding", "Format.Append", "Format.AppendString", "Format.Count",
	"Format.CountBytes", "Format.CountRange", "Format.Encoding", "Format.Length", "Format.MaxLength",
	"Format.MinLength", "Format.Parse", "Format.ParseBytes", "Format.ParseInto", "Format.ParseIntoBytes",
	"Format.ParseIntoRange", "Format.ParseRange", "Format.ParseString", "Format.ParseStringBytes",
	"Format.ParseStringRange", "Format.TryParse", "Format.TryParseBytes", "Format.TryParseInto",
	"Format.TryParseIntoBytes", "Format.TryParseIntoRange", "Format.TryParseRange", "Format.TryParseString",
	"Format.TryParseStringBytes", "Format.TryParseStringRange", "Format.Valid", "Format.ValidBytes",
	"Format.ValidRange", "Format.Writable", "Format.WritableString",
	"NewFormat",
	"Options", "Options.AllowMissingPadding", "Options.Encoding", "Options.Length", "Options.MaxLength",
	"Options.MinLength", "Options.ReadRefusal", "Options.WriteRefusal",
	"ParseValue", "ParseValueBytes", "ParseValueRange", "ParserError", "ReadRefusal",
	"Reason", "ReasonCharacter", "ReasonLength", "ReasonPadding", "ReasonTrailing",
	"Standard", "StandardBase16", "StandardBase32", "StandardBase64URL",
	"SyntaxError", "SyntaxError.Error", "SyntaxError.Index", "SyntaxError.Reason",
	"TryParseValue", "TryParseValueBytes", "TryParseValueRange", "WriteRefusal",
}

type bs = []byte

// What the signatures are, which compile or do not.
var (
	_ func() []octets.Encoding                                          = octets.Encodings
	_ func(octets.Encoding) string                                      = octets.Encoding.String
	_ func(octets.Options) (*octets.Format, error)                      = octets.NewFormat
	_ *octets.Format                                                    = octets.Standard
	_ *octets.Format                                                    = octets.StandardBase64URL
	_ *octets.Format                                                    = octets.StandardBase32
	_ *octets.Format                                                    = octets.StandardBase16
	_ func(*octets.Format, string) (bs, error)                          = (*octets.Format).Parse
	_ func(*octets.Format, string, int, int) (bs, error)                = (*octets.Format).ParseRange
	_ func(*octets.Format, bs, int, int) (bs, error)                    = (*octets.Format).ParseBytes
	_ func(*octets.Format, string) (bs, bool)                           = (*octets.Format).TryParse
	_ func(*octets.Format, string, int, int) (bs, bool)                 = (*octets.Format).TryParseRange
	_ func(*octets.Format, bs, int, int) (bs, bool)                     = (*octets.Format).TryParseBytes
	_ func(*octets.Format, string) (string, error)                      = (*octets.Format).ParseString
	_ func(*octets.Format, string, int, int) (string, error)            = (*octets.Format).ParseStringRange
	_ func(*octets.Format, bs, int, int) (string, error)                = (*octets.Format).ParseStringBytes
	_ func(*octets.Format, string) (string, bool)                       = (*octets.Format).TryParseString
	_ func(*octets.Format, string, int, int) (string, bool)             = (*octets.Format).TryParseStringRange
	_ func(*octets.Format, bs, int, int) (string, bool)                 = (*octets.Format).TryParseStringBytes
	_ func(*octets.Format, bs, string) (int, error)                     = (*octets.Format).ParseInto
	_ func(*octets.Format, bs, string, int, int) (int, error)           = (*octets.Format).ParseIntoRange
	_ func(*octets.Format, bs, bs, int, int) (int, error)               = (*octets.Format).ParseIntoBytes
	_ func(*octets.Format, bs, string) (int, bool)                      = (*octets.Format).TryParseInto
	_ func(*octets.Format, bs, string, int, int) (int, bool)            = (*octets.Format).TryParseIntoRange
	_ func(*octets.Format, bs, bs, int, int) (int, bool)                = (*octets.Format).TryParseIntoBytes
	_ func(*octets.Format, string) bool                                 = (*octets.Format).Valid
	_ func(*octets.Format, string, int, int) bool                       = (*octets.Format).ValidRange
	_ func(*octets.Format, bs, int, int) bool                           = (*octets.Format).ValidBytes
	_ func(*octets.Format, string) (int, bool)                          = (*octets.Format).Count
	_ func(*octets.Format, string, int, int) (int, bool)                = (*octets.Format).CountRange
	_ func(*octets.Format, bs, int, int) (int, bool)                    = (*octets.Format).CountBytes
	_ func(*octets.Format, bs, bs) (bs, error)                          = (*octets.Format).Append
	_ func(*octets.Format, bs, string) (bs, error)                      = (*octets.Format).AppendString
	_ func(*octets.Format, bs) bool                                     = (*octets.Format).Writable
	_ func(*octets.Format, string) bool                                 = (*octets.Format).WritableString
	_ func(*octets.Format) octets.Encoding                              = (*octets.Format).Encoding
	_ func(*octets.Format) int64                                        = (*octets.Format).MinLength
	_ func(*octets.Format) int64                                        = (*octets.Format).MaxLength
	_ func(*octets.Format) (int64, bool)                                = (*octets.Format).Length
	_ func(*octets.Format) bool                                         = (*octets.Format).AllowMissingPadding
	_ func(*octets.Format, string, func(bs) int) (int, error)           = octets.ParseValue[int]
	_ func(*octets.Format, string, int, int, func(bs) int) (int, error) = octets.ParseValueRange[int]
	_ func(*octets.Format, bs, int, int, func(bs) int) (int, error)     = octets.ParseValueBytes[int]
	_ func(*octets.Format, string, func(bs) int) (int, bool)            = octets.TryParseValue[int]
	_ func(*octets.Format, string, int, int, func(bs) int) (int, bool)  = octets.TryParseValueRange[int]
	_ func(*octets.Format, bs, int, int, func(bs) int) (int, bool)      = octets.TryParseValueBytes[int]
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
		{reflect.TypeFor[octets.Format](), reflect.Struct, "Format"},
		{reflect.TypeFor[octets.Options](), reflect.Struct, "Options"},
		{reflect.TypeFor[octets.ReadRefusal](), reflect.Interface, "ReadRefusal"},
		{reflect.TypeFor[octets.WriteRefusal](), reflect.Interface, "WriteRefusal"},
		{reflect.TypeFor[octets.ParserError](), reflect.Interface, "ParserError"},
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
	for _, value := range []any{octets.SyntaxError{}, octets.ConstraintError{}, octets.Format{}, new(octets.Format),
		octets.Options{}, octets.Encoding(0)} {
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
		hidden []field // Unexported, after the exported, that only the message reads.
	}{
		{reflect.TypeFor[octets.SyntaxError](), []field{
			{"Reason", reflect.TypeFor[octets.Reason]()}, {"Index", reflect.TypeFor[int]()}},
			[]field{{"length", reflect.TypeFor[int]()}}},
		{reflect.TypeFor[octets.ConstraintError](), []field{
			{"Constraint", reflect.TypeFor[octets.Constraint]()}, {"Count", reflect.TypeFor[int64]()},
			{"Bound", reflect.TypeFor[int64]()}}, []field{{"write", reflect.TypeFor[bool]()}}},
		{reflect.TypeFor[octets.Options](), []field{
			{"Encoding", reflect.TypeFor[octets.Encoding]()}, {"MinLength", reflect.TypeFor[*int64]()},
			{"MaxLength", reflect.TypeFor[*int64]()}, {"Length", reflect.TypeFor[*int64]()},
			{"AllowMissingPadding", reflect.TypeFor[bool]()}, {"ReadRefusal", reflect.TypeFor[octets.ReadRefusal]()},
			{"WriteRefusal", reflect.TypeFor[octets.WriteRefusal]()}}, nil},
	} {
		if tc.typ.NumField() != len(tc.fields)+len(tc.hidden) {
			t.Errorf("%v has %d fields, want %d", tc.typ, tc.typ.NumField(), len(tc.fields)+len(tc.hidden))
			continue
		}
		for i, want := range append(tc.fields, tc.hidden...) {
			got := tc.typ.Field(i)
			if got.Name != want.name || got.Type != want.typ || got.Anonymous || got.IsExported() != (i < len(tc.fields)) {
				t.Errorf("%v field %d is %s %v, embedded %v", tc.typ, i, got.Name, got.Type, got.Anonymous)
			}
		}
	}
	// A Format shows no field but the guard against ==, and its other fields are unexported.
	formatType := reflect.TypeFor[octets.Format]()
	if guard := formatType.Field(0); guard.Name != "_" || guard.Type != reflect.TypeFor[[0]func()]() {
		t.Errorf("the first field of a Format is %s %v", guard.Name, guard.Type)
	}
	for i := range formatType.NumField() {
		if formatType.Field(i).IsExported() || formatType.Field(i).Anonymous {
			t.Errorf("a Format's field %s is exported or embedded", formatType.Field(i).Name)
		}
	}
	if formatType.NumMethod() != 0 {
		t.Error("a Format as a value has methods: they are its pointer's")
	}
	// Each method is on the receiver that the surface says: the value of an Encoding, the pointer
	// of a Format and of an error. The refusals' methods are the rules' kinds that a read or a
	// write of the library reaches.
	for _, tc := range []struct {
		typ     reflect.Type
		methods []string
	}{
		{reflect.TypeFor[octets.Encoding](), []string{"String"}},
		{reflect.TypeFor[*octets.Format](), []string{"AllowMissingPadding", "Append", "AppendString", "Count",
			"CountBytes", "CountRange", "Encoding", "Length", "MaxLength", "MinLength", "Parse", "ParseBytes",
			"ParseInto", "ParseIntoBytes", "ParseIntoRange", "ParseRange", "ParseString", "ParseStringBytes",
			"ParseStringRange", "TryParse", "TryParseBytes", "TryParseInto", "TryParseIntoBytes", "TryParseIntoRange",
			"TryParseRange", "TryParseString", "TryParseStringBytes", "TryParseStringRange", "Valid", "ValidBytes",
			"ValidRange", "Writable", "WritableString"}},
		{reflect.TypeFor[octets.ReadRefusal](), []string{"Length", "Syntax"}},
		{reflect.TypeFor[octets.WriteRefusal](), []string{"Length", "Syntax"}},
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
	// A read and a write answer their own error and not one that wraps it, as the type of the
	// value itself.
	format, _ := newFormat(octets.Base16, octets.Options{MaxLength: new(int64(0))})
	for name, tc := range map[string]struct {
		call func() error
		want reflect.Type
	}{
		"Parse of a length":      {func() error { _, err := octets.StandardBase16.Parse("0"); return err }, reflect.TypeFor[*octets.SyntaxError]()},
		"Parse of a character":   {func() error { _, err := octets.StandardBase16.Parse("0g"); return err }, reflect.TypeFor[*octets.SyntaxError]()},
		"Parse of a limit":       {func() error { _, err := format.Parse("00"); return err }, reflect.TypeFor[*octets.ConstraintError]()},
		"Parse of a text read":   {func() error { _, err := format.Parse(""); return err }, nil},
		"ParseInto of a fault":   {func() error { _, err := format.ParseInto(nil, "0g"); return err }, reflect.TypeFor[*octets.ConstraintError]()},
		"Append of a limit":      {func() error { _, err := format.Append(nil, []byte{1}); return err }, reflect.TypeFor[*octets.ConstraintError]()},
		"AppendString of a text": {func() error { _, err := octets.Standard.AppendString(nil, "A"); return err }, reflect.TypeFor[*octets.SyntaxError]()},
		"AppendString of a limit": {func() error { _, err := format.AppendString(nil, "00"); return err },
			reflect.TypeFor[*octets.ConstraintError]()},
	} {
		if err := tc.call(); reflect.TypeOf(err) != tc.want {
			t.Errorf("%s answers a %T, want %v", name, err, tc.want)
		}
	}
	// A format is made by a function, and its error is no error of a text.
	if _, err := octets.NewFormat(octets.Options{Encoding: 5}); err == nil ||
		reflect.TypeOf(err) == reflect.TypeFor[*octets.SyntaxError]() ||
		reflect.TypeOf(err) == reflect.TypeFor[*octets.ConstraintError]() {
		t.Errorf("NewFormat answers a %T for no encoding", err)
	}
}
