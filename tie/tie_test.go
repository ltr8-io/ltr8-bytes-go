// Package tie_test is a caller that binds a field's type to one read and one write of a format by
// their signatures alone, as a schema-backed serializer does, with no table of names. It uses the
// public surface and nothing else.
package tie_test

import (
	"bytes"
	"reflect"
	"testing"

	octets "ltr8.io/bytes"
)

// facets are what a schema says of a field of octets, shaped as a serializer's are.
type facets struct {
	encoding  octets.Encoding
	missing   bool
	minLength *int64
	maxLength *int64
	length    *int64
}

func formatOf(t *testing.T, f facets) *octets.Format {
	t.Helper()
	format, err := octets.NewFormat(octets.Options{Encoding: f.encoding, AllowMissingPadding: f.missing,
		MinLength: f.minLength, MaxLength: f.maxLength, Length: f.length})
	if err != nil {
		t.Fatal(err)
	}
	return format
}

var (
	errorType = reflect.TypeFor[error]()
	bytesType = reflect.TypeFor[[]byte]()
)

// binding is the read of a whole text, the read of a range and the write of one type.
type binding struct {
	read, readRange, write reflect.Value
}

// bind finds, among the format's methods, the one of each shape for the type: (string) (T, error),
// (string, int, int) (T, error) and ([]byte, T) ([]byte, error). Two of one shape are a fault.
func bind(t *testing.T, format *octets.Format, typ reflect.Type) binding {
	t.Helper()
	value := reflect.ValueOf(format)
	shapes := map[string]reflect.Type{
		"read": reflect.FuncOf([]reflect.Type{reflect.TypeFor[string]()},
			[]reflect.Type{typ, errorType}, false),
		"range": reflect.FuncOf([]reflect.Type{reflect.TypeFor[string](), reflect.TypeFor[int](),
			reflect.TypeFor[int]()}, []reflect.Type{typ, errorType}, false),
		"write": reflect.FuncOf([]reflect.Type{bytesType, typ}, []reflect.Type{bytesType, errorType}, false),
	}
	found := map[string][]reflect.Value{}
	for i := range value.NumMethod() {
		method := value.Method(i)
		for shape, want := range shapes {
			if method.Type() == want {
				found[shape] = append(found[shape], method)
			}
		}
	}
	for shape := range shapes {
		if len(found[shape]) != 1 {
			t.Fatalf("%v has %d methods of the shape %s", typ, len(found[shape]), shape)
		}
	}
	return binding{found["read"][0], found["range"][0], found["write"][0]}
}

func call(f reflect.Value, args ...any) (any, error) {
	in := make([]reflect.Value, len(args))
	for i, a := range args {
		in[i] = reflect.ValueOf(a)
	}
	out := f.Call(in)
	err, _ := out[1].Interface().(error)
	return out[0].Interface(), err
}

// A field of octets and a field of their text bind by shape, read and write, under facets.
func TestAFieldBindsByShape(t *testing.T) {
	for _, tc := range []struct {
		f    facets
		text string
	}{
		{facets{}, "Zm9vYg=="},
		{facets{encoding: octets.Base64URL, missing: true}, "Zm9vYg"},
		{facets{encoding: octets.Base32, maxLength: new(int64(16))}, "MZXW6YQ="},
		{facets{encoding: octets.Base16, length: new(int64(4))}, "666f6f62"},
		{facets{minLength: new(int64(1))}, "Zm9vYg=="},
	} {
		format := formatOf(t, tc.f)
		values := bind(t, format, bytesType)
		got, err := call(values.read, tc.text)
		if err != nil || !bytes.Equal(got.([]byte), []byte("foob")) {
			t.Fatalf("%+v: read %q, %v", tc.f, got, err)
		}
		ranged, err := call(values.readRange, "xx"+tc.text+"yy", 2, 2+len(tc.text))
		if err != nil || !bytes.Equal(ranged.([]byte), got.([]byte)) {
			t.Fatalf("%+v: read of a range %q, %v", tc.f, ranged, err)
		}
		written, err := call(values.write, []byte(nil), got)
		if err != nil {
			t.Fatalf("%+v: written %q, %v", tc.f, written, err)
		}
		if back, err := call(values.read, string(written.([]byte))); err != nil || !bytes.Equal(back.([]byte), got.([]byte)) {
			t.Fatalf("%+v: the text written reads %q, %v", tc.f, back, err)
		}
		texts := bind(t, format, reflect.TypeFor[string]())
		same, err := call(texts.read, tc.text)
		if err != nil || same != tc.text {
			t.Fatalf("%+v: the text read %q, %v", tc.f, same, err)
		}
		if _, err := call(texts.read, "Zm9vY"); err == nil {
			t.Fatalf("%+v: the text read takes what the format refuses", tc.f)
		}
		if out, err := call(texts.write, []byte(nil), tc.text); err != nil || string(out.([]byte)) != tc.text {
			t.Fatalf("%+v: the text written %q, %v", tc.f, out, err)
		}
	}
}

// digest is a caller's own type, made of the octets.
type digest [4]byte

// A caller's own type binds through the value function, closed over when the binding is made, and
// the write by its octets.
func TestACallersTypeBindsThroughTheValueFunction(t *testing.T) {
	format := formatOf(t, facets{encoding: octets.Base16, length: new(int64(4))})
	read := func(text string) (digest, error) {
		return octets.ParseValue(format, text, func(o []byte) digest { return digest(o) })
	}
	write := func(dst []byte, d digest) ([]byte, error) { return format.Append(dst, d[:]) }
	got, err := read("DEADbeef")
	if err != nil || got != (digest{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("%x, %v", got, err)
	}
	out, err := write(nil, got)
	if err != nil || string(out) != "deadbeef" {
		t.Fatalf("%q, %v", out, err)
	}
	if _, err := read("DEADbe"); err == nil {
		t.Fatal("a digest of 3 octets is read")
	}
}
