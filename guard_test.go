//go:build darwin || linux

package octets

import (
	"runtime/debug"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// guardedText answers a text of n bytes of which only the last 7 can be read: the others are in
// memory that a read of faults on. Its last 7 bytes are "A", of every alphabet, and it is no
// padding, so that its count is of its length alone. The text is read by no more than the 6 bytes
// that a padding may be, and a read of any other byte of it is a fault, whatever the size of a
// page.
func guardedText(t *testing.T, n int) string {
	t.Helper()
	page := syscall.Getpagesize()
	size := (n+page-1)/page*page + page
	mem, err := syscall.Mmap(-1, 0, size, syscall.PROT_NONE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		// A skip is not seen in the log, and nothing else holds the rule.
		t.Fatalf("no memory to map: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Munmap(mem) })
	last := mem[size-page:]
	if err := syscall.Mprotect(last, syscall.PROT_READ|syscall.PROT_WRITE); err != nil {
		t.Fatal(err)
	}
	copy(last, strings.Repeat("A", 7))
	return unsafe.String(&mem[size-page+7-n], n)
}

// The options are judged before the text is scanned, from its size alone: its length and the 6
// bytes at most that end it. The text here is of whole quanta and of the encoding's own alphabet at
// its end, and no byte before them can be read, so a judgement that reads one is a fault, which is
// a failed test and no crash. A read of a text that the options refuse is a *ConstraintError, from
// the spec, from the Encoding and from a Parser of each option that refuses it.
func TestNoTextThatTheOptionsRefuseIsRead(t *testing.T) {
	debug.SetPanicOnFault(true)
	t.Cleanup(func() { debug.SetPanicOnFault(false) })
	for _, encoding := range Encodings() {
		s := encoding.spec()
		// Past the default maximum, of whole quanta.
		n := (defaultMaxLength*8/int(s.bits)/s.quantum + 2) * s.quantum
		text := guardedText(t, n)
		upper := upperBound
		max, exactly := 8, 8
		parsers := map[string]ParserOptions{
			"MaxLength": {MaxLength: &max},
			"Length":    {Length: &exactly},
			"MinLength": {MinLength: &upper, MaxLength: &upper},
		}
		attempt := func(what string, f func() (any, error)) {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%v, %s: the text was read: %v", encoding, what, r)
				}
			}()
			_, err := f()
			if _, ok := err.(*ConstraintError); !ok {
				t.Errorf("%v, %s: %v, want a *ConstraintError", encoding, what, err)
			}
		}
		attempt("spec.read", func() (any, error) { return s.read(text, defaultLimits) })
		attempt("Encoding.Parse", func() (any, error) { return encoding.Parse(text) })
		attempt("spec.valid", func() (any, error) {
			if s.valid(text, defaultLimits) {
				t.Errorf("%v: valid", encoding)
			}
			return nil, &ConstraintError{}
		})
		attempt("Encoding.Valid", func() (any, error) {
			if encoding.Valid(text) {
				t.Errorf("%v: valid", encoding)
			}
			return nil, &ConstraintError{}
		})
		for name, options := range parsers {
			parser, err := NewParser(encoding, options)
			if err != nil {
				t.Fatal(err)
			}
			attempt("Parser "+name, func() (any, error) { return parser.Parse(text) })
			attempt("Parser "+name+" Valid", func() (any, error) {
				if parser.Valid(text) {
					t.Errorf("%v, %s: valid", encoding, name)
				}
				return nil, &ConstraintError{}
			})
		}
	}
}

// The guard holds: a read of a byte before the last 7 faults, so that the test above can fail.
func TestTheGuardedTextFaultsWhereItIsRead(t *testing.T) {
	debug.SetPanicOnFault(true)
	t.Cleanup(func() { debug.SetPanicOnFault(false) })
	text := guardedText(t, 1<<20)
	read := func(i int) (faulted bool) {
		defer func() { faulted = recover() != nil }()
		return text[i] == 0
	}
	if read(len(text) - 7) {
		t.Error("a byte of the last 7 was not readable")
	}
	if !read(len(text) - 8) {
		t.Error("the byte before the last 7 was readable")
	}
	if !read(0) {
		t.Error("the first byte was readable")
	}
}
