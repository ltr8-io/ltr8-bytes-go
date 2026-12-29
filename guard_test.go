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

// readsOf runs f and says whether it read a byte that the guard keeps unreadable.
func readsOf(f func()) (faulted bool) {
	defer func() { faulted = recover() != nil }()
	f()
	return false
}

// A text that the limits admit is not read for them. A text of n bytes holds n/4 code points at
// least and n at most, so where the limits admit the number of octets of both, it is judged from
// its length and the 6 bytes at most that end it, which is all that can be read of the text here.
// The text is of whole quanta and of the encoding's own alphabet at its end, so that its padding is
// known. A fault is a failed test and no crash.
func TestNoTextThatTheLimitsAdmitIsReadForThem(t *testing.T) {
	debug.SetPanicOnFault(true)
	t.Cleanup(func() { debug.SetPanicOnFault(false) })
	for _, encoding := range Encodings() {
		s := encoding.spec()
		// The greatest text of whole quanta whose every count is within the default maximum.
		n := (defaultMaxLength * 8 / int(s.bits) / s.quantum) * s.quantum
		text := guardedText(t, n)
		most := s.octetsOf(n, 0)
		least := s.octetsOf((n+3)/4, 0)
		for name, l := range map[string]limits{
			"the default":        defaultLimits,
			"a minimum, its own": {least, defaultMaxLength, -1},
			"a maximum, its own": {0, most, -1},
			"both":               {least, most, -1},
		} {
			var constraint Constraint
			if readsOf(func() { _, _, constraint = judgeText(s, text, l) }) {
				t.Errorf("%v, %s: the text was read", encoding, name)
			}
			if constraint != "" {
				t.Errorf("%v, %s: refused for %s", encoding, name, constraint)
			}
		}
		// One octet beyond what it admits, and the text must be counted: the guard faults.
		for name, l := range map[string]limits{
			"a minimum just above": {least + 1, defaultMaxLength, -1},
			"a maximum just below": {0, most - 1, -1},
			"an exact number":      {0, defaultMaxLength, most},
		} {
			if !readsOf(func() { judgeText(s, text, l) }) {
				t.Errorf("%v, %s: the text was not read, and its number is not known", encoding, name)
			}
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

// A text that the options refuse by its size is refused by Valid unread, as is one whose size is no
// whole number of quanta: a text that the scan accepts is ASCII, so Valid has no code point to
// count. A text within the options is scanned, which the guard faults on.
func TestNoTextThatTheOptionsRefuseIsReadByValid(t *testing.T) {
	debug.SetPanicOnFault(true)
	t.Cleanup(func() { debug.SetPanicOnFault(false) })
	for _, encoding := range Encodings() {
		s := encoding.spec()
		within := (defaultMaxLength * 8 / int(s.bits) / s.quantum) * s.quantum
		for name, tc := range map[string]struct {
			n     int
			l     limits
			valid bool
			reads bool
		}{
			"above the default maximum":       {within + s.quantum, defaultLimits, false, false},
			"above a maximum of 1":            {within, limits{0, 1, -1}, false, false},
			"below a minimum above its size":  {s.quantum, limits{s.octetsOf(s.quantum, 0) + 1, defaultMaxLength, -1}, false, false},
			"of an exact number it is not":    {within, limits{0, defaultMaxLength, 1}, false, false},
			"of no whole quantum":             {within + 1, defaultLimits, false, false},
			"of no whole quantum, by a lot":   {within - 1, defaultLimits, false, false},
			"within the default, which scans": {within, defaultLimits, true, true},
		} {
			text := guardedText(t, tc.n)
			var ok bool
			if got := readsOf(func() { ok = valid(s, text, tc.l, false) }); got != tc.reads {
				t.Errorf("%v, %s: read is %v, want %v", encoding, name, got, tc.reads)
			}
			if !tc.reads && ok != tc.valid {
				t.Errorf("%v, %s: valid is %v", encoding, name, ok)
			}
		}
	}
}

// sameText is a read refusal that keeps where the text it is handed lies.
type sameText struct {
	data *byte
	text string
}

func (s *sameText) Syntax(text string, _, _ int, _ *Format, _ Reason, _ int) error {
	s.data, s.text = unsafe.StringData(text), text
	return errSame
}

func (s *sameText) Length(text string, _, _ int, _ *Format, _ Constraint, _, _ int64) error {
	s.data, s.text = unsafe.StringData(text), text
	return errSame
}

// sameWrite is a write refusal that keeps where the text it is handed lies.
type sameWrite struct{ data *byte }

func (s *sameWrite) Syntax(text string, _ *Format, _ Reason, _ int) error {
	s.data = unsafe.StringData(text)
	return errSame
}

func (s *sameWrite) Length(*Format, Constraint, int64, int64) error { return errSame }

type errSameText string

func (e errSameText) Error() string { return string(e) }

var errSame = errSameText("refused")

// A caller's refusal is handed the very string that the read or the write was given, and not a
// copy, of a refusal for the form and for the options alike; a read of a []byte hands a string of
// the array up to the range's end, made for the call, and not the octets past it.
func TestARefusalIsHandedTheVeryText(t *testing.T) {
	read, write := &sameText{}, &sameWrite{}
	f, err := NewFormat(Options{MaxLength: new(int64(3)), ReadRefusal: read, WriteRefusal: write})
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"x:Zm9v$mFy;", "x:Zm9vYmFy;", "x:Zm9;"} {
		for name, call := range map[string]func() error{
			"Parse":            func() error { _, err := f.Parse(text); return err },
			"ParseRange":       func() error { _, err := f.ParseRange(text, 2, len(text)-1); return err },
			"ParseStringRange": func() error { _, err := f.ParseStringRange(text, 2, len(text)-1); return err },
			"ParseIntoRange":   func() error { _, err := f.ParseIntoRange(nil, text, 2, len(text)-1); return err },
			"ParseValueRange": func() error {
				_, err := ParseValueRange(f, text, 2, len(text)-1, func(o []byte) int { return len(o) })
				return err
			},
		} {
			read.data = nil
			if err := call(); err != errSame || read.data != unsafe.StringData(text) {
				t.Errorf("%s of %q: %v, handed another string", name, text, err)
			}
		}
		array := []byte(text)
		read.data, read.text = nil, ""
		if _, err := f.ParseBytes(array, 2, len(array)-1); err != errSame || read.data == nil ||
			read.text != text[:len(text)-1] || read.data == &array[0] {
			t.Errorf("ParseBytes of %q: %v, handed %q, and not a copy of the array to the range's end",
				text, err, read.text)
		}
	}
	// A string made at run time, which no constant shares.
	written := strings.Repeat("Zm9$", 1)
	if _, err := f.AppendString(nil, written); err != errSame || write.data != unsafe.StringData(written) {
		t.Errorf("AppendString of %q: %v, handed another string", written, err)
	}
}
