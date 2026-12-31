# ltr8-bytes-go

`octets` is a Go package that reads and writes the base encodings of
[RFC 4648](https://www.rfc-editor.org/rfc/rfc4648): base64, base64url, base32 and base16, four of
the five encodings that the RFC defines: base32hex of its section 7 is not read. It reads strictly,
as the RFC's section 3.3 requires, tells a caller why and where a text is refused, and
refuses a text of more octets than a bound allows before it judges any character of it.

The value is the language's own: octets are a `[]byte` and a text is a `string`, and the package
defines no type for either. Its one dependency is
[ltr8-unicode-units](https://github.com/ltr8-io/ltr8-unicode-units) 1.0.1, which counts the code
points of a text.

It is the Go port of the ltr8-bytes project, one library in several languages, whose hub is
[ltr8-io/ltr8-bytes](https://github.com/ltr8-io/ltr8-bytes). The documentation of the ltr8 libraries
is published at https://ltr8.io.

```
go get ltr8.io/bytes@v1.1.0
```

## Use

The package's name is `octets`, and its import path ends in another, so the import names it. The
standard library's `bytes` is a package callers import too, which is why this one is not named so:

```
import octets "ltr8.io/bytes"
```

A **format** reads a text of one encoding to its octets and writes octets as that text, under the
options it was made of. It is immutable and safe for any number of goroutines. `octets.Standard` is
the format of base64 with no other option, and `StandardBase64URL`, `StandardBase32` and
`StandardBase16` those of the other three. `octets.NewFormat` makes one of other options.

A read gives the octets and an error. Beside an error the octets are `nil`, and those of the empty
text are empty and not `nil`. A write appends the text to the caller's `[]byte`:

```go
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
```

An `Encoding` is one of `Base64`, `Base64URL`, `Base32` and `Base16`, and `Encodings()` lists them
in the RFC's order, in a new slice. `String` names one as the suite does: `base64`, `base64url`,
`base32` and `base16`, and `Encoding(0)` for a value that is none. The zero `Encoding` is the
option not set, and a format of it reads base64. A minor version may add an encoding; a caller that
matches every encoding keeps a default arm.

The octets that a read gives are the caller's own: exactly their number, with no capacity beyond
it, and they share nothing with the text or with another read.

### The reads

Each read takes a whole `string`, a range of one, or a range of a `[]byte`:

| Read | Of a text | Of a range of a text | Of a range of octets | Answers |
|---|---|---|---|---|
| The octets | `Parse(text)` | `ParseRange(text, from, to)` | `ParseBytes(octets, from, to)` | a new `[]byte` and an `error` |
| Quiet | `TryParse` | `TryParseRange` | `TryParseBytes` | the octets and `false` where `Parse` refuses |
| The text as given | `ParseString` | `ParseStringRange` | `ParseStringBytes` | the text itself, judged as `Parse` judges it, and an `error` |
| Quiet | `TryParseString` | `TryParseStringRange` | `TryParseStringBytes` | the text and `false` where it refuses |
| Into the caller's array | `ParseInto(dst, text)` | `ParseIntoRange(dst, text, from, to)` | `ParseIntoBytes(dst, octets, from, to)` | the number of octets written from `dst[0]`, and an `error` |
| Quiet | `TryParseInto` | `TryParseIntoRange` | `TryParseIntoBytes` | the number and `false` where it refuses |
| The check | `Valid` | `ValidRange` | `ValidBytes` | whether `Parse` reads it |
| The count | `Count` | `CountRange` | `CountBytes` | the octets that the text holds if it is read, from its length and padding, and `false` where those refuse it |
| A value of the caller's | `ParseValue(f, text, value)` | `ParseValueRange` | `ParseValueBytes` | what the function makes of the octets, and an `error` |
| Quiet | `TryParseValue` | `TryParseValueRange` | `TryParseValueBytes` | the value and `false` where it refuses |

Every read of one format reads a text exactly where `Parse` does, and refuses it for the same reason
at the same index. **An index counts bytes from the start of the text given**, and not from `from`:
a range is read where it lies, so that an index is one into the caller's whole text. A refusal for
the length names no place, and its index is -1 in every form.

```go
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
```

A read of octets judges them where they are, and copies nothing to judge them. The quiet reads,
the checks and the counts make no error and call no refusal. A range out of the text panics, as
`text[from:to]` does.

`ParseInto` writes the octets into the caller's array, from its start, and makes none: a caller who
writes from an offset passes `dst[offset:]`, and sizes the array by `Count` first. The text is
judged whole, its options, its length and every character, before an octet is written, so a refused
read writes nothing. An array too short for a text that is read panics, before anything is written.

```go
text := "Zm9vYmFy"
n, _ := octets.Standard.Count(text) // The octets a text holds, from its length.
dst := make([]byte, 2+n)
copy(dst, "> ")
read, err := octets.Standard.ParseInto(dst[2:], text)
fmt.Println(string(dst[:2+read]), err)
// Output:
// > foobar <nil>
```

The reads by a value function are functions of the package, since a method of Go 1.26 cannot take
a type parameter. The function is handed the octets, a new slice that is the caller's to keep, and
is called once, after the whole text is judged, and never for a text refused. A nil function
panics.

### What it refuses

A text that is not of the encoding gives a `*SyntaxError`, which `errors.AsType` or `errors.As`
finds, and which is the error itself and never a wrapper. Its `Reason` is one of four, the same in
every port of the project, and its `Index` counts bytes from the start of the text given:

| `Reason` | What is wrong | `Index` |
|---|---|---|
| `ReasonLength` | the characters are not a whole number of quanta: 4 in base64 and base64url, 8 in base32, 2 in base16; under `AllowMissingPadding`, 4n + 1 characters that do not end in `=`; the message states their number | -1 |
| `ReasonCharacter` | a character outside the alphabet where one belongs: a space, a line break, any character beyond ASCII, a `=` of base32 outside the run that ends it | that character |
| `ReasonPadding` | padding that cannot end the text: in base64 and base64url, a `=` that begins a quantum, follows its first character, or follows its second with no second `=` (under `AllowMissingPadding`, only where something follows it); in base32, a run of `=` that no quantum of section 6 ends with | the first `=` |
| `ReasonTrailing` | a character after the padding, in base64 and base64url | the first after it |

A minor version may add a reason; a caller that matches every reason keeps a default arm.

Base32 gives no `ReasonTrailing`, and base16 only the first two. A character is a code point, and
the length counts code points. The length is judged before any character, so `éAAA` is refused for
its first character and `éAA` for its length. Each maximal subpart of an ill-formed sequence of
UTF-8 (the Unicode Standard, section 3.9) counts one character, as ltr8-unicode-units counts it, so
a text that is no UTF-8 has a count too, and is refused as any text beyond ASCII is: `E2 82` is one
character, and `ED A0 80`, the octets of an encoded surrogate, are three.

```go
_, err := octets.Standard.Parse("Zm9v\n\n\n\n") // The standard library's decoders take these.
if refusal, ok := errors.AsType[*octets.SyntaxError](err); ok {
	fmt.Println(refusal.Reason, refusal.Index)
}
_, err = octets.Standard.Parse("Zm9vYg=")
fmt.Println(err)
// Output:
// CHARACTER 4
// octets: the text's length, 7 code points, is not a whole number of quanta
```

A message is for reading and may change, and the reason and the index are the contract. **A refusal
holds nothing of the text, and is safe to log.** Its message states the reason, an index counted in
bytes of the text passed, and a count, and no error holds a character of the text, quoted or named,
or a cause. A caller that shows its text quotes it itself, with ltr8-unicode-units' `Quote`.

### Missing padding

RFC 4648 section 3.2 requires the padding, and a format reads it so unless `AllowMissingPadding` is
set. Set, a base64 or base64url text's last quantum may be short of its padding, as RFC 9651's Byte
Sequence and RFC 7515's base64url write it: `TQ` and `TQ=` read as `TQ==` does, and `TWE` as
`TWE=`. Only the last quantum may be short, and a quantum of one character holds no octet, so a
text of 4n + 1 characters is refused, for its length or at its `=`. A text is counted as if it were
padded. A write pads, under the option too, which reads back. Base32 and base16 do not take the
option, and `NewFormat` refuses it for them:

```go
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
```

### The writes

A format writes by appending to the caller's `[]byte`, as Go's own writers do, and answers the
longer slice:

| Write | Of | Its check |
|---|---|---|
| `Append(dst, octets)` | octets, as the encoding's text | `Writable(octets)` |
| `AppendString(dst, text)` | a text, as it is, where `ParseString` reads it | `WritableString(text)` |

`Append` writes as the RFC does, padded where the encoding pads, and the bits after the last octet
zero. Base32 is in upper case. Base16 is in lower case, where section 8's table has upper: the
library's choice, and it reads either case, mixed too. Base32 is read in upper case alone.

**What a format writes, its read reads back as the same octets, and what its read would refuse,
the write refuses**, for the same constraint and bound, or of a text for the same reason at the same
index. A write is held to the format's lengths, as a read is: `Standard` writes at most 16 MiB of
octets, and a format of a `MaxLength` of 128 MiB at most that. Every octet has a text, so nothing
else refuses a write of octets. A refused write answers `dst` as it was, and writes nothing past its
length either.

```go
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
```

To a `bytes.Buffer`, `buf.Write(f.Append(buf.AvailableBuffer(), raw))` copies nothing. There is no
write to an `io.Writer`: a write to one may fail half done, and a refused write writes nothing. A
write of a range of octets is `f.Append(dst, raw[from:to])`, a slice that copies nothing; a write's
refusal has no index, so a range would add nothing to it.

### How many octets a text may hold

A text of more than 16 MiB of octets is refused, and a caller can raise that to 128 MiB and no
further. The bounds are the library's and no standard's: RFC 4648 bounds no text. They count the
octets that the text holds if it is of the encoding, and not its characters.

| What is read | Default | At most | Counted in |
|---|---|---|---|
| base64, base64url, base32, base16 | 16 MiB, 16,777,216 octets | 128 MiB, 134,217,728 octets | octets decoded |

```go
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
```

The number is worked out from the size of the text: its code points, less the `=` that end it, up
to two in base64 and base64url and six in base32, at 6, 6, 5 and 4 bits a character, whole octets.
A text of n bytes holds n/4 code points at least and n at most, so a text that the options admit at
both is judged from its length and its last six bytes, and is not read for them. A text that an
option refuses, or that falls between, is counted once, which reads it, since the refusal states
the number. The options are judged first, before any character is judged, and a text that they
refuse is refused for that, whatever else is wrong with it. For a text of the encoding it is the
number of octets read. For any other it decides alone: `TW$=` counts two, and a `Length` of 2
refuses it for its `$`, and a `Length` of 3 for its length.

A text that the options refuse gives a `*ConstraintError`, the error itself, which names the option
and no index, and holds the number counted. The option that it names is the first that the number
breaks of `MinLength`, `MaxLength` and `Length`. It is told from a text that is malformed by its
type: a `*SyntaxError` is a fault of the text, and a `*ConstraintError` is a `max_length` or a
length that the library declines to read past. Its `Constraint` is the name of the option's field,
its `Count` the number of octets the text holds, and its `Bound` the figure that number was held
to: the `MinLength`, the `MaxLength` or the `Length`. Both are `int64`. Either refusal is a
`ParserError`, an interface that `*SyntaxError` and `*ConstraintError` alone implement, so
`errors.As` finds either by it, and a type switch over one has a `default`: a later version may add
a kind. The library does not read a text past 128 MiB of octets, which takes a decoder of one's
own.

### Options

| Field of `Options` | Where it is not set | What it is |
|---|---|---|
| `Encoding` | `Base64` | the encoding read and written |
| `MinLength` | 0 | the fewest octets a text may hold, 0 to 128 MiB, a `*int64` |
| `MaxLength` | 16 MiB, or 128 MiB where `Length` is set | the most, 0 to 128 MiB, a `*int64`. A 0 admits the empty text alone |
| `Length` | any number | exactly this many octets, 0 to 128 MiB, a `*int64` |
| `AllowMissingPadding` | off | a base64 or base64url text's last quantum may be short of its padding |
| `ReadRefusal` | the library's errors | what makes the error of a refused read |
| `WriteRefusal` | the library's errors | what makes the error of a refused write |

A length is a pointer, `nil` where it is not set, since 0 is a number that a caller sets:
`new(int64(32))` makes one. A `Length` needs no `MaxLength` beside it, since it is the choice of one
size, so a `Length` of 20 MiB makes a format, whose maximum is then 128 MiB: a text of more octets
is refused for the `MaxLength`, of 128 MiB. A `MinLength` of 20 MiB makes one only with a
`MaxLength` of as much.

`NewFormat` refuses options that admit nothing, with an error that is neither of the errors of a
text: an encoding that is none of the four, `AllowMissingPadding` of base32 or base16, a length
below 0 or above 128 MiB, a `MinLength` above the `MaxLength` (16 MiB where neither `MaxLength` nor
`Length` is set), and a `Length` outside them. **The error is not to be ignored**: the `*Format`
beside it is nil. A format keeps none of the caller's pointers, and its accessors, `Encoding()`,
`MinLength()`, `MaxLength()`, `Length()` and `AllowMissingPadding()`, answer what holds in it, the
defaults among it, so a format made again from them reads and writes as it does. `Length()` answers
`false` where no exact number is required. The zero `Format` is none that a caller made, and panics
where it is used. Two `Format` values cannot be compared with `==`, which does not compile.

```go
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
```

### A caller's own refusal

A format made with a `ReadRefusal` or a `WriteRefusal` returns the error that it answers, as it
is, where a read or a write refuses, and makes none of the library's. Each method is handed what
was read or written, then the format that refused, then why:

| Method | Reached by | Handed | A caller does with it |
|---|---|---|---|
| `ReadRefusal.Syntax(text, from, to, f, reason, index)` | every read of a text that is not of the encoding | the very string the read was given, the same string, and the range; the index into it, or -1 for `ReasonLength` | says what was wrong and where, quoting the caller's own text |
| `ReadRefusal.Length(text, from, to, f, constraint, count, bound)` | every read of a text whose octets break an option | the same, the octets that the range's size says it holds, and the bound in force | states the number found and the one allowed |
| `WriteRefusal.Syntax(text, f, reason, index)` | `AppendString` of a text the read refuses | the caller's own string | as the read's |
| `WriteRefusal.Length(f, constraint, count, bound)` | every write whose octets break an option | no text and no octets: their count, and the bound | states the number and the bound |

A read of octets hands its refusal the array up to the range's end, `text[:to]`, as a new string
made for the call alone, whose every byte is the array's, so that an index into it is one into the
array, and nothing past the range is copied. A method is called only
where a read or a write refuses: never by a `TryParse`, a check, a count, or a read or a write that
succeeds. Each answers an error and never a value; a nil error panics. The library's own errors are
what a format of a nil refusal returns, and a caller that answers some kinds itself makes the
library's for the rest, `&octets.SyntaxError{Reason: reason, Index: index}`, since their fields are
exported. A refusal that is a nil pointer is the caller's, not the library's: its method is called
as Go calls a method of a nil pointer, and a panic in it is the caller's.

```go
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
```

where `tagged` is the caller's:

```
type tagged struct{ field string }

func (r tagged) Syntax(_ string, _, _ int, _ *octets.Format, reason octets.Reason,
	index int) error {
	return fmt.Errorf("%s: %s at %d", r.field, reason, index)
}

func (r tagged) Length(_ string, _, _ int, _ *octets.Format, constraint octets.Constraint,
	count, bound int64) error {
	return fmt.Errorf("%s: %d octets, and %s is %d", r.field, count, constraint, bound)
}
```

### Binding one read and one write

A method value is a function: `f.Parse` is a `func(string) ([]byte, error)`, `f.ParseRange` a
`func(string, int, int) ([]byte, error)` and `f.Append` a `func([]byte, []byte) ([]byte, error)`,
and of a `string` there are `f.ParseString`, `f.ParseStringRange` and `f.AppendString`. A format
has one read of each of those shapes and one write for each type, so a caller that binds a field's
type finds them by signature. A caller's own type binds through a value function closed over when
the binding is made, and `Append` of its octets. The test `tie/tie_test.go` binds so.

### From 1.0.0

| 1.0.0 | Now |
|---|---|
| `octets.Base64.Parse(text)`, and of each encoding | `octets.Standard.Parse(text)`, `StandardBase64URL`, `StandardBase32`, `StandardBase16` |
| `octets.Base64.Valid(text)` | `octets.Standard.Valid(text)` |
| `octets.Base64.Text(raw)`, unbounded | `text, err := octets.Standard.Append(nil, raw)`, held to the format's `MaxLength`: 16 MiB, and 128 MiB at most |
| `octets.NewParser(e, octets.ParserOptions{MaxLength: new(n)})` | `octets.NewFormat(octets.Options{Encoding: e, MaxLength: new(int64(n))})` |
| `Parser`, `parser.Parse`, `parser.Valid` | `*Format`, `f.Parse`, `f.Valid` |
| `parser.Violation(raw)` | `f.Writable(raw)`, and `f.Append`'s refusal names the option |
| `ParserOptions`, its `*int` fields | `Options`, `*int64` fields |
| `ConstraintError.Count` and `.Bound`, `int` | `int64` |
| The zero `Encoding` panicked, and `NewParser` refused it | the option not set, which is base64 |
| A `Length` alone admitted any number of octets past it, refused for the `Length` | a `MaxLength` of 128 MiB, which a text past it breaks first |
| `octets.Base64.Parse(string(raw))` of octets | `octets.Standard.ParseBytes(raw, 0, len(raw))`, which copies nothing to judge them |

### What it costs

Every read is linear in the text, and the limits are judged first, from its size and, where that
does not settle them, its code points. At 128 MiB of octets, which is 179 MB of base64 and 268 MB of
base16, with Go 1.27.5 on one core of an Apple M3 Max, `go test -bench .` measured, the least of
three runs on a machine that other work shared:

| | base64 | base32 | base16 |
|---|---|---|---|
| `Parse` of the greatest text, which makes the octets once | 82 ms, one allocation of 128 MiB | 191 ms | 154 ms |
| `ParseInto` of it, into an array that has room, which allocates nothing | 76 ms | 192 ms | 167 ms |
| `Valid` of it, which allocates nothing | 35 ms | 89 ms | 75 ms |
| `Append` of 128 MiB of octets, into an array that has room, which allocates nothing | 46 ms | 37 ms | 79 ms |
| A refusal at the last character | 71 ms, and 32 bytes | 130 ms, and 32 bytes | 129 ms, and 32 bytes |
| A refusal for the limit, which counts the text once | 41 ms, and 32 bytes | 52 ms, and 32 bytes | 63 ms, and 32 bytes |

The count of a text that a limit refuses turns on what the text is made of. `Standard` refuses each
of these texts of 179 MB for its `MaxLength`, and counts its code points whole, allocating its error
of 32 bytes alone (`BenchmarkTheCountOfARefusal`, the least of three runs, as above):

| A text of 179 MB of | The refusal | A second of the count reads |
|---|---|---|
| ASCII | 49 ms | 3.7 GB |
| characters of two to four octets, `é€😀` repeated | 154 ms | 1.2 GB |
| ill-formed octets, `0xFF` repeated, each a code point | 660 ms | 0.27 GB |

A text that is refused at its last character is scanned whole first, so it costs a scan of the text
and not less: about 2.5 GB of text a second in base64, 1.7 in base32 and 2.1 in base16 for the texts
of the row, which are 179 MB, 215 MB and 268 MB. It allocates its error alone. A text that a limit
refuses is counted in code points, since the refusal states the number, and costs the count, which
the second table gives; 1.0.0 counted the same texts at the same cost. `Valid` makes no count: a
text that it accepts is ASCII, so it judges the limits from the size and scans only a text that they
admit. A refusal through a caller's refusal allocates what the caller's method does, and of a read
of octets the string of the array up to the range's end. The figures move with the machine; the
allocations do not, and a test holds them.

## The standard library's own reads

`encoding/base64`, `encoding/base32` and `encoding/hex` read, and `encoding/json` reads a `[]byte`
field as base64. Each is right where the text is of the encoding, and none holds the RFC's section
3.3 or a limit. They were run, and their source read, at Go 1.27.5:

- `base64.StdEncoding`, `URLEncoding`, `RawStdEncoding` and `Strict()` skip `\r` and `\n` anywhere
  in the text, and between the padding. `Strict()` refuses bits beyond the last octet, which this
  library reads, as section 3.5 allows. `Raw` encodings take a text with no padding, where this
  library requires it.
- `base32.StdEncoding` skips `\r` and `\n` too, and reads `AAAAAAA=A`: a character after the
  padding.
- `encoding/json` decodes a JSON string into a `[]byte` by `base64.StdEncoding`, so a text with a
  line feed in it is read, as it is by a field that a caller has not thought of. `encoding/json/v2`
  of Go 1.27 refuses `\r` and `\n` there, and reads base64 with bits beyond the last octet.
- A decoder of the standard library that refuses a text answers the octets it had read beside the
  error: `base64.StdEncoding.DecodeString("TQ==TQ==")` gives `M`. Here a refusal gives `nil`.
- None has a limit. A text is read whole, and its octets made, whatever its size.
- `hex.DecodeString` is strict, and refuses a space or an odd length. It reads either case.

`octets` reads none of this. It takes bits beyond the last octet, which section 3.5 leaves to a
library, and base16 in either case, as section 8 says. Where a caller reads a text from a document,
a header or a database, this package is the one to ask, and the standard library's is the one to
write with: its encoders write what RFC 4648 writes, which a test holds.

## Requirements

Go 1.26 or later, and ltr8-unicode-units 1.0.1, which the module requires.

## Building

```sh
./scripts/fetch-references.sh    # the conformance suite the tests read, from the hub
test -z "$(gofmt -l .)"
go mod tidy -diff
go vet ./...
go test ./...
go test -run '^$' -fuzz FuzzParse -fuzztime 30s -fuzzminimizetime 10x .
go test -race -run '^TestAFormatIsSafeForConcurrentUse$' .  # one format shared
GOARCH=386 go test ./...         # where an int has 32 bits; it runs on x86 alone
go test -run '^$' -bench .       # the times and allocations of the section What it costs
```

`hubsuite/` asks the library every case of the hub's suite, by the reader of version 3 of the
family's case format, and its tests run the hub's own tools on `python3`, of 3.13 or later, or on
the Python that `LTR8_HUB_TOOLS_PYTHON` names.

## Issues and contributions

Every port of the project answers the same questions, and the ports agree on `MAJOR.MINOR`, and the
patch is each port's own: every port at one `MAJOR.MINOR` gives the same answers, but for the
[differences the hub lists](https://github.com/ltr8-io/ltr8-bytes/blob/main/docs/differences.md).

A problem with this library, or with the project, is reported at the hub's
[issues](https://github.com/ltr8-io/ltr8-bytes/issues), whichever port it concerns. Pull requests
are not accepted here: the ports must answer alike, so a change is made by the project across
every port at once, from an issue at the hub, which a pull request to one port cannot do. The
hub's [CONTRIBUTING.md](https://github.com/ltr8-io/ltr8-bytes/blob/main/CONTRIBUTING.md) gives the
policy in full.

## Origin

This port is written to [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) and to the hub's
documents, its [surface](https://github.com/ltr8-io/ltr8-bytes/blob/main/docs/surface.md) and its
[differences](https://github.com/ltr8-io/ltr8-bytes/blob/main/docs/differences.md), and is held to
the hub's [conformance suite](https://github.com/ltr8-io/ltr8-bytes/tree/main/conformance/cases).
ltr8-bytes is written for [TSON](https://tson.io) (Typed Schema Object Notation), whose values
include octets. It knows nothing of TSON and is useful without it.

## Licence

Copyright (c) 2026, [Litterat Pty Ltd](https://litterat.io).

Apache License 2.0; see [LICENSE](LICENSE).
