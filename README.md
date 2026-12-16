# ltr8-bytes-go

`octets` is a Go package that reads and writes the base encodings of
[RFC 4648](https://www.rfc-editor.org/rfc/rfc4648): base64, base64url, base32 and base16, four of
the five encodings that the RFC defines: base32hex of its section 7 is not read. It reads strictly,
as the RFC's section 3.3 requires, tells a caller why and where a text is refused, and
refuses a text of more octets than a bound allows before it judges any character of it.

The value is the language's own: octets are a `[]byte` and a text is a `string`, and the package
defines no type for either. Its one dependency is
[ltr8-unicode-units](https://github.com/ltr8-io/ltr8-unicode-units) 1.0.0, which counts the code
points of a text.

It is the Go port of the ltr8-bytes project, one library in several languages, whose hub is
[ltr8-io/ltr8-bytes](https://github.com/ltr8-io/ltr8-bytes). The documentation of the ltr8 libraries
is published at https://ltr8.io.

Nothing is released yet.

## Use

The package's name is `octets`, and its import path ends in another, so the import names it. The
standard library's `bytes` is a package callers import too, which is why this one is not named so:

```
import octets "ltr8.io/bytes"
```

An `Encoding` is one of `Base64`, `Base64URL`, `Base32` and `Base16`, and `Encodings()` lists them
in the RFC's order, in a new slice. `String` names one as the suite does: `base64`, `base64url`,
`base32` and `base16`, and `Encoding(0)` for a value that is none. The zero `Encoding` is none, and
a read or a write with it panics. A minor version may add an encoding; a caller that matches every
encoding keeps a default arm. A read gives the octets and an error. Beside an error the
octets are `nil`, and those of the empty text are empty and not `nil`:

```go
raw, err := octets.Base64.Parse("Zm9vYmFy")
if err != nil {
	panic(err)
}
fmt.Printf("%s %x\n", raw, raw)
fmt.Println(octets.Base32.Text(raw), octets.Base16.Text(raw))
// Output:
// foobar 666f6f626172
// MZXW6YTBOI====== 666f6f626172
```

`Valid` answers whether a text is one that `Parse` reads, and makes no octets. `Text` writes octets
as the RFC does, padded where the encoding pads. Base32 is in upper case. Base16 is in lower case,
where section 8's table has upper: the library's choice, and it reads either case, mixed too. Base32
is read in upper case alone. Writing is not limited.

A text is a `string`, which holds any bytes, so one read serves a text and its octets. A caller who
holds the text as bytes writes `octets.Base64.Parse(string(raw))`. The conversion copies.

A `Parser` and an `Encoding` hold nothing that a read changes, so any number of goroutines may use
one.

The octets that a read gives are the caller's own: exactly their number, with no capacity beyond
it, and they share nothing with the text or with another read.

### What it refuses

A text that is not of the encoding gives a `*SyntaxError`, which `errors.AsType` or `errors.As`
finds, and which is the error itself and never a wrapper. Its `Reason` is one of four, the same in
every port of the project, and its `Index` counts bytes from the start of the text given:

| `Reason` | What is wrong | `Index` |
|---|---|---|
| `ReasonLength` | the characters are not a whole number of quanta: 4 in base64 and base64url, 8 in base32, 2 in base16; the message states their number | -1 |
| `ReasonCharacter` | a character outside the alphabet where one belongs: a space, a line break, any character beyond ASCII, a `=` of base32 outside the run that ends it | that character |
| `ReasonPadding` | padding that cannot end the text: in base64 and base64url, a `=` that begins a quantum, follows its first character, or follows its second with no second `=`; in base32, a run of `=` that no quantum of section 6 ends with | the first `=` |
| `ReasonTrailing` | a character after the padding, in base64 and base64url | the first after it |

A minor version may add a reason; a caller that matches every reason keeps a default arm.

Base32 gives no `ReasonTrailing`, and base16 only the first two. A character is a code point, and
the length counts code points. The length is judged before any character, so `éAAA` is refused for
its first character and `éAA` for its length. Each maximal subpart of
an ill-formed sequence of UTF-8 (the Unicode Standard, section 3.9) counts one character, as
ltr8-unicode-units counts it, so a text that is no UTF-8 has a count too, and is refused as any text
beyond ASCII is: `E2 82` is one character, and `ED A0 80`, the octets of an encoded surrogate, are
three.

```go
_, err := octets.Base64.Parse("Zm9v\n\n\n\n") // The standard library's decoders take these.
if refusal, ok := errors.AsType[*octets.SyntaxError](err); ok {
	fmt.Println(refusal.Reason, refusal.Index)
}
_, err = octets.Base64.Parse("Zm9vYg=")
fmt.Println(err)
// Output:
// CHARACTER 4
// octets: the text's length, 7 code points, is not a whole number of quanta
```

A read of a range of a larger text is a slice of it. An index counts from the slice's start, and
what stands before and after the slice changes no answer:

```go
line := "id=Zm9v$mFy;"
raw, err := octets.Base64.Parse(line[3:7])
fmt.Printf("%s %v\n", raw, err)
_, err = octets.Base64.Parse(line[3:11]) // An index counts from the slice's start.
if refusal, ok := errors.AsType[*octets.SyntaxError](err); ok {
	fmt.Println(refusal.Reason, refusal.Index)
}
// Output:
// foo <nil>
// CHARACTER 4
```

A message is for reading and may change, and the reason and the index are the contract. **A refusal
holds nothing of the text, and is safe to log.** Its message states the reason, an index counted in
bytes of the text passed, and a count, and no error holds a character of the text, quoted or named,
or a cause. A caller that shows its text quotes it itself, with ltr8-unicode-units' `Quote`.

## How many octets a text may hold

A text of more than 16 MiB of octets is refused, and a caller can raise that to 128 MiB and no
further. The bounds are the library's and no standard's: RFC 4648 bounds no text. They count the
octets that the text holds if it is of the encoding, and not its characters.

| What is read | Default | At most | Counted in |
|---|---|---|---|
| base64, base64url, base32, base16 | 16 MiB, 16,777,216 octets | 128 MiB, 134,217,728 octets | octets decoded |

A parser made by `NewParser` takes three options, each a `*int` that is not set where it is `nil`,
since 0 is a number that a caller sets:

| Option | Admits | Where it is not set |
|---|---|---|
| `MinLength` | at least this many octets, 0 to 128 MiB | any number |
| `MaxLength` | at most this many octets, 0 to 128 MiB. A 0 admits the empty text alone | 16 MiB, or any number where `Length` is set |
| `Length` | exactly this many octets, 0 to 128 MiB | any number |

`new(32)` makes one. A `Length` needs no `MaxLength` beside it, since it is the choice of one size,
so a `Length` of 20 MiB makes a parser. A `MinLength` of 20 MiB makes one only with a `MaxLength` of
as much.

```go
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
```

The number is worked out from the size of the text: its code points, less the `=` that end it, up
to two in base64 and base64url and six in base32, at 6, 6, 5 and 4 bits a character, whole octets.
A text of n bytes holds n/4 code points at least and n at most, so a text that the options admit at
both is judged from its length and its last six bytes, and is not read for them. A text that an
option refuses, or that falls between, is counted once, which reads it, since the refusal states
the number. The options are judged first, before any character is judged, and a text that they
refuse is refused for that, whatever else is wrong with it. For a text of the
encoding it is the number of octets read. For any other it decides alone: `TW$=` counts two, and a
`Length` of 2 refuses it for its `$`, and a `Length` of 3 for its length.

A text that the options refuse gives a `*ConstraintError`, the error itself, which names the option
and no index, and holds the number counted. The option that it names is the first that the number
breaks of `MinLength`, `MaxLength` and `Length`. It is told from a text that is malformed by its
type: a `*SyntaxError` is a fault of the text, and a `*ConstraintError` is a `max_length` or a
length that the library declines to read past. Its `Constraint` is the name of the option's field,
its `Count` the number of octets the text holds, and its `Bound` the figure that number was held
to: the `MinLength`, the `MaxLength` or the `Length`. Either refusal is a `ParserError`, an
interface that `*SyntaxError` and `*ConstraintError` alone implement, so `errors.As` finds either by
it, and a type switch over one has a `default`: a later version may add a kind.

`NewParser` refuses options that admit nothing, with an error that is neither of the two: an
encoding that is none of the four, an option below 0 or above 128 MiB, a `MinLength` above the
`MaxLength` (16 MiB where neither `MaxLength` nor `Length` is set), and a `Length` outside them.
**The error is not to be ignored**: the `Parser` beside it is the zero one, which has no encoding
and panics where it reads. The parser holds none of the pointers given, so a change to a number
afterwards changes nothing.

```go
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
```

`Parser.Violation` judges octets that a caller already holds by the same options, and answers the
option they break and whether there is one. The library does not read a text past 128 MiB of
octets, which takes a decoder of one's own. A writer is not limited.

```go
parser, err := octets.NewParser(octets.Base16, octets.ParserOptions{MinLength: new(2)})
if err != nil {
	panic(err)
}
fmt.Println(parser.Violation([]byte{1}))
fmt.Println(parser.Violation([]byte{1, 2}))
// Output:
// MinLength true
//  false
```

### What it costs

Every read is linear in the text, and the limits are judged first, from its size and, where that
does not settle them, its code points. At 128 MiB of
octets, which is 179 MB of base64 and 268 MB of base16, with Go 1.27.5 on one core of an arm64
laptop, `go test -bench .` measured:

| | base64 | base32 | base16 |
|---|---|---|---|
| `Parse` of the greatest text, which makes the octets once | 86 ms, one allocation of 128 MiB | 195 ms | 162 ms |
| `Valid` of it, which allocates nothing | 36 ms | 90 ms | 75 ms |
| A refusal at the last character | 70 ms, and 32 bytes | 131 ms, and 32 bytes | 128 ms, and 32 bytes |
| A refusal for the limit, which counts the text once | 34 ms, and 24 bytes | 42 ms, and 24 bytes | 52 ms, and 24 bytes |

A text that is refused at its last character is scanned whole first, so it costs a scan of the text
and not less: about 2.6 GB of text a second in base64, 1.6 in base32 and 2.1 in base16 for the
texts of the row, which are 179 MB, 215 MB and 268 MB. It allocates its error alone. A text that a
limit refuses is counted in code points, since the refusal states the number, and costs the count:
a count reads at some 5 GB a second. `Valid` makes no count: a text that it accepts is ASCII, so
it judges the limits from the size and scans only a text that they admit. The figures move with
the machine; the allocations do not, and a test holds them.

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

Go 1.26 or later, and ltr8-unicode-units 1.0.0, which the module requires. Go reads it from its
go-import tag, so a program or a build sets `GOPRIVATE=github.com/ltr8-io/*,ltr8.io/*` to keep Go
from asking a proxy or the checksum database for any ltr8 module.

## Building

```sh
export GOPRIVATE='github.com/ltr8-io/*,ltr8.io/*'    # for every go command below
./scripts/fetch-references.sh    # the conformance suite the tests read, from the hub
test -z "$(gofmt -l .)"
go mod tidy -diff
go vet ./...
go test ./...
go test -run '^$' -fuzz FuzzParse -fuzztime 30s -fuzzminimizetime 10x .
GOARCH=386 go test ./...         # where an int has 32 bits; it runs on x86 alone
go test -run '^$' -bench .       # the times and allocations of the section What it costs
```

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

ltr8-bytes is written for [TSON](https://tson.io) (Typed Schema Object Notation), whose values
include octets. It knows nothing of TSON and is useful without it.

## Licence

Copyright (c) 2026, [Litterat Pty Ltd](https://litterat.io).

Apache License 2.0; see [LICENSE](LICENSE).
