# Changelog

What each version of `ltr8.io/bytes` changed. Its `MAJOR.MINOR` is the project's, the same in every
port; its patch is this port's own.

## 1.1.0 - YYYY-MM-DD

The parsers become a format, which reads and writes octets under one set of options, for
ltr8-io/ltr8-io-standards#99. The suite's pin moves to ltr8-io/ltr8-bytes at `7fbb08b`, written
to version 3 of the case format, which the shared reader of `hubsuite/` asks. Against 1.0.0 it
removes released names; each break is listed here.

What a caller of 1.0.0 loses:

- `Encoding.Parse`, `Encoding.Valid` and `Encoding.Text`; `NewParser`, `Parser` with its `Parse`,
  `Valid` and `Violation`, and `ParserOptions`.

What it gains:

- `Format`, used as a `*Format`: one immutable value that reads the text of one encoding and writes
  octets as it, made by `NewFormat` from `Options`: `Encoding`, `MinLength`, `MaxLength` and
  `Length`, each an `*int64`, `AllowMissingPadding`, and `ReadRefusal` and `WriteRefusal`.
  `Standard`, `StandardBase64URL`, `StandardBase32` and `StandardBase16` are the formats of no
  other option. `Encoding()`, `MinLength()`, `MaxLength()`, `Length()` and `AllowMissingPadding()`
  answer what holds in a format, the defaults among it.
- Its reads, each of a `string`, a range of one and a range of a `[]byte`: `Parse`, `ParseRange` and
  `ParseBytes`; `TryParse` and its two, which answer `false` and make no error where the read
  refuses; `ParseString` and its two, which answer the text as given, judged as `Parse` judges it,
  and `TryParseString` and its two; `ParseInto` and its two, which write the octets into the
  caller's array and make none, and `TryParseInto` and its two; `Valid`, `ValidRange` and
  `ValidBytes`; and `Count`, `CountRange` and `CountBytes`, which answer the octets a text holds
  from its length and padding, unread. An index of a range counts from the start of the text
  given. A read of octets judges them where they are.
- `ParseValue`, `ParseValueRange` and `ParseValueBytes`, and a `TryParseValue` of each: the octets
  made into a value of the caller's, by a function called once the text is judged.
- Its writes, which append to a `[]byte`: `Append` of octets and `AppendString` of a text, with
  `Writable` and `WritableString`. What a format writes its read reads back as the same octets, and
  what its read would refuse the write refuses alike. A refused write answers the destination as it
  was.
- `ReadRefusal` and `WriteRefusal`, interfaces whose methods make the error a refused read or write
  returns, each handed the format: a read's `Syntax` and `Length` the very string the read was
  given and its range, a read of a `[]byte` the array up to the range's end as a new string, and
  `Length` the count of octets and the bound; a write's `Syntax` the text written, and `Length` no
  text. A nil one is the library's errors. A refusal that answers a nil
  error panics.
- `AllowMissingPadding`, an option of base64 and base64url, off unless set: a last quantum short
  of its padding is read, as RFC 9651 and RFC 7515 write it, and a write pads
  (ltr8-io/ltr8-bytes#55). `NewFormat` refuses it for base32 and base16.

What no longer compiles:

- A call of `Encoding.Parse`, `Encoding.Valid`, `Encoding.Text`, `NewParser` or a `Parser`'s
  method, and a use of the types `Parser` and `ParserOptions`.
- `ConstraintError.Count` or `ConstraintError.Bound` where an `int` is wanted, and a
  `ConstraintError` made of `int` figures: they are `int64`.

What it must change:

- Each removed call becomes a call on a format, and the README's table, From 1.0.0, gives the one
  for each. `new(32)` of an option becomes `new(int64(32))`. The format beside an error of
  `NewFormat` is nil, where the `Parser` beside one was the zero one. `Violation(raw)` becomes
  `Writable(raw)`, and the option it named is named by `Append`'s refusal.
- `ConstraintError.Count` and `ConstraintError.Bound` are `int64`, and were `int`. The error has
  the same three fields and the same message, of a read and a write alike, so an error a caller
  makes of its fields equals the library's.
- A format's write is held to the format's `MinLength`, `MaxLength` and `Length`, as its read is:
  `Standard.Append` refuses more than 16 MiB of octets, where `Encoding.Text` wrote any number.
  Its refusal is a `*ConstraintError`, the read's, whose `Count` is the octets to write.
- The zero `Encoding` is the option not set, and now makes a base64 format: `NewFormat` of the zero
  `Options` answers base64's format, where 1.0.0's `NewParser` refused the zero `Encoding` with an
  error and `Encoding(0).Parse` panicked. A caller who relied on that refusal to catch an encoding
  left unset sets one.
- A `Length` set and a `MaxLength` not admit at most 128 MiB of octets: a text of more is refused
  for the `MaxLength`, with a `Bound` of 134,217,728, where 1.0.0 refused it for the `Length`
  (ltr8-io/ltr8-bytes#58). `MaxLength()` answers 128 MiB there.

No other answer of a read changed: every text that 1.0.0 read or refused, the format of the same
options reads or refuses for the same reason at the same index.

## 1.0.0 - 2026-12-17

The first release. The package `octets` reads and writes the base encodings of RFC 4648: base64,
base64url, base32 and base16. Octets are a `[]byte` and a text a `string`, and the package defines
no type for either. The module requires `ltr8.io/unicode-units` v1.0.1, which counts a text's code
points, and nothing else.

- `Base64`, `Base64URL`, `Base32` and `Base16` are the four `Encoding`s, and `Encodings()` lists
  them. `Parse` reads a text strictly, as section 3.3 requires, `Valid` answers whether, and `Text`
  writes octets padded. One read serves a text and its octets.
- `NewParser` holds a text to a `MinLength`, a `MaxLength` and a `Length`, in octets counted from
  the text's code points before it is read, each maximal subpart of an ill-formed sequence of UTF-8
  one. A text of more than 16 MiB of octets is refused unless a `Parser` raises that, to 128 MiB at
  most. `Parser.Violation` judges octets a caller holds by the same options.
- A refusal is a `*SyntaxError`, with a `Reason` and an `Index` in bytes, or a `*ConstraintError`,
  with the `Constraint`, the `Count` of octets and the `Bound` it was held to. Each is a
  `ParserError`, an interface the two alone implement; a later version may add a kind, so a switch
  over it has a default. A refusal holds nothing of the text, and has no cause.
