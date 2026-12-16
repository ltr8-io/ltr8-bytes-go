# Changelog

What each version of `ltr8.io/bytes` changed. Its `MAJOR.MINOR` is the project's, the same in every
port; its patch is this port's own.

## Unreleased

- Changed: `*ParseError` is `*SyntaxError`. `ParserError` is an interface that `*SyntaxError` and
  `*ConstraintError` alone implement, the target of `errors.As` for either; a later version may add
  a kind, so a switch over it has a default. `*ConstraintError` gains `Bound`, the `MinLength`,
  `MaxLength` or `Length` that its `Count` was held to, in octets; `Count` stays. The conformance
  suite is pinned to the hub's `main` of 2026-12-16, which lists no limit of this library. (`Refs
  ltr8-io/ltr8-bytes#44`)
- Changed: the options and the default maximum count the octets that a text's code points stand
  for, and not its bytes, so the figures, 16 MiB and 128 MiB at most, hold in every language. Each
  maximal subpart of an ill-formed sequence of UTF-8 is one code point, as ltr8-unicode-units counts
  it (Unicode section 3.9). No accepted text changes, since an accepted text is ASCII. A text that a
  limit refuses is now counted, which reads it, since a `*ConstraintError` states the number; a text
  that the options admit is still not read for them. The module requires `ltr8.io/unicode-units`
  1.0.0 and nothing else. The suite is pinned at ltr8-io/ltr8-bytes `481fae9`
  (`Refs ltr8-io/ltr8-bytes#32`).
- Added: the message of a `*SyntaxError` for `ReasonLength` states the text's length in code points,
  which an unexported field holds and only `Error` reads. No exported field is added
  (`Refs ltr8-io/ltr8-bytes#34`).
- Confirmed: a refusal holds nothing of the text. No message or field of a `*SyntaxError` or a
  `*ConstraintError` holds a character of it, and neither has a cause; a test holds it for every
  reason and option (`Refs ltr8-io/ltr8-bytes#34`).

- Added: the first implementation of RFC 4648's base encodings for Go
  (`Refs ltr8-io/ltr8-bytes#23`). The package `octets` reads and writes base64, base64url, base32
  and base16 as `[]byte` and `string`. It reads strictly, as section 3.3 requires, and refuses a
  space, a line break and a character beyond ASCII with a reason and an index. A text of more than
  16 MiB of octets is refused before it is read, and a `Parser` raises the limit to 128 MiB at
  most, or holds a text to a `MinLength`, a `MaxLength` or a `Length`.
