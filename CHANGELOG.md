# Changelog

What each version of `ltr8.io/bytes` changed. Its `MAJOR.MINOR` is the project's, the same in every
port; its patch is this port's own.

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
