# Changelog

What each version of `github.com/ltr8-io/ltr8-bytes-go` changed. The versions are the project's,
the same in every port.

## Unreleased

- Added: the first implementation of RFC 4648's base encodings for Go
  (`Refs ltr8-io/ltr8-bytes#23`). The package `octets` reads and writes base64, base64url, base32
  and base16 as `[]byte` and `string`. It reads strictly, as section 3.3 requires, and refuses a
  space, a line break and a character beyond ASCII with a reason and an index. A text of more than
  16 MiB of octets is refused before it is read, and a `Parser` raises the limit to 128 MiB at
  most, or holds a text to a `MinLength`, a `MaxLength` or a `Length`.
