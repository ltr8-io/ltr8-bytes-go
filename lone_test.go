package octets_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"

	octets "ltr8.io/bytes"
)

// The cases of a lone surrogate, which the shared reader of hubsuite/ skips by the declaration
// lone_surrogates, since a Go string holds none: their number at the pin.
const loneCases = 64

// A case of the hub's suite as this test reads it: the cases of a lone surrogate alone, whose input
// is an array of code points.
type loneCase struct {
	ID      string          `json:"id"`
	Format  string          `json:"format"`
	Options map[string]any  `json:"options"`
	Input   json.RawMessage `json:"input"`
	Refused map[string]any  `json:"refused"`
}

// loneSuite is the directory of the fetched suite's cases, or the one LTR8_HUB_BYTES names.
func loneSuite(t *testing.T) string {
	t.Helper()
	hub := os.Getenv("LTR8_HUB_BYTES")
	if hub == "" {
		hub = filepath.Join(".references", "hubs", "ltr8-bytes")
	}
	dir := filepath.Join(hub, "conformance", "cases")
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("the hub's suite is not fetched: %v; run scripts/fetch-references.sh", err)
	}
	return dir
}

// The cases of a lone surrogate are asked of this port with U+FFFD in place of each surrogate. Its
// three bytes are what a surrogate's would be, one character by the count of a length, and none of
// any alphabet, so each case's answer is the same: the reason and the index, as bytes of the text
// with U+FFFD in it, or the constraint and its count.
func TestWhatLooksLikeALoneSurrogate(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(loneSuite(t), "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	encodings := map[string]octets.Encoding{
		"base64": octets.Base64, "base64url": octets.Base64URL, "base32": octets.Base32, "base16": octets.Base16,
	}
	constraints := map[string]octets.Constraint{"min_length": octets.ConstraintMinLength,
		"max_length": octets.ConstraintMaxLength, "length": octets.ConstraintLength}
	asked := 0
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var family struct{ Cases []loneCase }
		if err := json.Unmarshal(raw, &family); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, c := range family.Cases {
			var points []rune
			if json.Unmarshal(c.Input, &points) != nil {
				continue // A string, which holds no lone surrogate.
			}
			asked++
			for i, r := range points {
				if 0xd800 <= r && r <= 0xdfff {
					points[i] = '\uFFFD'
				}
			}
			o := octets.Options{Encoding: encodings[c.Format]}
			for name, field := range map[string]**int64{"min_length": &o.MinLength, "max_length": &o.MaxLength,
				"length": &o.Length} {
				if n, ok := c.Options[name].(float64); ok {
					*field = new(int64(n))
				}
			}
			o.AllowMissingPadding = c.Options["allow_missing_padding"] == true
			f, err := octets.NewFormat(o)
			if err != nil || c.Refused == nil {
				t.Errorf("%s: the options make no format (%v), or the case is not refused", c.ID, err)
				continue
			}
			text := string(points)
			for form, got := range map[string]error{
				"Parse":      errorOf(f.Parse(text)),
				"ParseRange": errorOf(f.ParseRange(text, 0, len(text))),
				"ParseBytes": errorOf(f.ParseBytes([]byte(text), 0, len(text))),
			} {
				var syntax *octets.SyntaxError
				var constraint *octets.ConstraintError
				switch {
				case c.Refused["reason"] != nil:
					index := -1
					if at, ok := c.Refused["index"].(float64); ok {
						index = len(string(points[:int(at)]))
					}
					if !errors.As(got, &syntax) || string(syntax.Reason) != c.Refused["reason"] || syntax.Index != index {
						t.Errorf("%s: %s refuses with %v, want %v at byte %d", c.ID, form, got, c.Refused["reason"], index)
					}
				default:
					name, _ := c.Refused["constraint"].(string)
					count, _ := c.Refused["count"].(float64)
					if !errors.As(got, &constraint) || constraint.Constraint != constraints[name] ||
						constraint.Count != int64(count) {
						t.Errorf("%s: %s refuses with %v, want %s with a count of %v", c.ID, form, got, name, count)
					}
				}
			}
			if f.Valid(text) || f.ValidBytes([]byte(text), 0, len(text)) {
				t.Errorf("%s: Valid takes what Parse refuses", c.ID)
			}
		}
	}
	if asked != loneCases {
		t.Errorf("%d cases of a lone surrogate, want %d", asked, loneCases)
	}
}
