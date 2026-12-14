package octets_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// files lists the files that the repository holds and a build makes: not git's, and not the suite
// that is fetched.
func files(t *testing.T) (paths []string) {
	t.Helper()
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && (path == ".git" || path == ".references") {
			return fs.SkipDir
		}
		if entry.Type().IsRegular() && !strings.HasSuffix(path, ".DS_Store") {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

// No file holds a control character but the line feed and, in a source or a Makefile, the tab; nor
// a byte order mark, a next line, a line separator or a paragraph separator: an escape shows one.
func TestNoLiteralControlCharacters(t *testing.T) {
	for _, path := range files(t) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !utf8.Valid(raw) {
			t.Errorf("%s is no UTF-8", path)
			continue
		}
		for i, r := range string(raw) {
			switch {
			case r == '\n', r == '\t' && (strings.HasSuffix(path, ".go") || strings.HasSuffix(path, ".md")):
			case r < 0x20, 0x7f <= r && r <= 0x9f, r == 0xfeff, r == 0x2028, r == 0x2029:
				t.Errorf("%s: %U at byte %d", path, r, i)
			}
		}
	}
}

// Prose wraps at 100 columns, tables and addresses apart, and so does a comment of Go or of a
// script, where nothing else wraps it. A tab counts four.
func TestLinesAreWithin100Columns(t *testing.T) {
	for _, path := range files(t) {
		prose := strings.HasSuffix(path, ".md") || strings.HasSuffix(path, ".yml") ||
			filepath.Base(path) == "NOTICE"
		source := strings.HasSuffix(path, ".go") || strings.HasSuffix(path, ".sh")
		if !prose && !source {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for n, line := range strings.Split(string(raw), "\n") {
			width := utf8.RuneCountInString(strings.ReplaceAll(line, "\t", "    "))
			trimmed := strings.TrimSpace(line)
			switch {
			case width <= 100, strings.HasPrefix(trimmed, "|"), strings.Contains(line, "http"):
			case source && !strings.HasPrefix(trimmed, "//") && !strings.HasPrefix(trimmed, "#"):
			default:
				t.Errorf("%s:%d is %d columns", path, n+1, width)
			}
		}
	}
}
