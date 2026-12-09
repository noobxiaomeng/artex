package report

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// TestFindingFilenameLongChineseStaysValidUTF8 pins the rune-safe truncation:
// a long Chinese title used to be cut at byte 120, which lands in the middle of
// a multi-byte rune and produces an invalid-UTF-8 filename — the zip entry then
// lacks the 0x800 flag and unpackers show CP437 mojibake, and the
// Content-Disposition header carries broken bytes too.
func TestFindingFilenameLongChineseStaysValidUTF8(t *testing.T) {
	long := strings.Repeat("注入测试", 40) // 160 runes, 480 bytes
	f := &db.DBFinding{ID: 123, Name: long, Severity: "critical"}
	name := FindingFilename(f)
	if !utf8.ValidString(name) {
		t.Fatalf("filename is not valid UTF-8: %q", name)
	}
	if len(name) > 120+len(".md") {
		t.Fatalf("filename too long: %d bytes", len(name))
	}
	// The ID suffix must survive truncation so distinct findings never collide.
	// (The unsafe-char scrub turns the `#` marker into `_`, so the tail is `_123.md`.)
	if !strings.HasSuffix(name, "123.md") {
		t.Fatalf("ID suffix lost: %q", name)
	}
}

// TestFindingFilenameDistinctIDsDistinctNames pins that two long-titled findings
// differing only by ID get different filenames (the zip writer dedupes on this).
func TestFindingFilenameDistinctIDsDistinctNames(t *testing.T) {
	long := strings.Repeat("跨站脚本", 40)
	a := FindingFilename(&db.DBFinding{ID: 1, Name: long, Severity: "high"})
	b := FindingFilename(&db.DBFinding{ID: 2, Name: long, Severity: "high"})
	if a == b {
		t.Fatalf("distinct IDs produced the same filename: %q", a)
	}
	if !utf8.ValidString(a) || !utf8.ValidString(b) {
		t.Fatalf("invalid UTF-8: %q / %q", a, b)
	}
}

// TestFindingFilenameCaseSuffix pins the export-case branch keeps its
// case_<id>_ prefix (identity is at the front) when the title is long, and the
// result is valid UTF-8 within the byte budget.
func TestFindingFilenameCaseSuffix(t *testing.T) {
	long := strings.Repeat("越权访问", 40)
	f := &db.DBFinding{ID: 9, ExportCaseID: 77, Name: long, Severity: "medium"}
	name := FindingFilename(f)
	if !utf8.ValidString(name) {
		t.Fatalf("case filename is not valid UTF-8: %q", name)
	}
	if !strings.HasPrefix(name, "case_77_medium_") {
		t.Fatalf("case prefix lost: %q", name)
	}
	if len(name) > 120+len(".md") {
		t.Fatalf("case filename too long: %d bytes", len(name))
	}
}

// TestFindingFilenameShortUnchanged guards the common path: a short title keeps
// its full shape (the unsafe-char scrub turns the `#` of the ID marker into `_`).
func TestFindingFilenameShortUnchanged(t *testing.T) {
	f := &db.DBFinding{ID: 5, Name: "SQL注入", Severity: "critical"}
	if got := FindingFilename(f); got != "critical_SQL注入__5.md" {
		t.Fatalf("short filename changed: %q", got)
	}
}
