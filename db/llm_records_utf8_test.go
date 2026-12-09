package db

import (
	"testing"
	"unicode/utf8"

	"github.com/google/uuid"
)

// TestInsertLLMRecordSurvivesInvalidUTF8 pins the last line of defence on the
// llm_records write path. PostgreSQL's UTF8 encoding rejects an invalid byte
// sequence (SQLSTATE 22021) and NUL (U+0000) in a text column; the captured
// wire bodies are raw provider bytes, so a truncated multi-byte character or a
// binary error page would make the whole INSERT fail and the record — the one
// the capture exists to keep — silently disappear. Every other text sink in
// this package goes through utf8Clean for exactly that reason.
func TestInsertLLMRecordSurvivesInvalidUTF8(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("ensure table: %v", err)
	}

	session := "llmrec-utf8-" + uuid.NewString()
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM llm_records WHERE session_id=$1`, session); err != nil {
			t.Logf("cleanup: %v", err)
		}
	})

	// Truncated 3-byte rune (first two bytes of "注"), a bare continuation byte,
	// and a NUL: the shapes a byte cap or a binary upstream body produces.
	bad := "head\xe6\xb3" + "mid\x80\x80" + "nul\x00tail"
	err = d.InsertLLMRecord(&LLMRecord{
		SessionID: session, Status: "error",
		Error:        bad,
		RequestBody:  bad,
		ResponseBody: bad,
		RawRequest:   bad,
		RawResponse:  bad,
	})
	if err != nil {
		t.Fatalf("InsertLLMRecord rejected invalid UTF-8 instead of cleaning it: %v", err)
	}

	var rawResponse, errMsg string
	if err := d.QueryRow(`SELECT raw_response, error FROM llm_records WHERE session_id=$1`, session).
		Scan(&rawResponse, &errMsg); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !utf8.ValidString(rawResponse) || !utf8.ValidString(errMsg) {
		t.Fatalf("stored text is not valid UTF-8: %q / %q", rawResponse, errMsg)
	}
}
