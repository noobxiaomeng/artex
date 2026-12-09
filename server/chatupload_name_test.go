package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// multipartUpload builds a POST /api/chat/upload request carrying one file whose
// reported filename is rawName.
func multipartUpload(t *testing.T, scope, id, rawName, body string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", rawName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope="+scope+"&id="+id, &buf)
	req.Header.Set("content-type", mw.FormDataContentType())
	return req
}

// A filename Windows cannot create must be skipped, not spin uniqueUploadPath
// forever: os.Stat on such a name returns "syntax is incorrect", never NotExist,
// and the loop would never terminate — leaving the handler goroutine (and the
// task's inflight count) stuck for the life of the process. The Windows rules are
// forced on so the guard also runs (and catches a regression) on Linux CI.
func TestChatUploadSkipsWindowsInvalidFilename(t *testing.T) {
	orig := uploadNameGOOS
	uploadNameGOOS = "windows"
	t.Cleanup(func() { uploadNameGOOS = orig })

	dataDir := t.TempDir()
	m := &Manager{dir: dataDir, tasks: map[string]*Task{"7": {ID: "7"}}}
	s := &Server{m: m, engine: NewEngine(m)}

	for _, bad := range []string{"a?b.txt", "a*b.txt", "a|b.txt", "a<b.txt", "a>b.txt", "a\tb.txt", "trailing.txt."} {
		req := multipartUpload(t, "session", "7", bad, "x")
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			rec := httptest.NewRecorder()
			s.chatUpload(rec, req)
			done <- rec
		}()
		select {
		case rec := <-done:
			if rec.Code != http.StatusOK {
				t.Fatalf("%q: status=%d body=%s, want 200 with the file skipped", bad, rec.Code, rec.Body.String())
			}
			var got struct {
				Attachments []chatAttachment `json:"attachments"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("%q: decode response: %v", bad, err)
			}
			if len(got.Attachments) != 0 {
				t.Fatalf("%q was saved as %+v", bad, got.Attachments)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%q: handler did not return — uniqueUploadPath is spinning on an invalid name", bad)
		}
	}

	// A valid name still lands, and its inflight operation is released.
	rec := httptest.NewRecorder()
	s.chatUpload(rec, multipartUpload(t, "task", "7", "report.txt", "hello"))
	if rec.Code != http.StatusOK {
		t.Fatalf("valid upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dataDir, "tasks", "7", "uploads", "report.txt")); err != nil {
		t.Fatalf("valid upload was not saved: %v", err)
	}
	if got := s.engine.inflightCount("7"); got != 0 {
		t.Fatalf("task inflight count leaked: %d", got)
	}
}

// uniqueUploadPath must surface the stat error itself rather than treat it as
// "this name is free" (on Windows an invalid name produces such an error, and
// returning the path anyway hands the caller something os.Create cannot open) or
// silently retry it until the candidate budget runs out. os.Stat is stubbed with
// the exact Windows failure so this guard runs on any platform, and the call runs
// on its own goroutine so a regression back to the unbounded loop fails instead of
// hanging.
func TestUniqueUploadPathHandlesInvalidName(t *testing.T) {
	dir := t.TempDir()
	const badName = "bad?name.txt"
	statErr := &os.PathError{Op: "stat", Path: filepath.Join(dir, badName), Err: errors.New("The filename, directory name, or volume label syntax is incorrect.")}

	orig := statPath
	statPath = func(string) (os.FileInfo, error) { return nil, statErr }
	t.Cleanup(func() { statPath = orig })

	type result struct {
		path string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		p, err := uniqueUploadPath(dir, badName)
		done <- result{p, err}
	}()
	select {
	case got := <-done:
		if got.err == nil {
			t.Fatalf("uniqueUploadPath returned %q for an uncreatable name", got.path)
		}
		if got.err.Error() != statErr.Error() {
			t.Fatalf("uniqueUploadPath returned %q instead of the stat error %q; the stat failure was "+
				"swallowed and retried over the whole candidate budget", got.err, statErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("uniqueUploadPath did not return — the candidate loop is unbounded and swallows stat errors")
	}
}

// The stat-error classification itself: only NotExist counts as "free".
func TestUploadPathFreeSurfacesNonNotExistErrors(t *testing.T) {
	dir := t.TempDir()
	exist := filepath.Join(dir, "there.txt")
	if err := os.WriteFile(exist, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if free, err := uploadPathFree(exist); err != nil || free {
		t.Fatalf("uploadPathFree(existing) = (%v, %v), want (false, nil)", free, err)
	}
	if free, err := uploadPathFree(filepath.Join(dir, "missing.txt")); err != nil || !free {
		t.Fatalf("uploadPathFree(missing) = (%v, %v), want (true, nil)", free, err)
	}

	orig := statPath
	statPath = func(string) (os.FileInfo, error) {
		return nil, &os.PathError{Op: "stat", Path: "x", Err: errors.New("syntax is incorrect")}
	}
	t.Cleanup(func() { statPath = orig })
	if free, err := uploadPathFree(filepath.Join(dir, "bad?name")); err == nil || free {
		t.Fatalf("uploadPathFree(invalid) = (%v, %v); a non-NotExist stat error must be surfaced", free, err)
	}
}

// The Windows-only character filter must not apply on Linux: "report?.txt" is a
// legal filename there and used to upload fine before the Windows guard landed.
func TestSafeUploadNameIsPlatformGated(t *testing.T) {
	for _, name := range []string{"report?.txt", "a|b.txt", "trailing.txt."} {
		if !safeUploadNameOn("linux", name) {
			t.Errorf("safeUploadNameOn(linux, %q) = false; a legal Linux name would be dropped silently", name)
		}
		if safeUploadNameOn("windows", name) {
			t.Errorf("safeUploadNameOn(windows, %q) = true; the name cannot be created there", name)
		}
	}
	// Path separators are refused everywhere.
	for _, name := range []string{"", ".", "..", "a/b", `a\b`} {
		if safeUploadNameOn("linux", name) {
			t.Errorf("safeUploadNameOn(linux, %q) = true, want false", name)
		}
	}
}

// The bounded candidate search still numbers duplicates the way it always did.
func TestUniqueUploadPathNumbersDuplicates(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := uniqueUploadPath(dir, "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got) != "a-1.txt" {
		t.Fatalf("got %s, want a-1.txt", got)
	}
}
