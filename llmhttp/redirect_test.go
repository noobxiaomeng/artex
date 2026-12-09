package llmhttp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An LLM endpoint that answers 3xx to another host must not be followed: Go's
// default policy strips Authorization/Cookie but not custom headers such as
// x-api-key, so the credential would travel to the redirect target (and a
// 307/308 would replay the request body there too).
func TestNewClientRefusesCrossHostRedirect(t *testing.T) {
	var leaked string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("x-api-key")
		w.Write([]byte("target"))
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/messages", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	client, err := newClient("", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, redirector.URL+"/v1/messages", strings.NewReader(`{"a":1}`))
	req.Header.Set("x-api-key", "secret-key")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("cross-host redirect should be returned, not followed: %v", err)
	}
	defer resp.Body.Close()
	if leaked != "" {
		t.Fatalf("x-api-key reached the redirect target: %q", leaked)
	}
	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("status = %d, want the 307 surfaced to the caller", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(body), "target") {
		t.Fatalf("redirect target body was returned: %q", body)
	}
}

// Same-host redirects (path normalisation, http→https) still work.
func TestNewClientFollowsSameHostRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/old", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/new", http.StatusFound)
	})
	mux.HandleFunc("/new", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := newClient("", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get(srv.URL + "/old")
	if err != nil {
		t.Fatalf("same-host redirect failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("status=%d body=%q, want 200 ok", resp.StatusCode, body)
	}
}
