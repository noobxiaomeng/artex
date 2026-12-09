package server

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// ProxyAddr hands out the real proxy — credentials included — because agents
// have to authenticate with it. Every place that DISPLAYS that value therefore
// has to mask it. The traffic page is one; the other two are the browser MCP's
// args (persisted and returned by GET /api/mcp, rendered verbatim by the MCP
// page) and the "browser MCP 已挂捕获代理" log line.
//
// The trigger is the degraded state: the local forwarder could not be
// constructed (127.0.0.1:0 listen failure), capture is off, and the global proxy
// carries a username and password.
func TestBrowserMCPProxyNeverLeaksCredentials(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	m.mu.Lock()
	m.trafficOn = false
	m.globalProxy = "http://user:s3cret@192.0.2.10:8080"
	m.mu.Unlock()
	// The degraded state this guards: no local forwarder, so ProxyAddr returns the
	// global proxy itself.
	fp := m.forwardProxy
	m.forwardProxy = nil
	t.Cleanup(func() { m.forwardProxy = fp })

	var logged bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logged)
	m.syncBrowserMCPProxy()
	log.SetOutput(prev)

	if strings.Contains(logged.String(), "s3cret") {
		t.Fatalf("the browser-MCP sync logged the proxy password: %s", logged.String())
	}

	// The persisted args must still carry the real proxy: the browser has to
	// authenticate through it. Only the display layer masks.
	servers, err := m.pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	stored := ""
	for _, srv := range servers {
		if srv.Name == browserMCPName {
			stored = strings.Join(decodeStrSlice(srv.Args), " ")
		}
	}
	if !strings.Contains(stored, "user:s3cret@192.0.2.10:8080") {
		t.Fatalf("the browser MCP's persisted args lost the credentialled proxy: %q", stored)
	}

	// GET /api/mcp must not hand the password to the frontend.
	s := &Server{m: m}
	rec := httptest.NewRecorder()
	s.pgListMCP(rec, httptest.NewRequest(http.MethodGet, "/api/mcp", nil))
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "s3cret") {
		t.Fatalf("GET /api/mcp leaked the proxy password: %s", rec.Body.String())
	}
	var payload struct {
		Servers []struct {
			Name string   `json:"name"`
			Args []string `json:"args"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	var shown string
	for _, srv := range payload.Servers {
		if srv.Name == browserMCPName {
			shown = strings.Join(srv.Args, " ")
		}
	}
	if !strings.Contains(shown, "://***@192.0.2.10:8080") {
		t.Fatalf("the browser MCP's args are not masked in the API response: %q", shown)
	}
}

// The MCP page round-trips the args it was shown. A masked proxy value must not
// be persisted as if "***" were the password: saving the form has to restore the
// real userinfo, or the browser stops authenticating until the next sync.
func TestSavingTheMaskedMCPArgsRestoresTheRealProxy(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	m.mu.Lock()
	m.trafficOn = false
	m.globalProxy = "http://user:s3cret@192.0.2.10:8080"
	m.mu.Unlock()
	fp := m.forwardProxy
	m.forwardProxy = nil
	t.Cleanup(func() { m.forwardProxy = fp })

	s := &Server{m: m}
	// Put the real proxy into the stored row first (this is what the sync does on
	// the capture toggle), then round-trip what the page would show and submit.
	m.syncBrowserMCPProxy()

	// What the page receives from GET /api/mcp...
	listRec := httptest.NewRecorder()
	s.pgListMCP(listRec, httptest.NewRequest(http.MethodGet, "/api/mcp", nil))
	var listed struct {
		Servers []db.MCPServer `json:"servers"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	var browser *db.MCPServer
	for i := range listed.Servers {
		if listed.Servers[i].Name == browserMCPName {
			browser = &listed.Servers[i]
		}
	}
	if browser == nil {
		t.Fatal("the seeded browser MCP is missing from GET /api/mcp")
	}
	// ...and what it posts back: args joined into one string and split on
	// whitespace (page.tsx:116 / :166-167), exactly as the form does.
	shown := strings.Join(decodeStrSlice(browser.Args), " ")
	browser.Args = encodeJSON(strings.Fields(shown))
	body, err := json.Marshal(browser)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.pgSaveMCP(rec, httptest.NewRequest(http.MethodPost, "/api/mcp", bytes.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("save status=%d body=%s", rec.Code, rec.Body.String())
	}
	after, err := m.pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, srv := range after {
		if srv.Name != browserMCPName {
			continue
		}
		found = true
		if got := strings.Join(decodeStrSlice(srv.Args), " "); !strings.Contains(got, "user:s3cret@192.0.2.10:8080") {
			t.Fatalf("saving the masked form persisted the placeholder instead of the real proxy: %q", got)
		}
	}
	if !found {
		t.Fatal("the browser MCP disappeared after saving the form")
	}
}
