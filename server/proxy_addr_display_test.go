package server

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

// ProxyAddr is the address agents actually dial: it becomes HTTP_PROXY in their
// bash env, WebFetch's transport proxy and the browser's --proxy-server. Masking
// it there turns a working credentialled proxy into an unusable one
// ("://***@" is not a valid userinfo), so authentication fails and target
// traffic goes nowhere. Masking belongs only where the value is displayed.
//
// The trigger is the degraded state where the local forwarder could not be
// constructed (127.0.0.1:0 listen failure): forwardProxy is nil and the global
// proxy is handed out directly.
func TestProxyAddrReturnsTheRealProxyWhenTheForwarderIsMissing(t *testing.T) {
	m := &Manager{}
	m.mu.Lock()
	m.globalProxy = "http://user:s3cret@192.0.2.10:8080"
	m.mu.Unlock()
	// forwardProxy is nil: the degraded state this guards.
	if m.forwardProxy != nil {
		t.Fatal("fixture no longer exercises the nil-forwarder path")
	}
	got := m.ProxyAddr()
	if got != "http://user:s3cret@192.0.2.10:8080" {
		t.Fatalf("ProxyAddr()=%q — agents need the real address with credentials; a masked value "+
			"fails proxy authentication", got)
	}
}

// With no proxy configured there is nothing to hand out.
func TestProxyAddrIsEmptyWithoutAProxy(t *testing.T) {
	if got := (&Manager{}).ProxyAddr(); got != "" {
		t.Fatalf("ProxyAddr()=%q, want empty for a direct-egress deployment", got)
	}
}

// Since ProxyAddr now carries credentials, every response that serializes it has
// to mask it. The traffic page is the one that used to print it verbatim.
func TestTrafficPageMasksTheAgentProxy(t *testing.T) {
	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	// The degraded shape: no local forwarder, capture off, a credentialled global
	// proxy — so ProxyAddr hands the global proxy out as-is.
	m := &Manager{traffic: tr}
	m.mu.Lock()
	m.trafficOn = false
	m.globalProxy = "http://user:s3cret@192.0.2.10:8080"
	m.mu.Unlock()
	if m.forwardProxy != nil {
		t.Fatal("fixture must not have a forward proxy")
	}

	s := &Server{m: m}
	rec := httptest.NewRecorder()
	s.getTraffic(rec, httptest.NewRequest("GET", "/api/traffic", nil))
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "s3cret") {
		t.Fatalf("the traffic response leaked the proxy password: %s", rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if proxy, _ := payload["proxy"].(string); proxy != "http://***@192.0.2.10:8080" {
		t.Fatalf("proxy=%q, want the masked address", proxy)
	}
}
