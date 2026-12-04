package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// 路线 1.1：CORS 只对同源与本机开发配对回头；别的来源读不到响应。
func TestCORSPolicy(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	for _, tc := range []struct {
		name, origin, host string
		allowed            bool
	}{
		{"同源", "http://127.0.0.1:8787", "127.0.0.1:8787", true},
		{"本机开发配对", "http://localhost:3000", "localhost:8787", true},
		{"局域网地址的同源", "http://192.168.1.5:8787", "192.168.1.5:8787", true},
		{"外部站点", "https://evil.test", "127.0.0.1:8787", false},
		{"本机名当后缀的外部站点", "http://127.0.0.1.evil.test:3000", "127.0.0.1:8787", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "http://"+tc.host+"/api/health", nil)
			r.Header.Set("Origin", tc.origin)
			w := httptest.NewRecorder()
			cors(ok).ServeHTTP(w, r)
			got := w.Header().Get("Access-Control-Allow-Origin")
			if (got != "") != tc.allowed || (got != "" && got != tc.origin) {
				t.Fatalf("Access-Control-Allow-Origin=%q，allowed=%v", got, tc.allowed)
			}
			if cred := w.Header().Get("Access-Control-Allow-Credentials") == "true"; cred != tc.allowed {
				t.Fatalf("credentials=%v，应为 %v", cred, tc.allowed)
			}
		})
	}
	t.Run("没有 Origin 时不带 CORS 头", func(t *testing.T) {
		r := httptest.NewRequest("GET", "http://127.0.0.1:8787/api/health", nil)
		w := httptest.NewRecorder()
		cors(ok).ServeHTTP(w, r)
		if w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("不应回 Access-Control-Allow-Origin: %v", w.Header())
		}
	})
	t.Run("外部站点的预检拿不到许可", func(t *testing.T) {
		r := httptest.NewRequest("OPTIONS", "http://127.0.0.1:8787/api/tasks", nil)
		r.Header.Set("Origin", "https://evil.test")
		w := httptest.NewRecorder()
		cors(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("预检不该进到处理器") })).ServeHTTP(w, r)
		if w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("预检：%d %v", w.Code, w.Header())
		}
	})
}

var securityHeadersWant = map[string]string{
	"X-Content-Type-Options":  "nosniff",
	"X-Frame-Options":         "SAMEORIGIN",
	"Content-Security-Policy": "frame-ancestors 'self'",
	"Referrer-Policy":         "same-origin",
	"Permissions-Policy":      "camera=(), microphone=(), geolocation=()",
}

func TestSecurityHeaders(t *testing.T) {
	t.Run("中间件", func(t *testing.T) {
		h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/health", nil))
		for k, v := range securityHeadersWant {
			if got := w.Header().Get(k); got != v {
				t.Errorf("%s=%q，应为 %q", k, got, v)
			}
		}
	})
	t.Run("挂在最外层", func(t *testing.T) {
		m := newTestManager(t, t.TempDir())
		s := &Server{m: m}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/api/health", nil))
		for k, v := range securityHeadersWant {
			if got := w.Header().Get(k); got != v {
				t.Errorf("%s=%q，应为 %q", k, got, v)
			}
		}
	})
}
