package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

// staticTestFS 是一份缩小的前端导出目录：带内容哈希的脚本（外加 gzip / brotli 两种预压缩变体，
// 内容是哨兵串，不需要真能解压）、页面 HTML、RSC 载荷、图片。
func staticTestFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":                    {Data: []byte("<html>shell</html>")},
		"login/index.html":              {Data: []byte("<html>login</html>")},
		"login/index.txt":               {Data: []byte("0:{\"a\":1}")},
		"logo.png":                      {Data: []byte("\x89PNG fake")},
		"_next/static/chunks/app.js":    {Data: []byte("console.log(1)")},
		"_next/static/chunks/app.js.gz": {Data: []byte("GZ-SENTINEL")},
		"_next/static/chunks/app.js.br": {Data: []byte("BR-SENTINEL")},
	}
}

func staticRequest(t *testing.T, method, target string, setup func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	site := newStaticSite(staticTestFS())
	req := httptest.NewRequest(method, target, nil)
	if setup != nil {
		setup(req)
	}
	rec := httptest.NewRecorder()
	site.serve(rec, req)
	return rec
}

func TestStaticSiteHashedAssetsAreImmutable(t *testing.T) {
	rec := staticRequest(t, http.MethodGet, "/_next/static/chunks/app.js", nil)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got, want := rec.Header().Get("Cache-Control"), "public, max-age=31536000, immutable"; got != want {
		t.Errorf("Cache-Control = %q, want %q", got, want)
	}
	if got, want := rec.Header().Get("Content-Type"), "text/javascript; charset=utf-8"; got != want {
		t.Errorf("Content-Type = %q, want %q", got, want)
	}
	if got := rec.Header().Get("ETag"); got == "" {
		t.Error("ETag is empty, want a validator")
	}
	if got, want := rec.Body.String(), "console.log(1)"; got != want {
		t.Errorf("body = %q, want %q", got, want)
	}
}

func TestStaticSiteHTMLRevalidatesWithETag(t *testing.T) {
	first := staticRequest(t, http.MethodGet, "/", nil)

	if first.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", first.Code)
	}
	if got, want := first.Header().Get("Cache-Control"), "no-cache"; got != want {
		t.Errorf("Cache-Control = %q, want %q", got, want)
	}
	etag := first.Header().Get("ETag")
	if len(etag) < 2 || etag[0] != '"' || etag[len(etag)-1] != '"' {
		t.Fatalf("ETag = %q, want a quoted strong validator", etag)
	}

	second := staticRequest(t, http.MethodGet, "/", func(r *http.Request) {
		r.Header.Set("If-None-Match", etag)
	})
	if second.Code != http.StatusNotModified {
		t.Fatalf("status with matching If-None-Match = %d, want 304", second.Code)
	}
	if second.Body.Len() != 0 {
		t.Errorf("304 carries a body of %d bytes", second.Body.Len())
	}
	if got, want := second.Header().Get("ETag"), etag; got != want {
		t.Errorf("304 ETag = %q, want %q", got, want)
	}
	if got, want := second.Header().Get("Cache-Control"), "no-cache"; got != want {
		t.Errorf("304 Cache-Control = %q, want %q", got, want)
	}

	changed := staticRequest(t, http.MethodGet, "/", func(r *http.Request) {
		r.Header.Set("If-None-Match", `"stale"`)
	})
	if changed.Code != http.StatusOK {
		t.Errorf("status with stale If-None-Match = %d, want 200", changed.Code)
	}
}

func TestStaticSiteResolvesExportedRoutes(t *testing.T) {
	for _, target := range []string{"/login", "/login/"} {
		rec := staticRequest(t, http.MethodGet, target, nil)
		if got, want := rec.Body.String(), "<html>login</html>"; got != want {
			t.Errorf("GET %s body = %q, want %q", target, got, want)
		}
	}

	rec := staticRequest(t, http.MethodGet, "/no/such/route", nil)
	if got, want := rec.Body.String(), "<html>shell</html>"; got != want {
		t.Errorf("unknown route body = %q, want the SPA shell %q", got, want)
	}
	if got, want := rec.Header().Get("Cache-Control"), "no-cache"; got != want {
		t.Errorf("unknown route Cache-Control = %q, want %q", got, want)
	}
}

func TestStaticSiteServesPrecompressedVariant(t *testing.T) {
	cases := []struct {
		name     string
		accept   string
		encoding string
		body     string
	}{
		{name: "browser", accept: "gzip, deflate, br, zstd", encoding: "br", body: "BR-SENTINEL"},
		{name: "gzip only", accept: "gzip", encoding: "gzip", body: "GZ-SENTINEL"},
		{name: "br refused", accept: "br;q=0, gzip;q=1.0", encoding: "gzip", body: "GZ-SENTINEL"},
		{name: "no header", accept: "", encoding: "", body: "console.log(1)"},
		{name: "unknown codings", accept: "zstd", encoding: "", body: "console.log(1)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := staticRequest(t, http.MethodGet, "/_next/static/chunks/app.js", func(r *http.Request) {
				if tc.accept != "" {
					r.Header.Set("Accept-Encoding", tc.accept)
				}
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if got := rec.Header().Get("Content-Encoding"); got != tc.encoding {
				t.Errorf("Content-Encoding = %q, want %q", got, tc.encoding)
			}
			if got, want := rec.Header().Get("Content-Type"), "text/javascript; charset=utf-8"; got != want {
				t.Errorf("Content-Type = %q, want %q", got, want)
			}
			if got, want := rec.Header().Get("Vary"), "Accept-Encoding"; got != want {
				t.Errorf("Vary = %q, want %q", got, want)
			}
			if got := rec.Body.String(); got != tc.body {
				t.Errorf("body = %q, want %q", got, tc.body)
			}
		})
	}
}

func TestStaticSiteETagIsPerEncoding(t *testing.T) {
	// 同一个站点实例先后发两种编码：校验值按「文件 + 编码」各算各的，不能串用。
	site := newStaticSite(staticTestFS())
	etagFor := func(accept string) string {
		req := httptest.NewRequest(http.MethodGet, "/_next/static/chunks/app.js", nil)
		req.Header.Set("Accept-Encoding", accept)
		rec := httptest.NewRecorder()
		site.serve(rec, req)
		return rec.Header().Get("ETag")
	}
	identity := etagFor("")
	brotli := etagFor("br")
	if identity == "" || brotli == "" {
		t.Fatalf("ETags missing: identity=%q brotli=%q", identity, brotli)
	}
	if identity == brotli {
		t.Errorf("ETag of the identity body and of the brotli body are both %q, want different validators", identity)
	}

	rec := staticRequest(t, http.MethodGet, "/_next/static/chunks/app.js", func(r *http.Request) {
		r.Header.Set("Accept-Encoding", "br")
		r.Header.Set("If-None-Match", brotli)
	})
	if rec.Code != http.StatusNotModified {
		t.Errorf("status with the brotli validator = %d, want 304", rec.Code)
	}
}

func TestStaticSiteHeadHasHeadersWithoutBody(t *testing.T) {
	rec := staticRequest(t, http.MethodHead, "/_next/static/chunks/app.js", nil)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("HEAD carries a body of %d bytes", rec.Body.Len())
	}
	if got, want := rec.Header().Get("Cache-Control"), "public, max-age=31536000, immutable"; got != want {
		t.Errorf("Cache-Control = %q, want %q", got, want)
	}
}

func TestStaticSiteDoesNotServeVariantFiles(t *testing.T) {
	for _, target := range []string{"/_next/static/chunks/app.js.br", "/_next/static/chunks/app.js.gz"} {
		rec := staticRequest(t, http.MethodGet, target, nil)
		if got, want := rec.Body.String(), "<html>shell</html>"; got != want {
			t.Errorf("GET %s body = %q, want the SPA fallback %q", target, got, want)
		}
	}
}

func TestStaticSiteServesNestedSegmentPayloadForDottedRequest(t *testing.T) {
	// 静态导出把各段的路由数据按目录存放（__next.<布局键>/function/tasks.txt），客户端路由请求的却是点号写法
	// （__next.<布局键>.function.tasks.txt）。取不到时以前回退成首页 HTML，页面内导航于是每次都退化成整页重载。
	fsys := staticTestFS()
	fsys["function/tasks/__next.!KG1haW4p/function/tasks.txt"] = &fstest.MapFile{Data: []byte("tasks-segment")}
	fsys["function/tasks/__next.!KG1haW4p/function/tasks/__PAGE__.txt"] = &fstest.MapFile{Data: []byte("page-segment")}
	fsys["function/tasks/__next._tree.txt"] = &fstest.MapFile{Data: []byte("tree")}
	site := newStaticSite(fsys)
	get := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		site.serve(rec, req)
		return rec
	}

	cases := map[string]string{
		"/function/tasks/__next.!KG1haW4p.function.tasks.txt":          "tasks-segment",
		"/function/tasks/__next.!KG1haW4p.function.tasks.__PAGE__.txt": "page-segment",
		"/function/tasks/__next._tree.txt":                             "tree",
	}
	for target, want := range cases {
		rec := get(target)
		if rec.Code != http.StatusOK || rec.Body.String() != want {
			t.Errorf("GET %s = %d %q, want 200 %q", target, rec.Code, rec.Body.String(), want)
		}
	}

	missing := get("/function/tasks/__next.!KG1haW4p.function.nope.txt")
	if got, want := missing.Body.String(), "<html>shell</html>"; got != want {
		t.Errorf("a dotted request with no matching nested file = %q, want the SPA fallback %q", got, want)
	}
}

func TestStaticSiteNonHashedFilesCacheBriefly(t *testing.T) {
	rec := staticRequest(t, http.MethodGet, "/logo.png", nil)

	if got, want := rec.Header().Get("Cache-Control"), "public, max-age=86400"; got != want {
		t.Errorf("Cache-Control = %q, want %q", got, want)
	}
	if got, want := rec.Header().Get("Content-Type"), "image/png"; got != want {
		t.Errorf("Content-Type = %q, want %q", got, want)
	}

	rec = staticRequest(t, http.MethodGet, "/login/index.txt", nil)
	if got, want := rec.Header().Get("Cache-Control"), "no-cache"; got != want {
		t.Errorf("RSC payload Cache-Control = %q, want %q", got, want)
	}
	if got, want := rec.Header().Get("Content-Type"), "text/plain; charset=utf-8"; got != want {
		t.Errorf("RSC payload Content-Type = %q, want %q", got, want)
	}
}
