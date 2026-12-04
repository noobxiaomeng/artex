package server

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
)

// 前端导出目录里的文件分三类缓存策略：
//   - _next/static/ 下的文件名带内容哈希，内容变了文件名就变，可以让浏览器一直缓存；
//   - HTML 与 RSC 载荷（.txt）内容会随版本变，每次都要回来校验，靠 ETag 换 304；
//   - 其余固定路径的静态文件（图标、logo）短期缓存。
//
// 外网链路慢的时候，这三类头决定了一次访问到底要不要重新下载。
const (
	staticImmutableCacheControl  = "public, max-age=31536000, immutable"
	staticRevalidateCacheControl = "no-cache"
	staticBriefCacheControl      = "public, max-age=86400"
)

// staticContentTypes 固定常用类型，不去问运行机器：Windows 上 mime 包会读注册表，结果随机器而异。
var staticContentTypes = map[string]string{
	".html":        "text/html; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".json":        "application/json; charset=utf-8",
	".txt":         "text/plain; charset=utf-8",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".ico":         "image/x-icon",
	".woff":        "font/woff",
	".woff2":       "font/woff2",
	".webmanifest": "application/manifest+json",
	".xml":         "application/xml; charset=utf-8",
}

// staticVariants 是预压缩变体，按优先级排列。它们由 web/scripts/precompress.mjs 在构建后生成
// （<文件名>.br / <文件名>.gz，与原文件放在一起）：客户端声明接受、且变体存在才发变体，否则发原文件。
var staticVariants = []struct {
	encoding string
	suffix   string
}{
	{encoding: "br", suffix: ".br"},
	{encoding: "gzip", suffix: ".gz"},
}

// staticSite 提供一份 Next 静态导出目录。
type staticSite struct {
	fsys  fs.FS
	etags sync.Map // "<文件名>\x00<编码>" -> ETag
}

func newStaticSite(fsys fs.FS) *staticSite {
	return &staticSite{fsys: fsys}
}

// staticBody 是最终发出去的那份字节：原文件，或选中的预压缩变体。
type staticBody struct {
	data []byte
	// encoding 是 Content-Encoding 的值，原文件为空。
	encoding string
	// negotiated 表示这个文件至少有一种预压缩变体，响应要带 Vary: Accept-Encoding。
	negotiated bool
}

// serve 按静态导出的布局解析请求：精确文件 → <路径>/index.html（trailingSlash 导出）→ <路径>.html
// → 都没有就回 SPA 壳 index.html，交给客户端路由。
func (s *staticSite) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if p == "" {
		p = "index.html"
	}
	candidates := []string{p}
	if nested := rscNestedPath(p); nested != "" {
		candidates = append(candidates, nested)
	}
	candidates = append(candidates, p+"/index.html", p+".html")
	for _, candidate := range candidates {
		if s.serveFile(w, r, candidate) {
			return
		}
	}
	s.serveFile(w, r, "index.html")
}

// rscNestedPath 把客户端路由请求路由数据时的「点号」写法映射到静态导出实际落盘的「分目录」写法：
// __next.<布局键>.function.tasks.__PAGE__.txt → __next.<布局键>/function/tasks/__PAGE__.txt。
// 不这么映射的话这类请求会落到 SPA 兜底、拿回一份首页 HTML，页面内导航于是每次都退化成整页重载（预取也全部白做）。
// 只对「__next. 之后至少还有一个点号」的名字生效；同名的点号文件如果真的存在，由调用方先按精确文件取到。
// 不适用时返回空串。
func rscNestedPath(name string) string {
	dir, file := path.Split(name)
	base, ok := strings.CutSuffix(file, ".txt")
	if !ok {
		return ""
	}
	rest, ok := strings.CutPrefix(base, "__next.")
	if !ok {
		return ""
	}
	key, segments, ok := strings.Cut(rest, ".")
	if !ok || segments == "" {
		return ""
	}
	return dir + "__next." + key + "/" + strings.ReplaceAll(segments, ".", "/") + ".txt"
}

// serveFile 发 name；它不是普通文件时什么都不写并返回 false，让调用方试下一个候选。
func (s *staticSite) serveFile(w http.ResponseWriter, r *http.Request, name string) bool {
	// 预压缩变体只经内容协商发放，不让客户端按文件名直接取到。
	if strings.HasSuffix(name, ".br") || strings.HasSuffix(name, ".gz") {
		return false
	}
	info, err := fs.Stat(s.fsys, name)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	body := s.readBody(name, r.Header.Get("Accept-Encoding"))
	if body.data == nil {
		return false
	}
	etag := s.etagFor(name, body)

	w.Header().Set("Content-Type", staticContentType(name, body.data))
	w.Header().Set("Cache-Control", staticCacheControl(name))
	w.Header().Set("ETag", etag)
	if body.encoding != "" {
		w.Header().Set("Content-Encoding", body.encoding)
	}
	if body.negotiated {
		w.Header().Set("Vary", "Accept-Encoding")
	}
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return true
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body.data)))
	if r.Method == http.MethodHead {
		return true
	}
	_, _ = w.Write(body.data)
	return true
}

// readBody 按客户端的 Accept-Encoding 挑变体；一个都不合适就读原文件。
func (s *staticSite) readBody(name, accept string) staticBody {
	accepts := parseAcceptEncoding(accept)
	for _, variant := range staticVariants {
		if !accepts[variant.encoding] {
			continue
		}
		data, err := fs.ReadFile(s.fsys, name+variant.suffix)
		if err == nil {
			return staticBody{data: data, encoding: variant.encoding, negotiated: true}
		}
	}
	data, err := fs.ReadFile(s.fsys, name)
	if err != nil {
		return staticBody{}
	}
	return staticBody{data: data, negotiated: s.hasVariant(name)}
}

func (s *staticSite) hasVariant(name string) bool {
	for _, variant := range staticVariants {
		if _, err := fs.Stat(s.fsys, name+variant.suffix); err == nil {
			return true
		}
	}
	return false
}

// etagFor 返回这份字节的强校验值。同一路径的不同编码是不同的表示：字节不同，校验值自然不同（RFC 9110 §8.8.1）。
func (s *staticSite) etagFor(name string, body staticBody) string {
	key := name + "\x00" + body.encoding
	sum := sha256.Sum256(body.data)
	etag, _ := s.etags.LoadOrStore(key, `"`+hex.EncodeToString(sum[:8])+`"`)
	return etag.(string)
}

// etagMatches 判断 If-None-Match 里有没有这个校验值（`*` 表示客户端手里有任意一份缓存）。
func etagMatches(header, etag string) bool {
	for _, candidate := range strings.Split(header, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == etag {
			return true
		}
	}
	return false
}

// parseAcceptEncoding 返回 q 值大于 0 的编码名；写法不认识的一律当作不接受。
func parseAcceptEncoding(header string) map[string]bool {
	accepts := map[string]bool{}
	for _, part := range strings.Split(header, ",") {
		coding, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		q := 1.0
		for _, param := range strings.Split(params, ";") {
			name, value, _ := strings.Cut(strings.TrimSpace(param), "=")
			if !strings.EqualFold(name, "q") {
				continue
			}
			parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			if err != nil {
				parsed = 0
			}
			q = parsed
		}
		if coding != "" && q > 0 {
			accepts[strings.ToLower(coding)] = true
		}
	}
	return accepts
}

func staticCacheControl(name string) string {
	isMarkup := strings.HasSuffix(name, ".html") || strings.HasSuffix(name, ".txt")
	switch {
	case strings.HasPrefix(name, "_next/static/"):
		return staticImmutableCacheControl
	case isMarkup:
		return staticRevalidateCacheControl
	default:
		return staticBriefCacheControl
	}
}

// staticContentType 按原文件的扩展名定类型（压缩变体不改变资源的类型）；查不到就按内容猜。
func staticContentType(name string, data []byte) string {
	ext := strings.ToLower(path.Ext(name))
	if contentType := staticContentTypes[ext]; contentType != "" {
		return contentType
	}
	if contentType := mime.TypeByExtension(ext); contentType != "" {
		return contentType
	}
	return http.DetectContentType(data)
}
