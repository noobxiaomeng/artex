package server

import "net/http"

// securityHeaders 给控制台的每个响应带上浏览器侧的防护头：
//   - nosniff：浏览器不得脱离 Content-Type 猜测类型（把图片当脚本执行的老路）；
//   - X-Frame-Options 与 frame-ancestors：页面只能被同源页面嵌进框架（防点击劫持）；
//   - Referrer-Policy: same-origin：SSE 的 token 可以放在 URL 参数里，跨站跳转时不带
//     Referer 出去；
//   - Permissions-Policy：控制台用不到摄像头、麦克风、定位。
//
// 这里只钉 frame-ancestors，不写 script-src：静态导出的页面带内联脚本，严格的 CSP
// 要在界面上逐页点过才能定。
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Content-Security-Policy", "frame-ancestors 'self'")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}
