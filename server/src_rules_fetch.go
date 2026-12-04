package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ledongthuc/pdf"
)

// SRC 规则链接预抓取：任务级/全局规则常以「平台规则页 URL」形式给出（如
// https://src.xxx.edu.cn/rules）。直接把 URL 注入提示词会依赖 agent 每个意图
// 自觉用 WebFetch 重读（浪费且不稳定）——服务端抓一次、剥成纯文本注入正文。
//
// 抓取失败不阻塞：注入原文本并附「开工前自行 WebFetch 读取」的指令，agent
// 侧兜底。缓存 1 小时（规则页不常变），避免每 run 重抓。

// URL 字符集排除中文标点（、：（）等）——规则文本常以「URL、说明：URL」顿号/
// 全角冒号排版，不排除会把两段拼成一个 URL，请求 404/错误页还误当成功文本注入。
var srcRulesURLRe = regexp.MustCompile(`https?://[^\s"'<>|）)】，。；：、·！？]+`)

type srcRulesFetchCache struct {
	mu      sync.Mutex
	entries map[string]srcRulesFetched // url -> result
}

type srcRulesFetched struct {
	text    string
	fetched time.Time
}

var srcRulesCache = &srcRulesFetchCache{entries: map[string]srcRulesFetched{}}

const (
	srcRulesCacheTTL    = time.Hour
	srcRulesFetchLimit  = 8000 // 抓取文本注入上限（字符）——规则页可能很长
	srcRulesHTTPTimeout = 15 * time.Second
)

// expandSrcRulesURLs 把规则文本里的 URL 抓取展开成可注入的纯文本。
func expandSrcRulesURLs(rules string) string {
	if strings.TrimSpace(rules) == "" {
		return rules
	}
	urls := srcRulesURLRe.FindAllString(rules, 4) // 最多展开 4 个链接
	if len(urls) == 0 {
		return rules
	}
	var b strings.Builder
	b.WriteString(rules)
	for _, u := range urls {
		u = strings.TrimRight(u, ".,;:")
		text, err := fetchRulePage(u)
		if err != nil {
			fmt.Fprintf(&b, "\n\n【规则链接 %s 未能自动抓取（%v，可能有反爬或需登录）】：开工前先自行读取该链接内容（优先 WebFetch；被反爬拦截时用 playwright-cli skill 打开页面获取），并按其内容执行。", u, err)
			continue
		}
		fmt.Fprintf(&b, "\n\n【规则链接 %s 的内容（已自动抓取）】：\n%s", u, text)
	}
	return b.String()
}

func fetchRulePage(u string) (string, error) {
	srcRulesCache.mu.Lock()
	if e, ok := srcRulesCache.entries[u]; ok && time.Since(e.fetched) < srcRulesCacheTTL {
		srcRulesCache.mu.Unlock()
		return e.text, nil
	}
	srcRulesCache.mu.Unlock()

	text, err := fetchRulePageGo(u)
	if err != nil || looksLikeErrorPage(text) {
		// Go TLS 栈指纹会被部分 WAF（如 58SRC）识别并返回 200 错误页——本地
		// curl（OpenSSL/Schannel 栈，指纹不同）二次尝试，多数站点可过。
		if curlText, cerr := fetchRulePageCurl(u); cerr == nil && !looksLikeErrorPage(curlText) {
			text = curlText
			err = nil
		}
	}
	if err != nil {
		return "", err
	}

	srcRulesCache.mu.Lock()
	srcRulesCache.entries[u] = srcRulesFetched{text: text, fetched: time.Now()}
	// 简单防膨胀：超过 32 条清掉最旧
	if len(srcRulesCache.entries) > 32 {
		for k, v := range srcRulesCache.entries {
			if time.Since(v.fetched) > srcRulesCacheTTL {
				delete(srcRulesCache.entries, k)
			}
		}
	}
	srcRulesCache.mu.Unlock()
	return text, nil
}

// fetchRulePageGo 用内置 HTTP 客户端抓取（带浏览器头）。
func fetchRulePageGo(u string) (string, error) {
	client := &http.Client{Timeout: srcRulesHTTPTimeout}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	// 反爬基线：裸 Go UA 会被多数规则站拒绝——带标准浏览器头。仍被拒（强反爬/
	// 需登录）则走 curl 回退与 WebFetch/playwright 兜底指令。
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		// 网络抖动重试一次
		resp, err = client.Do(req)
		if err != nil {
			return "", err
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	// SRC 平台规则常以 PDF 附件发布（如部分教育/企业 SRC 的收录准则是 PDF）。
	// PDF 是二进制，走 HTML 剥标签会得到空文本或乱码导致 AI 提取失败——
	// 魔数检测后转 PDF 文本提取。
	var text string
	if isPDFBody(body) {
		text, err = pdfToText(body)
		if err != nil {
			return "", fmt.Errorf("PDF 提取失败: %w", err)
		}
	} else {
		text = htmlToText(string(body))
	}
	if t := strings.TrimSpace(text); t == "" {
		return "", fmt.Errorf("页面无可提取文本（可能需要登录或为动态渲染）")
	}
	// 错误页兜底：不少站点对异常路径/反爬返回 200 + 错误文案（剥标签后可能
	// 带着导航文字仍有百余字），长度+关键词双门槛拦下"成功状态码的失败页"。
	if looksLikeErrorPage(text) {
		return "", fmt.Errorf("疑似错误页/反爬页（%d 字符）", len([]rune(strings.TrimSpace(text))))
	}
	return text, nil
}

// looksLikeErrorPage 判定抓取文本是否为错误/反爬页：真规则页通常数百字以上
// 且不含通用错误文案；错误页要么很短（<200 字符），要么命中关键词。
func looksLikeErrorPage(text string) bool {
	t := strings.TrimSpace(text)
	r := []rune(t)
	if len(r) < 200 {
		return true
	}
	for _, kw := range []string{"没有找到相关信息", "页面不存在", "Page Not Found", "404 Not Found", "Access Denied", "请完成安全验证", "请输入验证码"} {
		if strings.Contains(t, kw) {
			return true
		}
	}
	return false
}

// fetchRulePageCurl 用本地 curl 子进程抓取：TLS 指纹与 Go 栈不同，可过按
// JA3 识别的 WAF（实测 58SRC 规则页 Go 栈 200 错误页、curl 正常返回全文）。
func fetchRulePageCurl(u string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), srcRulesHTTPTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "curl", "-sS", "--max-time", "12",
		"-A", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"-H", "Accept-Language: zh-CN,zh;q=0.9", u)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("curl: %v (%s)", err, strings.TrimSpace(errb.String()))
	}
	if isPDFBody(out.Bytes()) {
		return pdfToText(out.Bytes())
	}
	return htmlToText(out.String()), nil
}

// isPDFBody 用 %PDF- 魔数判定（容许头部少量杂字节）。Content-Type 可被 CDN
// 改写，魔数更可靠。
func isPDFBody(body []byte) bool {
	if len(body) < 5 {
		return false
	}
	head := body
	if len(head) > 1024 {
		head = head[:1024]
	}
	return bytes.Contains(head, []byte("%PDF-"))
}

// pdfToText 提取 PDF 全文（按行组组织，保持阅读顺序），套用与 HTML 路径一致
// 的 8000 字符注入上限。扫描件（纯图片无文本层）返回明确错误。
func pdfToText(body []byte) (string, error) {
	r, err := pdf.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for i := 1; i <= r.NumPage(); i++ {
		rows, err := r.Page(i).GetTextByRow()
		if err != nil {
			continue // 单页失败不弃全篇
		}
		for _, row := range rows {
			var line strings.Builder
			for _, t := range row.Content {
				line.WriteString(t.S)
				line.WriteString(" ")
			}
			if s := strings.TrimSpace(line.String()); s != "" {
				b.WriteString(s)
				b.WriteString("\n")
			}
		}
	}
	text := strings.TrimSpace(b.String())
	if text == "" {
		return "", fmt.Errorf("PDF 无文本层（可能为扫描件，需 OCR）")
	}
	if rr := []rune(text); len(rr) > srcRulesFetchLimit {
		text = string(rr[:srcRulesFetchLimit]) + "\n…（超长已截断）"
	}
	return text, nil
}

var (
	htmlScriptRe = regexp.MustCompile(`(?is)<(script|style|noscript)[^>]*>.*?</(script|style|noscript)>`)
	htmlTagRe    = regexp.MustCompile(`(?s)<[^>]+>`)
	htmlSpaceRe  = regexp.MustCompile(`[ \t\r]+`)
	htmlBlankRe  = regexp.MustCompile(`\n{3,}`)
)

// htmlToText 做最小 HTML→文本剥离（去 script/style/标签、压空白）。规则页大多
// 是服务端渲染的简单 HTML，够用；复杂页面抓不全时走 WebFetch 兜底指令。
func htmlToText(s string) string {
	s = htmlScriptRe.ReplaceAllString(s, " ")
	s = htmlTagRe.ReplaceAllString(s, "\n")
	s = strings.ReplaceAll(s, "&nbsp;", " ")
	s = strings.ReplaceAll(s, "&amp;", "&")
	s = strings.ReplaceAll(s, "&lt;", "<")
	s = strings.ReplaceAll(s, "&gt;", ">")
	s = htmlSpaceRe.ReplaceAllString(s, " ")
	s = htmlBlankRe.ReplaceAllString(s, "\n\n")
	lines := strings.Split(s, "\n")
	var out []string
	for _, l := range lines {
		if t := strings.TrimSpace(l); t != "" {
			out = append(out, t)
		}
	}
	text := strings.Join(out, "\n")
	if r := []rune(text); len(r) > srcRulesFetchLimit {
		text = string(r[:srcRulesFetchLimit]) + "\n…（超长已截断，完整内容用 WebFetch 读取链接）"
	}
	return text
}
