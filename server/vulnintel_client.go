package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/vulnintel"
)

// 漏洞情报三个源的取数器（NVD API 2.0、CISA KEV 目录、EPSS）。只发 GET，查询参数只有时间窗与分页
// （NVD 的 key 在请求头里），不带任何本地数据。响应体是不可信数据：先按上限限长，再交给 vulnintel 包解。
//
// 限流只针对 NVD（公开限额 5 次 / 30 秒）。失败退避 30 秒起每次翻倍、封顶 15 分钟，服务端给了 Retry-After
// 就按它（同样封顶）。重定向只跟白名单里的主机——三个源各自的主机（EPSS 会 301 到 epss.empiricalsecurity.com）。
// 默认直连：不看环境变量里的代理（线上进程的环境由启动脚本定，要代理就在设置里配）。

const (
	defaultNVDURL  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	defaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	defaultEPSSURL = "https://epss.cyentia.com/epss_scores-current.csv.gz"

	feedUserAgent         = "artex-vulnintel/1.0"
	feedNVDResultsPerPage = 2000
	// feedNVDGapNoKey / feedNVDGapWithKey 是两次 NVD 请求之间的最小间隔。
	feedNVDGapNoKey   = 6500 * time.Millisecond
	feedNVDGapWithKey = 700 * time.Millisecond
	// feedAttempts 是一个请求最多试几次（含第一次）；feedBackoffCap 是单次退避的上限。
	feedAttempts     = 6
	feedBackoffBase  = 30 * time.Second
	feedBackoffCap   = 15 * time.Minute
	feedTimeout      = 2 * time.Minute
	maxFeedRedirects = 5

	// EPSS 是压缩过的 CSV（真实文件 3 MB 上下）：上限按设计稿 16 MiB，与 KEV 目录同量级。
	feedMaxNVD  = 64 << 20
	feedMaxKEV  = 32 << 20
	feedMaxEPSS = 16 << 20
	// feedMaxPages 是一次翻页最多取多少页：正常的窗口几十页到顶，超过说明上游行为异常（总数凑不够）。
	feedMaxPages = 5000
)

// errFeedRedirect 标记「重定向被白名单挡下」：换多少次请求都一样，不重试。
var errFeedRedirect = errors.New("redirect blocked")

// feedExtraHosts 是重定向会落到、但不是任何源的地址的主机。
var feedExtraHosts = []string{"epss.empiricalsecurity.com"}

// vulnintelFeedOptions 是取数器的配置：三个地址留空用官方地址；Proxy 留空直连。
type vulnintelFeedOptions struct {
	NVDURL, KEVURL, EPSSURL string
	APIKey, Proxy           string
}

// vulnintelFeeds 是三个源的取数器。间隔、上限、尝试次数与等待函数都是字段：用例把它们调小、把等待换成记账的。
type vulnintelFeeds struct {
	nvdURL, kevURL, epssURL string
	apiKey                  string
	client                  *http.Client
	allowedHosts            map[string]bool
	nvdGap                  time.Duration
	maxNVD, maxKEV, maxEPSS int64
	maxPages                int
	attempts                int
	backoffBase, backoffCap time.Duration
	// after 是限流与退避的等待（默认真睡）；onRetry 每次退避前调一次（同步引擎拿去记日志），可以为 nil。
	after   func(ctx context.Context, d time.Duration) error
	onRetry func(err error, wait time.Duration)

	mu      sync.Mutex
	lastNVD time.Time // 上一次 NVD 请求发出的时刻
}

// feedError 是一次取数失败。retryable 说的是值不值得退避后再试（限流、服务端错误、没拿到响应）；
// status 是 HTTP 状态码（没拿到响应是 0）；retryAfter 是服务端明确要求等多久，0 = 没说。
type feedError struct {
	source     string
	status     int
	msg        string
	retryable  bool
	retryAfter time.Duration
}

func (e *feedError) Error() string { return e.msg }

// newVulnintelFeeds 按配置建取数器。地址或代理不合法时报错；报错里不回显原串（代理地址可能带着口令）。
func newVulnintelFeeds(opt vulnintelFeedOptions) (*vulnintelFeeds, error) {
	f := &vulnintelFeeds{
		nvdURL:       strings.TrimSpace(opt.NVDURL),
		kevURL:       strings.TrimSpace(opt.KEVURL),
		epssURL:      strings.TrimSpace(opt.EPSSURL),
		apiKey:       strings.TrimSpace(opt.APIKey),
		nvdGap:       feedNVDGapNoKey,
		maxNVD:       feedMaxNVD,
		maxKEV:       feedMaxKEV,
		maxEPSS:      feedMaxEPSS,
		maxPages:     feedMaxPages,
		attempts:     feedAttempts,
		backoffBase:  feedBackoffBase,
		backoffCap:   feedBackoffCap,
		after:        feedSleep,
		allowedHosts: map[string]bool{},
	}
	if f.nvdURL == "" {
		f.nvdURL = defaultNVDURL
	}
	if f.kevURL == "" {
		f.kevURL = defaultKEVURL
	}
	if f.epssURL == "" {
		f.epssURL = defaultEPSSURL
	}
	if f.apiKey != "" {
		f.nvdGap = feedNVDGapWithKey
	}
	transport := &http.Transport{}
	if proxy := strings.TrimSpace(opt.Proxy); proxy != "" {
		u, err := feedParseProxyURL(proxy)
		if err != nil {
			return nil, fmt.Errorf("漏洞情报：%w", err)
		}
		transport.Proxy = http.ProxyURL(u)
	}
	for name, raw := range map[string]string{"nvd": f.nvdURL, "kev": f.kevURL, "epss": f.epssURL} {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, fmt.Errorf("漏洞情报：%s 的地址不合法（只认 http / https，且要带主机）", name)
		}
		f.allowedHosts[u.Host] = true
	}
	for _, host := range feedExtraHosts {
		f.allowedHosts[host] = true
	}
	f.client = &http.Client{Transport: transport, CheckRedirect: f.checkRedirect, Timeout: feedTimeout}
	return f, nil
}

var feedProxySchemes = map[string]bool{"http": true, "https": true, "socks5": true, "socks5h": true}

// feedParseProxyURL 解一个代理地址：只认 http / https / socks5 / socks5h，必须带主机。报错里不回显原串
// （代理地址可能带着口令）。设置接口与取数器共用这一份判法。
func feedParseProxyURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || !feedProxySchemes[u.Scheme] {
		return nil, errors.New("代理地址不合法（只认 http / https / socks5 / socks5h，且要带主机）")
	}
	return u, nil
}

// proxyMask 是回给界面的口令占位符：vulnintelMaskProxy 把口令换成它，vulnintelPutSettings 见到它
// 就换回已保存的口令（见 vulnintelRestoreMaskedProxy）。
const proxyMask = "***"

// vulnintelMaskProxy 是回给界面的代理地址：口令打码。代理地址里可以带账号口令（http://user:pass@host），
// 状态接口与设置接口的回包会显示在页面上、进截图与日志——口令不能跟着出去；取数用的是库里那一份原样。
// 只有账号没有口令的、解析不出的，原样回。
func vulnintelMaskProxy(proxy string) string {
	u, err := url.Parse(proxy)
	if err != nil || u.User == nil {
		return proxy
	}
	if _, set := u.User.Password(); !set {
		return proxy
	}
	// 不用 url.UserPassword：它会把 *** 转义成 %2A%2A%2A，看着像乱码。账号照原样转义，口令换成三个星号。
	user := url.User(u.User.Username()).String()
	u.User = nil
	return strings.Replace(u.String(), "://", "://"+user+":"+proxyMask+"@", 1)
}

// vulnintelMaskedProxy 报告一个代理地址里是不是带着打码的口令（vulnintelMaskProxy 的产物）。
func vulnintelMaskedProxy(proxy string) bool {
	return strings.Contains(proxy, ":"+proxyMask+"@")
}

// vulnintelRestoreMaskedProxy 把界面原样回填的打码代理地址换回已保存的口令：只换口令那一段，账号、
// 主机、端口、路径保持界面上的写法（管理员可能刚改了主机）。saved 里没有口令时返回 false——没有可
// 恢复的原值，只能让管理员重填完整地址，绝不能把字面量 *** 当口令存下去。
func vulnintelRestoreMaskedProxy(incoming, saved string) (string, bool) {
	if !vulnintelMaskedProxy(incoming) {
		return "", false
	}
	s, err := url.Parse(saved)
	if err != nil || s.User == nil {
		return "", false
	}
	pw, set := s.User.Password()
	if !set || pw == "" {
		return "", false
	}
	// 口令按 URL 的写法转义（与 url.UserPassword 同一套），只替换那三个星号，其余保持原样。
	escaped := strings.TrimPrefix(url.UserPassword("u", pw).String(), "u:")
	idx := strings.Index(incoming, ":"+proxyMask+"@")
	if idx < 0 {
		return "", false
	}
	return incoming[:idx+1] + escaped + incoming[idx+1+len(proxyMask):], true
}

// checkRedirect 是 http.Client 的重定向校验：目标主机必须在白名单里、不带 userinfo、跳数有上限；
// https 起步的请求不能被引到 http；换了主机就不再带 NVD 的 key。
func (f *vulnintelFeeds) checkRedirect(req *http.Request, via []*http.Request) error {
	blocked := func(reason string) error {
		return fmt.Errorf("%w: %s", errFeedRedirect, reason)
	}
	if len(via) >= maxFeedRedirects {
		return blocked(fmt.Sprintf("stopped after %d redirects", len(via)))
	}
	if !f.allowedHosts[req.URL.Host] || req.URL.User != nil {
		return blocked(fmt.Sprintf("redirect to host %q is not allowed", req.URL.Host))
	}
	first := via[0].URL
	if first.Scheme == "https" && req.URL.Scheme != "https" {
		return blocked("redirect from https to " + req.URL.Scheme)
	}
	if req.URL.Host != first.Host {
		req.Header.Del("apiKey")
	}
	return nil
}

// nvdQuery 是一次 NVD 查询：按发布时间或按最后修改时间取一个区间（两组给一组、都是闭区间），
// StartIndex 是翻页游标。时间一律换成 UTC（NVD 只认带时区的 ISO 8601，这里固定 +00:00）。
type nvdQuery struct {
	PubStart, PubEnd         time.Time
	LastModStart, LastModEnd time.Time
	StartIndex               int
}

// values 校验参数并拼成查询串：两组时间二选一、首尾都要给、结尾不早于开头、跨度不超过 120 天（NVD 的上限）。
// 参数不对在发请求之前就报错。
func (q nvdQuery) values() (url.Values, error) {
	hasPub := !q.PubStart.IsZero() || !q.PubEnd.IsZero()
	hasMod := !q.LastModStart.IsZero() || !q.LastModEnd.IsZero()
	if hasPub == hasMod {
		return nil, errors.New("NVD 查询：发布时间与最后修改时间两组必须给一组、只给一组")
	}
	if q.StartIndex < 0 {
		return nil, errors.New("NVD 查询：startIndex 不能是负数")
	}
	values := url.Values{}
	// 两组已经确定只给了一组：另一组首尾都是零值，直接跳过。
	add := func(startKey, endKey string, start, end time.Time) error {
		if start.IsZero() && end.IsZero() {
			return nil
		}
		if start.IsZero() || end.IsZero() {
			return errors.New("NVD 查询：时间区间首尾都要给")
		}
		if end.Before(start) {
			return errors.New("NVD 查询：区间结尾早于开头")
		}
		if end.Sub(start) > vulnintel.NVDMaxWindow {
			return fmt.Errorf("NVD 查询：区间跨度不能超过 %d 天", int(vulnintel.NVDMaxWindow/(24*time.Hour)))
		}
		values.Set(startKey, vulnintel.NVDTimeParam(start)+"+00:00")
		values.Set(endKey, vulnintel.NVDTimeParam(end)+"+00:00")
		return nil
	}
	if err := add("pubStartDate", "pubEndDate", q.PubStart, q.PubEnd); err != nil {
		return nil, err
	}
	if err := add("lastModStartDate", "lastModEndDate", q.LastModStart, q.LastModEnd); err != nil {
		return nil, err
	}
	values.Set("resultsPerPage", strconv.Itoa(feedNVDResultsPerPage))
	values.Set("startIndex", strconv.Itoa(q.StartIndex))
	return values, nil
}

// FetchNVDPage 取一页。Page.Total 是这个区间里的总数，Page.Count 是本页的原始条数。
func (f *vulnintelFeeds) FetchNVDPage(ctx context.Context, q nvdQuery) (vulnintel.Page, error) {
	values, err := q.values()
	if err != nil {
		return vulnintel.Page{}, err
	}
	req, err := f.request(ctx, f.nvdURL+"?"+values.Encode(), true)
	if err != nil {
		return vulnintel.Page{}, err
	}
	raw, err := f.get(ctx, "nvd", true, req, f.maxNVD)
	if err != nil {
		return vulnintel.Page{}, err
	}
	page, err := vulnintel.NormalizeNVD(raw)
	if err != nil {
		return vulnintel.Page{}, fmt.Errorf("漏洞情报：NVD 响应解不开：%w", err)
	}
	return page, nil
}

// EachNVDPage 从 q.StartIndex 起逐页取到末尾，每取到一页就调一次 yield（调用方在 yield 里落库、记断点；
// 返回错误就停、原样返回）。游标按每页的原始条数往前走：归一时丢掉的条目不会让后面的页重叠着再取。
// 取到空页或凑够总数就停；上游行为异常、一直回非空结果而总数凑不上时，翻满 maxPages 页报错，不无限翻下去。
func (f *vulnintelFeeds) EachNVDPage(ctx context.Context, q nvdQuery, yield func(ctx context.Context, page vulnintel.Page) error) error {
	for fetched := 0; ; fetched++ {
		if fetched >= f.maxPages {
			return fmt.Errorf("漏洞情报：nvd：翻了 %d 页总数还凑不上，停止", fetched)
		}
		page, err := f.FetchNVDPage(ctx, q)
		if err != nil {
			return err
		}
		if err := yield(ctx, page); err != nil {
			return err
		}
		if page.Count == 0 || (page.Total > 0 && q.StartIndex+page.Count >= page.Total) {
			return nil
		}
		q.StartIndex += page.Count
	}
}

// FetchKEV 取整份 CISA KEV 目录。
func (f *vulnintelFeeds) FetchKEV(ctx context.Context) ([]vulnintel.KEVEntry, error) {
	req, err := f.request(ctx, f.kevURL, false)
	if err != nil {
		return nil, err
	}
	raw, err := f.get(ctx, "kev", false, req, f.maxKEV)
	if err != nil {
		return nil, err
	}
	entries, err := vulnintel.ParseKEV(raw)
	if err != nil {
		return nil, fmt.Errorf("漏洞情报：KEV 目录解不开：%w", err)
	}
	return entries, nil
}

// FetchEPSS 取一期 EPSS 分数（CSV.GZ，解压在 vulnintel 包里、另有限长）。
func (f *vulnintelFeeds) FetchEPSS(ctx context.Context) ([]vulnintel.EPSSRow, error) {
	req, err := f.request(ctx, f.epssURL, false)
	if err != nil {
		return nil, err
	}
	raw, err := f.get(ctx, "epss", false, req, f.maxEPSS)
	if err != nil {
		return nil, err
	}
	rows, err := vulnintel.ParseEPSS(raw)
	if err != nil {
		return nil, fmt.Errorf("漏洞情报：EPSS 数据解不开：%w", err)
	}
	return rows, nil
}

// request 造一个 GET。withKey 且配了 key 时带 apiKey 请求头（只有 NVD 认）。
func (f *vulnintelFeeds) request(ctx context.Context, rawURL string, withKey bool) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("漏洞情报：请求地址不合法：%w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", feedUserAgent)
	if withKey && f.apiKey != "" {
		req.Header.Set("apiKey", f.apiKey)
	}
	return req, nil
}

// get 发一个请求并读回响应体（不超过 limit 字节）。rated 为 true 时先凑 NVD 的间隔。限流、服务端错误、
// 没拿到响应会退避后再试，试够 attempts 次才放弃；其余失败（参数错、体量超限、重定向被挡、上下文结束）一次就返回。
func (f *vulnintelFeeds) get(ctx context.Context, source string, rated bool, req *http.Request, limit int64) ([]byte, error) {
	for attempt := 1; ; attempt++ {
		if rated {
			if err := f.throttle(ctx); err != nil {
				return nil, fmt.Errorf("漏洞情报：%s：等待限流间隔：%w", source, err)
			}
		}
		body, err := f.once(source, req, limit)
		if err == nil {
			return body, nil
		}
		var fe *feedError
		if !errors.As(err, &fe) || !fe.retryable || attempt >= f.attempts {
			return nil, err
		}
		wait := min(fe.retryAfter, f.backoffCap)
		if wait <= 0 {
			wait = min(f.backoffBase<<(attempt-1), f.backoffCap)
		}
		if f.onRetry != nil {
			f.onRetry(err, wait)
		}
		if err := f.after(ctx, wait); err != nil {
			return nil, fmt.Errorf("漏洞情报：%s：等待重试：%w", source, err)
		}
	}
}

// once 发一次请求：看状态码、按上限读响应体。
func (f *vulnintelFeeds) once(source string, req *http.Request, limit int64) ([]byte, error) {
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, feedTransportError(source, req, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &feedError{
			source:     source,
			status:     resp.StatusCode,
			retryable:  feedRetryableStatus(resp.StatusCode),
			retryAfter: feedRetryAfter(resp.Header.Get("Retry-After")),
			msg:        fmt.Sprintf("漏洞情报：%s：HTTP %d", source, resp.StatusCode),
		}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, &feedError{source: source, retryable: true, msg: fmt.Sprintf("漏洞情报：%s：读响应体中断：%v", source, err)}
	}
	if int64(len(body)) > limit {
		return nil, &feedError{source: source, status: resp.StatusCode,
			msg: fmt.Sprintf("漏洞情报：%s：响应超过 %d 字节的上限", source, limit)}
	}
	return body, nil
}

// feedTransportError 把没拿到响应的错归类。重定向被白名单挡下的不重试；调用方的上下文结束了不重试
// （同步停了就是停了）；其余（连接被拒、连接被掐断、客户端超时）当网络抖动，退避后再试。
// 报错里带上原始错误，但不带请求地址（地址里可能有查询参数）。
func feedTransportError(source string, req *http.Request, err error) error {
	if errors.Is(err, errFeedRedirect) {
		return &feedError{source: source, msg: fmt.Sprintf("漏洞情报：%s：%v", source, err)}
	}
	if req.Context().Err() != nil {
		return fmt.Errorf("漏洞情报：%s：%w", source, err)
	}
	return &feedError{source: source, retryable: true, msg: fmt.Sprintf("漏洞情报：%s：%v", source, err)}
}

func feedRetryableStatus(status int) bool {
	return status == http.StatusForbidden || status == http.StatusTooManyRequests || status >= 500
}

// feedRetryAfter 解 Retry-After：秒数，或 HTTP 日期（按距现在多久算）；解不出给 0（按默认退避）。
func feedRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		return max(time.Duration(secs)*time.Second, 0)
	}
	if at, err := http.ParseTime(v); err == nil {
		return max(time.Until(at), 0)
	}
	return 0
}

// throttle 凑够与上一次 NVD 请求的间隔；第一个请求不等。
func (f *vulnintelFeeds) throttle(ctx context.Context) error {
	f.mu.Lock()
	var wait time.Duration
	if !f.lastNVD.IsZero() {
		wait = max(f.nvdGap-time.Since(f.lastNVD), 0)
	}
	f.mu.Unlock()
	if wait > 0 {
		if err := f.after(ctx, wait); err != nil {
			return err
		}
	}
	f.mu.Lock()
	f.lastNVD = time.Now()
	f.mu.Unlock()
	return nil
}

func feedSleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
