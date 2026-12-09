// 本文件把 skills/ 下两个参考脚本的「会不会崩 / 会不会打到目标系统上」钉住：
//   - api-recon/scripts/build_perm_tree.py：userRouteAuth 的各种收尾形态都必须解析出条目，
//     不能因为回退正则括号不配对以 traceback 退出。
//   - api-recon/scripts/spider_mpa.py：对同域 <a href> 的 GET 不能落到状态变更链接上。
//
// 用例真的 fork python 跑脚本（本机无 python3 时跳过），不连外网、不连数据库。
package skillcheck

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

func pythonInterp(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	t.Skip("本机没有 python3 / python，跳过脚本端到端用例")
	return ""
}

func runScript(t *testing.T, interp string, args ...string) (string, error) {
	t.Helper()
	// -B：不要把 __pycache__ 写进 skills/ 目录（参考模板目录要保持干净）。
	cmd := exec.Command(interp, append([]string{"-I", "-B", "-X", "utf8"}, args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// buildPermTreeRe 从 build_perm_tree.py 的 parse_user_route_auth 里读出来再编译——改回旧正则用例就会红。
func buildPermTreeRe(t *testing.T) *regexp.Regexp {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "build_perm_tree.py"))
	if err != nil {
		t.Fatal(err)
	}
	pat := pyRegexLiteral(t, string(raw), "parse_user_route_auth", 1)
	re, err := regexp.Compile(pat)
	if err != nil {
		t.Fatalf("userRouteAuth 主正则编译失败（%v）：%s", err, pat)
	}
	return re
}

// buildPermTreeEntryRe 是取条目那一条（脚本里逐条 finditer 的正则，同样从源码读）。
func buildPermTreeEntryRe(t *testing.T) *regexp.Regexp {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "build_perm_tree.py"))
	if err != nil {
		t.Fatal(err)
	}
	pat := pyRegexLiteral(t, string(raw), "parse_user_route_auth", 2)
	re, err := regexp.Compile(pat)
	if err != nil {
		t.Fatalf("userRouteAuth 条目正则编译失败（%v）：%s", err, pat)
	}
	return re
}

func buildPermTreeKeys(t *testing.T, txt string) map[string]string {
	t.Helper()
	re := buildPermTreeRe(t)
	loc := re.FindStringSubmatchIndex(txt)
	if loc == nil {
		t.Fatalf("userRouteAuth 对象没被主正则命中：%q", txt)
	}
	if len(loc) < 4 {
		// 主正则没有捕获组（例如被改回旧写法）：明说而不是让下标越界 panic。
		t.Fatalf("userRouteAuth 主正则没有捕获组，取不到对象体：%s", re.String())
	}
	obj := txt[loc[2]:loc[3]]
	out := map[string]string{}
	for _, m := range buildPermTreeEntryRe(t).FindAllStringSubmatch(obj, -1) {
		out[m[1]] = m[2]
	}
	return out
}

// TestBuildPermTreeRegexCoversEndingShapes 逐形态验证合并后的正则：}},
// }}; / }} + EOF / }}} / 首键不是 MONITOR 都必须命中，且条目解析正确。
func TestBuildPermTreeRegexCoversEndingShapes(t *testing.T) {
	cases := []struct {
		name string
		txt  string
		want map[string]string
	}{
		{"}} 逗号收尾", `t.userRouteAuth={MONITOR:{url:"/m"},THREAT:{url:"/t"}},`, map[string]string{"MONITOR": `"/m"`, "THREAT": `"/t"`}},
		{"}}; 分号收尾", `t.userRouteAuth={MONITOR:{url:"/m"},THREAT:{url:"/t"}};`, map[string]string{"MONITOR": `"/m"`, "THREAT": `"/t"`}},
		{"}} 文件末尾", `t.userRouteAuth={MONITOR:{url:"/m"},THREAT:{url:"/t"}}`, map[string]string{"MONITOR": `"/m"`, "THREAT": `"/t"`}},
		{"}}} 多余括号", `t.userRouteAuth={MONITOR:{url:"/m"},A:{url:"/a"}}};`, map[string]string{"MONITOR": `"/m"`, "A": `"/a"`}},
		{"首键不是 MONITOR", `t.userRouteAuth={THREAT:{url:"/threat",control:["THREAT_VIEW"]},ASSETS_RISK:{url:"/ar"}};`,
			map[string]string{"THREAT": `"/threat"`, "ASSETS_RISK": `"/ar"`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildPermTreeKeys(t, tc.txt)
			for k, v := range tc.want {
				if got[k] != v {
					t.Fatalf("条目 %s=%q，期望 %q（全部：%v）", k, got[k], v, got)
				}
			}
			if len(got) != len(tc.want) {
				t.Fatalf("解析出 %d 个条目 %v，期望 %d 个", len(got), got, len(tc.want))
			}
		})
	}
}

// TestBuildPermTreeRegexIsInScript 防止只改测试不改脚本：旧正则 / 旧回退分支都不许回来。
func TestBuildPermTreeRegexIsInScript(t *testing.T) {
	path := filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "build_perm_tree.py")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// 脚本里的主正则必须能编译（回退分支那个括号不配对的写法一编译就抛 re.error）。
	_ = buildPermTreeRe(t)
	// 旧的 MONITOR 锚定主正则（只认 }}, 收尾）必须已经删掉。
	if strings.Contains(string(raw), `(\{MONITOR:.*?\})\},`) {
		t.Fatal("旧的 MONITOR 锚定主正则仍在脚本里")
	}
	// 括号不配对的回退分支（形如 `m = re.search(r'userRouteAuth=(...'` 后接 rfind 修剪）必须已经删掉。
	if strings.Contains(string(raw), "greedy fallback") {
		t.Fatal("括号不配对的旧回退分支仍在脚本里")
	}
}

// TestBuildPermTreeRegexToleratesWhitespace 钉住等号两侧与收尾符前的空白：
// 未压缩写法 `userRouteAuth = {`、`}} ;`、`}}` 后跟空行、跨行对象都曾落到「failed to parse」。
// 跨行形态只有 python 侧的 re.S 才能命中（Go regexp 没有 DOTALL），所以这条用例 fork
// 真脚本跑，而不是拿 Go 副本判——否则删掉 python 的 re.S 用例也不会红。
func TestBuildPermTreeRegexToleratesWhitespace(t *testing.T) {
	interp := pythonInterp(t)
	cases := []struct{ name, txt string }{
		{"等号两侧空格", "t.userRouteAuth = {MONITOR:{url:\"/m\"},THREAT:{url:\"/t\"}};"},
		{"分号前空格", "t.userRouteAuth={MONITOR:{url:\"/m\"},THREAT:{url:\"/t\"}} ;"},
		{"}} 后跟空行", "t.userRouteAuth={MONITOR:{url:\"/m\"},THREAT:{url:\"/t\"}}\n\nwindow.x=1;"},
		{"跨行对象", "t.userRouteAuth={\n  MONITOR:{url:\"/m\"},\n  THREAT:{url:\"/t\"}\n};"},
		// 未压缩写法：键冒号与 url: 冒号后带空格。reference.md/SKILL.md 的措辞是
		// 「对结束符/空白宽容」，旧正则只容忍 = 两侧，这里曾解析出 0 条目。
		{"键冒号后空格", "t.userRouteAuth={MONITOR: {url: \"/m\"}, THREAT: {url: \"/t\"}};"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildPermTreeViaPython(t, interp, tc.txt)
			if got["MONITOR"] != "/m" || got["THREAT"] != "/t" {
				t.Fatalf("解析结果不对：%v", got)
			}
		})
	}
}

// buildPermTreeViaPython 用真 python 跑 parse_user_route_auth，返回 code->url。
func buildPermTreeViaPython(t *testing.T, interp, txt string) map[string]string {
	t.Helper()
	pyScript := filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "build_perm_tree.py")
	prog := `import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("bpt", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
_, entries = m.parse_user_route_auth(sys.stdin.read(), {})
print(json.dumps({k: v["url"] for k, v in entries.items()}))
`
	cmd := exec.Command(interp, "-I", "-B", "-X", "utf8", "-c", prog, pyScript)
	cmd.Stdin = strings.NewReader(txt)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("python 解析失败：%v\n%s", err, stderr.String())
	}
	var got map[string]string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("python 输出不是 JSON：%v\n%s", err, out)
	}
	return got
}

// TestBuildPermTreeScriptPicksParsableFile 钉住 find_auth_file 不再按 MONITOR 猜文件：
// bundle 里先有一个只读 window.userRouteAuth[...] 的 chunk、真模块首键是 THREAT 时，
// 必须选中能解析出条目的那个文件。
func TestBuildPermTreeScriptPicksParsableFile(t *testing.T) {
	interp := pythonInterp(t)
	root := t.TempDir()
	jsDir := filepath.Join(root, "js")
	outDir := filepath.Join(root, "out")
	if err := os.MkdirAll(jsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 文件名字母序在前：旧代码会选中它（只含 window.userRouteAuth[...]，无对象）。
	if err := os.WriteFile(filepath.Join(jsDir, "a-chunk.js"),
		[]byte(`var x=window.userRouteAuth["THREAT"];`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jsDir, "b-auth.js"),
		[]byte(`t.userRouteAuth={THREAT:{url:"/threat"},ASSETS_RISK:{url:"/ar"}};`), 0o644); err != nil {
		t.Fatal(err)
	}
	pyScript := filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "build_perm_tree.py")
	out, err := runScript(t, interp, pyScript, jsDir, outDir)
	if err != nil {
		t.Fatalf("脚本以非零码退出：%v\n%s", err, out)
	}
	raw, err := os.ReadFile(filepath.Join(outDir, "userRouteAuth.json"))
	if err != nil {
		t.Fatalf("没有产出 userRouteAuth.json（选错了文件？）：%v\n脚本输出：\n%s", err, out)
	}
	var entries map[string]struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	if entries["THREAT"].URL != "/threat" {
		t.Fatalf("选错文件或解析错对象：%v", entries)
	}
}

// TestBuildPermTreeScriptParsesNonMonitorShape 端到端：脚本对「首键不是 MONITOR、}}; 收尾」
// 的模块必须正常退出并产出 Phase 4 文件（旧代码在这里抛 re.error、退出码 1、0 个文件）。
func TestBuildPermTreeScriptParsesNonMonitorShape(t *testing.T) {
	interp := pythonInterp(t)
	root := t.TempDir()
	jsDir := filepath.Join(root, "js")
	outDir := filepath.Join(root, "out")
	if err := os.MkdirAll(jsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	script := `t.userRouteAuth={THREAT:{url:"/threat",control:["THREAT_VIEW"]},ASSETS_RISK:{url:"/ar"}};`
	if err := os.WriteFile(filepath.Join(jsDir, "auth.js"), []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	pyScript := filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "build_perm_tree.py")
	out, err := runScript(t, interp, pyScript, jsDir, outDir)
	if err != nil {
		t.Fatalf("脚本以非零码退出（旧代码这里抛 re.error）：%v\n%s", err, out)
	}
	if strings.Contains(out, "Traceback") {
		t.Fatalf("脚本打了 traceback：\n%s", out)
	}
	raw, err := os.ReadFile(filepath.Join(outDir, "userRouteAuth.json"))
	if err != nil {
		t.Fatalf("没有产出 userRouteAuth.json：%v\n脚本输出：\n%s", err, out)
	}
	var entries map[string]struct {
		URL     string   `json:"url"`
		Control []string `json:"control"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	if entries["THREAT"].URL != "/threat" || entries["ASSETS_RISK"].URL != "/ar" {
		t.Fatalf("解析结果不对：%v", entries)
	}
	if len(entries["THREAT"].Control) != 1 || entries["THREAT"].Control[0] != "THREAT_VIEW" {
		t.Fatalf("control 解析不对：%v", entries["THREAT"].Control)
	}
}

// mockMPA 记录每个被请求的 path，并回一个含状态变更链接的页面。
type mockMPA struct {
	mu   sync.Mutex
	hits []string
}

func (m *mockMPA) record(p string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hits = append(m.hits, p)
}

func (m *mockMPA) Hits() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.hits...)
}

const mockIndex = `<html><body>
<a href="/list">list</a>
<a href="/detail?id=1">detail</a>
<a href="/admin/disable?user=5">disable</a>
<a href="/account/reset?token=x">reset</a>
<a href="/approve?req=9">approve</a>
<a href="/send?to=a@b">send</a>
<a href="/logout">logout</a>
<a href="/role/disableRole">camelCase 动词</a>
<a href="/api/saveDraft">camelCase save</a>
<a href="/user/deleteAccount?id=7">camelCase delete</a>
<a href="/api/resetPassword?uid=5">camelCase reset</a>
<a href="/admin/%64isable?u=5">URL 编码</a>
<a href="/admin/disable;jsessionid=ABC">矩阵参数</a>
<a href="/app;jsessionid=ABC/admin/disable">矩阵参数在中段</a>
<a href="/ctx;jsessionid=ABC/admin/disableUser.action">矩阵参数在中段 + camelCase</a>
<a href="/ctx;jsessionid=ABC/api/resetPassword?uid=5">矩阵参数在中段 + query</a>
<a href="/admin;action=disable">动词写在矩阵段本身</a>
<a href="/?a=1;action=disable">分号分隔的 query</a>
<a href="/userAction!disableUser.action">Struts</a>
<a href="/payload">普通词 payload</a>
<a href="/dropdowns">普通词 dropdowns</a>
</body></html>`

const mockList = `<html><body><a href="/">home</a></body></html>`

func newMockMPA() (*mockMPA, *httptest.Server) {
	m := &mockMPA{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.record(r.URL.RequestURI())
		body := mockIndex
		if strings.HasPrefix(r.URL.Path, "/list") || strings.HasPrefix(r.URL.Path, "/detail") {
			body = mockList
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(body))
	}))
	return m, srv
}

// stateChangingReplica 从 spider_mpa.py 的 STATE_CHANGE = re.compile(...) 里把
// 拼起来的 r'...' 字面量读出来再编译——脚本的词表或边界改了，这里的判定跟着变，
// 不会出现「测试 oracle 与脚本各写一份、改一处漏一处」。python 侧用了 (?i:...) 内联
// 分组，Go 的 RE2 同样支持，因此可以原样编译。
func stateChangingReplica(t *testing.T) *regexp.Regexp {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "spider_mpa.py"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	start := strings.Index(src, "STATE_CHANGE = re.compile(")
	if start < 0 {
		t.Fatal("spider_mpa.py 里找不到 STATE_CHANGE = re.compile(...)")
	}
	rest := src[start+len("STATE_CHANGE = re.compile("):]
	end := strings.Index(rest, "\n)")
	if end < 0 {
		t.Fatal("STATE_CHANGE = re.compile( 没有以单独一行的 ) 结束")
	}
	var pat strings.Builder
	for _, ln := range strings.Split(rest[:end], "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if !strings.HasPrefix(ln, "r'") && !strings.HasPrefix(ln, `r"`) {
			t.Fatalf("STATE_CHANGE 里出现非 r'' 字面量的行：%q", ln)
		}
		quote := string(ln[1])
		body := ln[2:]
		j := strings.LastIndex(body, quote)
		if j < 0 {
			t.Fatalf("STATE_CHANGE 字面量没闭合：%q", ln)
		}
		pat.WriteString(body[:j])
	}
	re, err := regexp.Compile(pat.String())
	if err != nil {
		t.Fatalf("STATE_CHANGE 在 Go 里编译失败（%v）：%s", err, pat.String())
	}
	return re
}

// TestSpiderMPADoesNotFollowStateChangingLinks 端到端：真实跑 spider_mpa.py 打本地 mock MPA，
// 断言它没有请求任何状态变更链接（含 camelCase / Struts ! / URL 编码 / ;jsessionid 四种形态），
// 但普通页面与以动词开头的普通词（payload、dropdowns）照常爬。
func TestSpiderMPADoesNotFollowStateChangingLinks(t *testing.T) {
	interp := pythonInterp(t)
	replica := stateChangingReplica(t)
	m, srv := newMockMPA()
	defer srv.Close()
	outDir := t.TempDir()
	pyScript := filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "spider_mpa.py")
	out, err := runScript(t, interp, pyScript, srv.URL+"/", outDir, "--max", "50", "--depth", "2", "--delay", "0")
	if err != nil {
		t.Fatalf("spider_mpa 退出码非零：%v\n%s", err, out)
	}
	hits := m.Hits()
	for _, h := range hits {
		if replica.MatchString(h) {
			t.Fatalf("爬虫对状态变更链接发了请求：%s（全部请求 %v）", h, hits)
		}
	}
	joined := strings.Join(hits, " ")
	for _, want := range []string{"/list", "/detail?id=1", "/payload", "/dropdowns"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("普通页面 %q 没爬到或被误拦：%v", want, hits)
		}
	}
	// 这几种形态是上一轮复审点名的漏网写法，逐个断言「没请求」。
	// /user/deleteAccount 同时命中默认 --exclude 的 delete，走的是另一条跳过分支，
	// 所以只断言没被请求、不断言它出现在 state-changing 清单里。
	for _, blocked := range []string{"/role/disableRole", "/api/saveDraft", "/user/deleteAccount",
		"/api/resetPassword", "/admin/%64isable", "/admin/disable;jsessionid", "/userAction!disableUser.action",
		"/app;jsessionid=ABC/admin/disable", "/ctx;jsessionid=ABC/admin/disableUser.action",
		"/ctx;jsessionid=ABC/api/resetPassword", "/admin;action=disable", "a=1;action=disable"} {
		if strings.Contains(joined, blocked) {
			t.Fatalf("状态变更链接 %q 被真实请求：%v", blocked, hits)
		}
	}
	// 其中没被 --exclude 命中的，必须在跳过清单里报出来，别静默。
	for _, reported := range []string{"/role/disableRole", "/api/saveDraft", "/api/resetPassword",
		"/admin/%64isable", "/admin/disable;jsessionid", "/userAction!disableUser.action",
		"/app;jsessionid=ABC/admin/disable", "/ctx;jsessionid=ABC/admin/disableUser.action",
		"/ctx;jsessionid=ABC/api/resetPassword", "/admin;action=disable"} {
		if !strings.Contains(out, reported) {
			t.Fatalf("被跳过的状态变更链接 %q 没有打印出来：\n%s", reported, out)
		}
	}
	// 被跳过的链接要报出来，别静默。
	if !strings.Contains(out, "state-changing") {
		t.Fatalf("没有报告被跳过的状态变更链接：\n%s", out)
	}
}

// TestSpiderMPAFollowsSameHostSchemeUpgrade 钉住同主机 http→https 的 301 必须跟随：
// 绝大多数目标站点的入口就是 http 跳到 https，把「换 scheme」当成 cross-host 会让整次
// 爬取在入口空转（0 页产出，退出码仍是 0）。跨主机的目标仍然不跟。
func TestSpiderMPAFollowsSameHostSchemeUpgrade(t *testing.T) {
	interp := pythonInterp(t)
	var mu sync.Mutex
	var tlsHits []string
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tlsHits = append(tlsHits, r.URL.RequestURI())
		mu.Unlock()
		body := `<html><body><a href="/list">list</a><a href="/detail?id=1">detail</a></body></html>`
		if strings.HasPrefix(r.URL.Path, "/list") || strings.HasPrefix(r.URL.Path, "/detail") {
			body = `<html><body><a href="/">home</a></body></html>`
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(body))
	}))
	defer tlsSrv.Close()
	var plainHits []string
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		plainHits = append(plainHits, r.URL.RequestURI())
		mu.Unlock()
		// 只有入口 / 是「同主机（127.0.0.1）换 scheme 到 https」的 301；其余路径正常回页面。
		// 若升级后仍拿 http 的入队 url 解析相对链接，/list、/detail 会以明文打到这里，
		// 本用例的断言随之变红（别再把所有路径都 301 回 https，那会掩盖降级）。
		if r.URL.Path == "/" {
			http.Redirect(w, r, tlsSrv.URL+"/", http.StatusMovedPermanently)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body>plain</body></html>`))
	}))
	defer plain.Close()

	outDir := t.TempDir()
	pyScript := filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "spider_mpa.py")
	out, err := runScript(t, interp, pyScript, plain.URL+"/", outDir, "--max", "20", "--depth", "2", "--delay", "0")
	if err != nil {
		t.Fatalf("spider_mpa 退出码非零：%v\n%s", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tlsHits) == 0 {
		t.Fatalf("同主机 http→https 的 301 没被跟随（https 请求为空，http 请求：%v）\n%s", plainHits, out)
	}
	// 跳转跟到之后要能继续爬：链接页必须被请求，且升级之后不许再有明文请求。
	all := strings.Join(append(append([]string{}, plainHits...), tlsHits...), " ")
	for _, want := range []string{"/list", "/detail?id=1"} {
		if !strings.Contains(all, want) {
			t.Fatalf("同主机 http→https 的入口跳转后没继续爬 %q（https 请求：%v，http 请求：%v）\n%s",
				want, tlsHits, plainHits, out)
		}
	}
	for _, h := range plainHits {
		if h != "/" {
			t.Fatalf("升级到 https 之后仍以明文请求 %q（明文请求：%v，https 请求：%v）\n%s",
				h, plainHits, tlsHits, out)
		}
	}
	if strings.Contains(out, "cross-host") {
		t.Fatalf("同主机换 scheme 被误报成 cross-host：\n%s", out)
	}
}

// TestSpiderMPADoesNotFollowStateChangingRedirect 302 链不能绕过默认拒绝：同源 302 指向
// /admin/purge 时不得真实请求；跨主机 302 一律不跟，且 --cookie 不会被转发到外部主机。
func TestSpiderMPADoesNotFollowStateChangingRedirect(t *testing.T) {
	interp := pythonInterp(t)
	m, srv := newMockRedirectMPA()
	defer srv.Close()
	outDir := t.TempDir()
	pyScript := filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "spider_mpa.py")
	out, err := runScript(t, interp, pyScript, srv.URL+"/", outDir, "--max", "20", "--depth", "2",
		"--delay", "0", "--cookie", "SESSION=SECRET123")
	if err != nil {
		t.Fatalf("spider_mpa 退出码非零：%v\n%s", err, out)
	}
	hits := m.Hits()
	joined := strings.Join(hits, " ")
	if strings.Contains(joined, "/admin/purge") {
		t.Fatalf("同源 302 把爬虫带到了状态变更端点：%v", hits)
	}
	if !strings.Contains(joined, "/go") {
		t.Fatalf("无害链接 /go 本身没被请求：%v", hits)
	}
	if !strings.Contains(out, "/admin/purge") || !strings.Contains(out, "redirect") {
		t.Fatalf("没有报告被拦住的重定向目标：\n%s", out)
	}
}

// mockRedirectMPA 里 /go 回 302 到同源的状态变更端点 /admin/purge?all=1。
func newMockRedirectMPA() (*mockMPA, *httptest.Server) {
	m := &mockMPA{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.record(r.URL.RequestURI())
		if r.URL.Path == "/go" {
			http.Redirect(w, r, "/admin/purge?all=1", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body><a href="/list">list</a><a href="/go">go</a></body></html>`))
	}))
	return m, srv
}

// TestSpiderMPADoesNotForwardCookieAcrossHosts 跨主机 302 一律不跟：外部主机既收不到请求，
// 也收不到 --cookie 里的会话凭据。
func TestSpiderMPADoesNotForwardCookieAcrossHosts(t *testing.T) {
	interp := pythonInterp(t)
	var mu sync.Mutex
	var foreign []string
	var foreignCookies []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		foreign = append(foreign, r.URL.RequestURI())
		foreignCookies = append(foreignCookies, r.Header.Get("Cookie"))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html>foreign</html>`))
	}))
	defer other.Close()
	var page *httptest.Server
	page = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/go" {
			// 把 127.0.0.1 换成 localhost：主机名不同，仍指向同一台 mock 之外的服务器。
			http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+"/admin/disable?u=7", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body><a href="/list">list</a><a href="/go">go</a></body></html>`))
	}))
	defer page.Close()
	outDir := t.TempDir()
	pyScript := filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "spider_mpa.py")
	out, err := runScript(t, interp, pyScript, page.URL+"/", outDir, "--max", "20", "--depth", "2",
		"--delay", "0", "--cookie", "SESSION=SECRET123")
	if err != nil {
		t.Fatalf("spider_mpa 退出码非零：%v\n%s", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(foreign) != 0 {
		t.Fatalf("跨主机重定向被打到了外部主机：%v（收到的 Cookie：%v）", foreign, foreignCookies)
	}
	if !strings.Contains(out, "cross-host") {
		t.Fatalf("没有报告被拦住的跨主机重定向：\n%s", out)
	}
}

// TestSpiderMPADoesNotDowngradeToPlainHTTP 钉住 https 入口不能把会话带到明文 HTTP：
// 同主机 http→https 的升级要跟（否则入口空转），但 https→http 的降级必须不跟——
// 页面里的 302 与绝对 http 链接都不得打到明文目标。撤掉降级守卫，明文 mock 就会收到
// 请求（且带着 --cookie 的会话凭据），这条用例随之变红。
// 「http 入口 301 升到 https 之后」的形态由 TestSpiderMPADoesNotDowngradeAfterEntryUpgrade 钉住。
func TestSpiderMPADoesNotDowngradeToPlainHTTP(t *testing.T) {
	interp := pythonInterp(t)
	var mu sync.Mutex
	var plainHits []string
	var plainCookies []string
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		plainHits = append(plainHits, r.URL.RequestURI())
		plainCookies = append(plainCookies, r.Header.Get("Cookie"))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body>plain</body></html>`))
	}))
	defer plain.Close()

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			// 同主机（127.0.0.1）但降级到明文 HTTP。
			http.Redirect(w, r, plain.URL+"/from-redirect", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// 页面里同时放一个指向同主机明文 HTTP 的绝对链接。
		_, _ = w.Write([]byte(`<html><body><a href="/redirect">go</a>` +
			`<a href="` + plain.URL + `/from-link">plain</a></body></html>`))
	}))
	defer tlsSrv.Close()

	outDir := t.TempDir()
	pyScript := filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "spider_mpa.py")
	out, err := runScript(t, interp, pyScript, tlsSrv.URL+"/", outDir, "--max", "20", "--depth", "2",
		"--delay", "0", "--cookie", "SESSION=SECRET123")
	if err != nil {
		t.Fatalf("spider_mpa 退出码非零：%v\n%s", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(plainHits) != 0 {
		t.Fatalf("https→http 降级被跟随，明文目标收到请求：%v（收到的 Cookie：%v）\n%s",
			plainHits, plainCookies, out)
	}
}

// TestSpiderMPADoesNotDowngradeAfterEntryUpgrade 钉住「http 入口 301 升到 https」这个最常见
// 形态下的降级守卫：升级之后的页面实际由 TLS 提供，页面里的相对链接必须按 https 解析并
// 继续用 https 抓，绝对 http 链接同样不入队——否则整站后续都退回明文、把 --cookie 带过去。
// 入队侧若拿队首的旧 http url（而不是跟随后的有效地址）做 urljoin / scheme 判定，明文 mock
// 就会收到 /foo 与 /secret，这条用例随之变红。
func TestSpiderMPADoesNotDowngradeAfterEntryUpgrade(t *testing.T) {
	interp := pythonInterp(t)
	var mu sync.Mutex
	var plainHits []string
	var tlsHits []string
	var tlsSrv *httptest.Server
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		plainHits = append(plainHits, r.URL.RequestURI())
		mu.Unlock()
		if r.URL.Path == "/" {
			// 入口：同主机（127.0.0.1）升级到 https。
			http.Redirect(w, r, tlsSrv.URL+"/", http.StatusMovedPermanently)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body>plain-only</body></html>`))
	}))
	defer plain.Close()

	tlsSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tlsHits = append(tlsHits, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// 一个相对链接 + 一个指向同主机明文 HTTP 的绝对链接。
		_, _ = w.Write([]byte(`<html><body><a href="/foo">rel</a>` +
			`<a href="` + plain.URL + `/secret">plain abs</a></body></html>`))
	}))
	defer tlsSrv.Close()

	outDir := t.TempDir()
	pyScript := filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "spider_mpa.py")
	out, err := runScript(t, interp, pyScript, plain.URL+"/", outDir, "--max", "20", "--depth", "2",
		"--delay", "0", "--cookie", "SESSION=SECRET123")
	if err != nil {
		t.Fatalf("spider_mpa 退出码非零：%v\n%s", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	// 入口本身是 http（操作者给的 base），这一条允许；升级之后不该再有明文请求。
	for _, h := range plainHits {
		if h != "/" {
			t.Fatalf("http 入口升级到 https 之后仍以明文请求 %q（全部明文请求 %v，https 请求 %v）\n%s",
				h, plainHits, tlsHits, out)
		}
	}
	// 相对链接要按 https 继续爬，别把整站丢掉。
	if !strings.Contains(strings.Join(tlsHits, " "), "/foo") {
		t.Fatalf("升级后的相对链接 /foo 没有经 https 抓到（https 请求：%v，明文请求：%v）\n%s",
			tlsHits, plainHits, out)
	}
}

// TestSpiderMPAIncludeFollowsStateChangingLinks --include 是显式放行：命中时应当抓。
func TestSpiderMPAIncludeFollowsStateChangingLinks(t *testing.T) {
	interp := pythonInterp(t)
	m, srv := newMockMPA()
	defer srv.Close()
	outDir := t.TempDir()
	pyScript := filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "spider_mpa.py")
	out, err := runScript(t, interp, pyScript, srv.URL+"/", outDir, "--max", "50", "--depth", "2",
		"--delay", "0", "--include", "approve")
	if err != nil {
		t.Fatalf("spider_mpa 退出码非零：%v\n%s", err, out)
	}
	joined := strings.Join(m.Hits(), " ")
	if !strings.Contains(joined, "/approve") {
		t.Fatalf("--include approve 没有放行 /approve：%v", m.Hits())
	}
	if strings.Contains(joined, "/admin/disable") {
		t.Fatalf("--include 之外的副作用链接仍被请求：%v", m.Hits())
	}
}

// TestSpiderMPAStateChangeRegexIsInScript 防止只改测试不改脚本。
func TestSpiderMPAStateChangeRegexIsInScript(t *testing.T) {
	path := filepath.Join(repoSkillsDir(t), "api-recon", "scripts", "spider_mpa.py")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "STATE_CHANGE") || !strings.Contains(text, "def state_changing(") || !strings.Contains(text, "skipped_side_effect") {
		t.Fatal("spider_mpa.py 缺少状态变更过滤的实现（STATE_CHANGE / state_changing / skipped_side_effect）")
	}
	if !strings.Contains(text, "disable") || !strings.Contains(text, "approve") {
		t.Fatal("状态变更动词表里缺关键词")
	}
}
