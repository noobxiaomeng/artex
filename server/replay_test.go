package server

// Repeater 留档 + 留档记录接口的集成用例（真库，隔离库由 artex-wf.py 指定）。
//
// 约定：发到线上的永远是原文，留档里的才是脱敏后的那一份；留档只在带了 task_id 时发生；
// 带了 task_id 就先过该任务的范围闸门。

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/artex/redact"
)

type replayFixture struct {
	t     *testing.T
	d     *db.DB
	m     *Manager
	s     *Server
	token string
}

func newReplayFixture(t *testing.T) *replayFixture {
	t.Helper()
	d, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	assertIsolatedPostgres(t, d)
	m := &Manager{pg: d, assets: d.Assets(), interceptor: intercept.New(d)}
	s := &Server{m: m, jwtKey: []byte("replay-test-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return &replayFixture{t: t, d: d, m: m, s: s, token: token}
}

// task 建一个挂了档位的任务并登记范围行；profile 为空表示不挂档位的老任务。
func (f *replayFixture) task(profile string, domains ...string) int64 {
	f.t.Helper()
	task, err := f.d.CreateTaskWithOptions("replay fixture", "goal", db.TaskCreateOptions{Profile: profile})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() {
		_, _ = f.d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, strconv.FormatInt(task.ID, 10))
		_ = f.d.DeleteTask(task.ID)
	})
	for _, domain := range domains {
		if _, err := f.d.Exec(`INSERT INTO task_scope(task_id, kind, domain, source) VALUES ($1,'root_domain',$2,'manual')`, task.ID, domain); err != nil {
			f.t.Fatal(err)
		}
	}
	return task.ID
}

func (f *replayFixture) send(payload map[string]any) (int, repeaterSendResponse, string) {
	f.t.Helper()
	payload["use_recording_proxy"] = false
	return repeaterTestSend(f.t, f.s, payload)
}

func (f *replayFixture) do(method, path, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, req)
	return rec
}

func (f *replayFixture) records(taskID string) []db.ReplayRecord {
	f.t.Helper()
	list, _, err := f.d.ListReplays(f.t.Context(), taskID, 200, 0, db.ReplayIDRange{})
	if err != nil {
		f.t.Fatal(err)
	}
	return list
}

// echoServer 起一个回显服务：把收到的 Cookie / Authorization / 正文回出来，并下发一个 Set-Cookie。
func echoServer(t *testing.T) (*httptest.Server, *http.Request) {
	t.Helper()
	var seen http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = *r
		body, _ := io.ReadAll(r.Body)
		seen.Body = io.NopCloser(strings.NewReader(string(body)))
		w.Header().Set("X-Seen-Cookie", r.Header.Get("Cookie"))
		if r.URL.Path != "/nocookie" {
			w.Header().Add("Set-Cookie", "sid=server-secret; Path=/")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"password":"server-echo","len":%d}`, len(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

func TestRepeaterArchiveWithoutTaskDoesNotRecord(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	f := newReplayFixture(t)
	srv, _ := echoServer(t)
	before := len(f.records(""))

	code, out, body := f.send(map[string]any{"method": "GET", "url": srv.URL + "/x", "headers": map[string]string{"Cookie": "sid=secret"}})
	if code != 200 || out.Status != 200 || out.ReplayID != 0 || out.Redacted || out.TaskID != "" {
		t.Fatalf("不带任务：code=%d out=%+v body=%s", code, out, body)
	}
	if got := len(f.records("")); got != before {
		t.Fatalf("不带任务不应留档：之前 %d 条，现在 %d 条", before, got)
	}
}

func TestRepeaterArchiveRecordsSendAndRedacts(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	f := newReplayFixture(t)
	srv, seen := echoServer(t)
	taskID := f.task("general")

	code, out, body := f.send(map[string]any{
		"method": "POST", "url": srv.URL + "/login?user=admin&password=q1",
		"headers": map[string]string{
			"Cookie": "sid=secret", "Authorization": "Bearer tok", "Proxy-Authorization": "Basic zz",
			"Content-Type": "application/x-www-form-urlencoded", "X-Trace": "keep",
		},
		"body": "username=admin&password=p%40ss", "task_id": strconv.FormatInt(taskID, 10),
	})
	if code != 200 || out.Status != 200 || out.Error != "" {
		t.Fatalf("code=%d out=%+v body=%s", code, out, body)
	}
	if out.ReplayID <= 0 || !out.Redacted || out.TaskID != strconv.FormatInt(taskID, 10) {
		t.Fatalf("响应应带回留档编号与脱敏标记：replay_id=%d redacted=%v task_id=%q", out.ReplayID, out.Redacted, out.TaskID)
	}
	// 发到线上的是原文。
	if seen.Header.Get("Cookie") != "sid=secret" || seen.Header.Get("Authorization") != "Bearer tok" {
		t.Fatalf("线上收到的凭据头应是原文：cookie=%q auth=%q", seen.Header.Get("Cookie"), seen.Header.Get("Authorization"))
	}
	if seenRaw, _ := io.ReadAll(seen.Body); string(seenRaw) != "username=admin&password=p%40ss" {
		t.Fatalf("线上收到的正文应是原文：%q", seenRaw)
	}
	if seen.Header.Get("Proxy-Authorization") != "" {
		t.Fatal("Proxy-Authorization 是逐跳头，不应发到线上")
	}

	// 留档里是脱敏后的那一份。
	rec, err := f.d.GetReplay(t.Context(), out.ReplayID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.TaskID != strconv.FormatInt(taskID, 10) || rec.Format != "repeater" || rec.Scheme != "http" || rec.Method != "POST" {
		t.Fatalf("归属与基本字段：%+v", rec)
	}
	if want := srv.URL + "/login?user=admin&password=%5BREDACTED%5D"; rec.URL != want {
		t.Fatalf("留档 URL = %q, want %q", rec.URL, want)
	}
	for name, want := range map[string]string{
		"Cookie": redact.Placeholder, "Authorization": redact.Placeholder, "Proxy-Authorization": redact.Placeholder,
		"Content-Type": "application/x-www-form-urlencoded", "X-Trace": "keep",
	} {
		if rec.ReqHeaders[name] != want {
			t.Fatalf("留档请求头 %s = %q, want %q", name, rec.ReqHeaders[name], want)
		}
	}
	if rec.ReqBody != "username=admin&password=%5BREDACTED%5D" {
		t.Fatalf("留档正文 = %q", rec.ReqBody)
	}
	if rec.Status != 200 || rec.Proto != "HTTP/1.1" || rec.DurationMs < 0 || rec.RespLen != int64(len(`{"password":"server-echo","len":30}`)) {
		t.Fatalf("响应元数据：%+v", rec)
	}
	if rec.RespHeaders["Set-Cookie"] != redact.Placeholder || rec.RespHeaders["X-Seen-Cookie"] != "sid=secret" {
		t.Fatalf("留档响应头：%v", rec.RespHeaders)
	}
	// 响应体不动：正文里的 password 字段可能正是证据。
	if !strings.Contains(rec.RespBody, `"password":"server-echo"`) {
		t.Fatalf("响应体应原样保留：%q", rec.RespBody)
	}
	if !rec.Redacted || rec.Error != "" {
		t.Fatalf("标记位：%+v", rec)
	}
	// 重定向之后的最终地址可能换了路径；它和请求地址一样要脱敏。
	if want := srv.URL + "/login?user=admin&password=%5BREDACTED%5D"; rec.FinalURL != want {
		t.Fatalf("留档的最终地址 = %q, want %q", rec.FinalURL, want)
	}
	if got := len(f.records(strconv.FormatInt(taskID, 10))); got != 1 {
		t.Fatalf("该任务应恰好留 1 条，got %d", got)
	}

	// 请求里没有凭据、但响应下发了 Set-Cookie：请求头原样，只有响应头那一份被脱敏，标记仍为 true。
	code, out, body = f.send(map[string]any{"method": "GET", "url": srv.URL + "/plain", "headers": map[string]string{"Accept": "*/*"}, "task_id": strconv.FormatInt(taskID, 10)})
	if code != 200 || out.ReplayID <= 0 || !out.Redacted {
		t.Fatalf("请求无凭据、响应有 Set-Cookie：code=%d out=%+v body=%s", code, out, body)
	}
	plain, _ := f.d.GetReplay(t.Context(), out.ReplayID)
	if !plain.Redacted || plain.ReqHeaders["Accept"] != "*/*" || plain.ReqHeaders["Cookie"] != "" ||
		plain.RespHeaders["Set-Cookie"] != redact.Placeholder {
		t.Fatalf("只有响应头该被脱敏：%+v", plain)
	}
	// 两头都没有凭据：redacted 为 false，请求头原样。
	code, out, body = f.send(map[string]any{"method": "GET", "url": srv.URL + "/nocookie", "headers": map[string]string{"Accept": "*/*"}, "task_id": strconv.FormatInt(taskID, 10)})
	if code != 200 || out.ReplayID <= 0 || out.Redacted {
		t.Fatalf("无凭据请求：code=%d out=%+v body=%s", code, out, body)
	}
	clean, _ := f.d.GetReplay(t.Context(), out.ReplayID)
	if clean.Redacted || clean.ReqHeaders["Accept"] != "*/*" || clean.ReqHeaders["Cookie"] != "" {
		t.Fatalf("无凭据请求留了不该有的东西：%+v", clean)
	}
}

func TestRepeaterArchiveRecordsFailedSend(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	f := newReplayFixture(t)
	taskID := f.task("general")
	// 一个刚关掉的端口：连得上地址、连不上服务。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://" + ln.Addr().String() + "/"
	_ = ln.Close()

	code, out, body := f.send(map[string]any{"method": "GET", "url": dead, "task_id": strconv.FormatInt(taskID, 10), "timeout_ms": 3000})
	if code != 200 || out.Error == "" || out.ReplayID <= 0 {
		t.Fatalf("发送失败也要留档：code=%d out=%+v body=%s", code, out, body)
	}
	rec, err := f.d.GetReplay(t.Context(), out.ReplayID)
	if err != nil || rec.Error != out.Error || rec.Status != 0 || rec.Method != "GET" || rec.URL != dead {
		t.Fatalf("失败记录：err=%v rec=%+v", err, rec)
	}
}

func TestRepeaterArchiveRejectsUnknownTask(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	f := newReplayFixture(t)
	srv, seen := echoServer(t)

	code, out, body := f.send(map[string]any{"method": "GET", "url": srv.URL + "/x", "task_id": "999999999"})
	if code != 404 || out.ReplayID != 0 {
		t.Fatalf("不存在的任务应回 404：code=%d out=%+v body=%s", code, out, body)
	}
	code, _, body = f.send(map[string]any{"method": "GET", "url": srv.URL + "/x", "task_id": "not-a-number"})
	if code != 400 {
		t.Fatalf("任务号不是数字应回 400：code=%d body=%s", code, body)
	}
	if seen.Method != "" || len(f.records("999999999")) != 0 {
		t.Fatalf("被拒的请求不应发出去、不应留档：seen=%v records=%d", seen.Method, len(f.records("999999999")))
	}
}

func TestRepeaterArchiveScopeGate(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")

	t.Run("范围内放行并留档", func(t *testing.T) {
		f := newReplayFixture(t)
		srv, seen := echoServer(t)
		taskID := f.task("src", "corp.example.test")
		// 连的是本机（回环恒在范围内），Host 头写的是范围内域名：放行。
		code, out, body := f.send(map[string]any{
			"method": "GET", "url": srv.URL + "/x", "headers": map[string]string{"Host": "app.corp.example.test"},
			"task_id": strconv.FormatInt(taskID, 10),
		})
		if code != 200 || out.ReplayID <= 0 || seen.Host != "app.corp.example.test" {
			t.Fatalf("code=%d out=%+v body=%s host=%q", code, out, body, seen.Host)
		}
	})

	t.Run("Host 头在范围外", func(t *testing.T) {
		f := newReplayFixture(t)
		srv, seen := echoServer(t)
		taskID := f.task("src", "corp.example.test")
		// 连范围内、Host 写范围外域名（虚拟主机绕法）：拦。
		code, out, body := f.send(map[string]any{
			"method": "GET", "url": srv.URL + "/x", "headers": map[string]string{"Host": "evil.example"},
			"task_id": strconv.FormatInt(taskID, 10),
		})
		if code != 403 || out.ReplayID != 0 || !strings.Contains(body, "evil.example") {
			t.Fatalf("code=%d out=%+v body=%s", code, out, body)
		}
		if seen.Method != "" || len(f.records(strconv.FormatInt(taskID, 10))) != 0 {
			t.Fatal("被拦的请求不应发出去、不应留档")
		}
	})

	t.Run("Host 头不分大小写", func(t *testing.T) {
		f := newReplayFixture(t)
		srv, seen := echoServer(t)
		taskID := f.task("src", "corp.example.test")
		// net/http 取 Host 头不分大小写，闸门也必须不分：写成 host: 就跳过检查的话，上面那条拦法白拦。
		code, out, body := f.send(map[string]any{
			"method": "GET", "url": srv.URL + "/x", "headers": map[string]string{"hOsT": "evil.example"},
			"task_id": strconv.FormatInt(taskID, 10),
		})
		if code != 403 || out.ReplayID != 0 || !strings.Contains(body, "evil.example") {
			t.Fatalf("code=%d out=%+v body=%s", code, out, body)
		}
		if seen.Method != "" {
			t.Fatal("被拦的请求不应发出去")
		}
		// 大小写不同的两个 Host 头都在范围内：放行。
		code, out, body = f.send(map[string]any{
			"method": "GET", "url": srv.URL + "/x", "headers": map[string]string{"Host": "app.corp.example.test", "host": "corp.example.test"},
			"task_id": strconv.FormatInt(taskID, 10),
		})
		if code != 200 || out.ReplayID <= 0 {
			t.Fatalf("都在范围内应放行：code=%d out=%+v body=%s", code, out, body)
		}
	})

	t.Run("范围外按档位动作", func(t *testing.T) {
		// .invalid 顶级域保证解析不了：被拦的用例根本不该走到拨号；放行的用例拨号必定失败。
		const target = "http://out-of-scope.invalid/"
		itoa := func(id int64) string { return strconv.FormatInt(id, 10) }

		f := newReplayFixture(t)
		deny := f.task("src", "corp.example.test")
		if code, out, body := f.send(map[string]any{"method": "GET", "url": target, "task_id": itoa(deny), "timeout_ms": 2000}); code != 403 || out.ReplayID != 0 {
			t.Fatalf("SRC 档范围外应回 403：code=%d body=%s", code, body)
		}
		ask := f.task("redteam", "corp.example.test")
		if code, out, body := f.send(map[string]any{"method": "GET", "url": target, "task_id": itoa(ask), "timeout_ms": 2000}); code != 403 || out.ReplayID != 0 || !strings.Contains(body, "审批") {
			t.Fatalf("红队档范围外应回 403 并说明没有审批通道：code=%d body=%s", code, body)
		}
		if len(f.records(itoa(deny))) != 0 || len(f.records(itoa(ask))) != 0 {
			t.Fatal("被拦的请求不应留档")
		}

		// 通用档是「仅记录」：照常发送（这里发送失败）、照常留档，并给任务留一条范围外记录。
		record := f.task("general", "corp.example.test")
		code, out, body := f.send(map[string]any{"method": "GET", "url": target, "task_id": itoa(record), "timeout_ms": 3000})
		if code != 200 || out.ReplayID <= 0 || out.Error == "" {
			t.Fatalf("通用档范围外应放行：code=%d out=%+v body=%s", code, out, body)
		}
		var notes int
		if err := f.d.QueryRow(`SELECT count(*) FROM intercept_pending WHERE task_id=$1 AND tool_name='repeater' AND status='allowed' AND reason LIKE '%out-of-scope.invalid%'`, itoa(record)).Scan(&notes); err != nil || notes != 1 {
			t.Fatalf("通用档范围外应恰好留一条记录：notes=%d err=%v", notes, err)
		}
	})

	t.Run("没有可判边界行的任务", func(t *testing.T) {
		const target = "http://out-of-scope.invalid/"
		f := newReplayFixture(t)
		// 通用档、一条范围行都没有：等于没定义边界，放行。
		open := f.task("general")
		if code, out, _ := f.send(map[string]any{"method": "GET", "url": target, "task_id": strconv.FormatInt(open, 10), "timeout_ms": 3000}); code != 200 || out.ReplayID <= 0 {
			t.Fatalf("通用档空范围应放行：code=%d out=%+v", code, out)
		}
		// 红队档要求先登记范围：空范围下落空的目标按越界算。
		closed := f.task("redteam")
		if code, out, _ := f.send(map[string]any{"method": "GET", "url": target, "task_id": strconv.FormatInt(closed, 10), "timeout_ms": 2000}); code != 403 || out.ReplayID != 0 {
			t.Fatalf("红队档空范围应回 403：code=%d out=%+v", code, out)
		}
	})

	t.Run("不挂档位的老任务不判范围", func(t *testing.T) {
		f := newReplayFixture(t)
		srv, seen := echoServer(t)
		legacy := f.task("", "corp.example.test")
		code, out, body := f.send(map[string]any{
			"method": "GET", "url": srv.URL + "/x", "headers": map[string]string{"Host": "evil.example"},
			"task_id": strconv.FormatInt(legacy, 10),
		})
		if code != 200 || out.ReplayID <= 0 || seen.Method != "GET" {
			t.Fatalf("老任务应放行：code=%d out=%+v body=%s", code, out, body)
		}
	})
}

func TestReplayParseEndpoint(t *testing.T) {
	f := newReplayFixture(t)
	req := httptest.NewRequest(http.MethodPost, "/api/replay/parse", strings.NewReader(`{"input":"POST /api/login HTTP/1.1\nHost: app.example.test\nContent-Type: application/json\n\n{\"u\":1}"}`))
	req.Header.Set("Authorization", "Bearer "+f.token)
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var parsed ReplayParsed
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Method != "POST" || parsed.URL != "http://app.example.test/api/login" || parsed.Headers["Host"] != "app.example.test" || parsed.Body != `{"u":1}` {
		t.Fatalf("解析结果：%+v", parsed)
	}
	rec = f.do(http.MethodPost, "/api/replay/parse", `{"input":"   "}`)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "error") {
		t.Fatalf("空输入应回 400：code=%d body=%s", rec.Code, rec.Body.String())
	}
	// 没有令牌：401。
	req = httptest.NewRequest(http.MethodPost, "/api/replay/parse", strings.NewReader(`{"input":"GET / HTTP/1.1\nHost: a.test"}`))
	rec = httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("没有令牌应回 401：code=%d", rec.Code)
	}
}

func TestReplayRecordEndpoints(t *testing.T) {
	f := newReplayFixture(t)
	taskA := f.task("general")
	taskB := f.task("general")
	var ids []int64
	for i, taskID := range []string{strconv.FormatInt(taskA, 10), strconv.FormatInt(taskA, 10), strconv.FormatInt(taskB, 10)} {
		saved, err := f.d.CreateReplay(t.Context(), db.ReplayRecord{
			TaskID: taskID, Format: "repeater", Scheme: "https", Method: "GET", URL: fmt.Sprintf("https://app.example.test/%d", i),
			ReqHeaders: map[string]string{"Host": "app.example.test"}, Status: 200, StatusText: "200 OK", RespHeaders: map[string]string{},
			RespBody: "ok", RespLen: 2, Redacted: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, saved.ID)
	}

	rec := f.do(http.MethodGet, "/api/replay?task_id="+strconv.FormatInt(taskA, 10), "")
	if rec.Code != 200 {
		t.Fatalf("列表：code=%d body=%s", rec.Code, rec.Body.String())
	}
	var list struct {
		Items []map[string]any `json:"items"`
		Total int              `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 2 || len(list.Items) != 2 || list.Items[0]["method"] != "GET" || list.Items[0]["redacted"] != true {
		t.Fatalf("列表内容：%s", rec.Body.String())
	}
	if got, ok := list.Items[0]["created_at"].(string); !ok || got == "" {
		t.Fatalf("列表项应带创建时间：%v", list.Items[0]["created_at"])
	}
	rec = f.do(http.MethodGet, "/api/replay?task_id="+strconv.FormatInt(taskA, 10)+"&ids=not-a-number", "")
	if rec.Code != 400 {
		t.Fatalf("编号过滤不合法应回 400：code=%d", rec.Code)
	}

	rec = f.do(http.MethodGet, "/api/replay/"+strconv.FormatInt(ids[1], 10), "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"redacted":true`) {
		t.Fatalf("单条：code=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = f.do(http.MethodGet, "/api/replay/"+strconv.FormatInt(ids[1], 10)+"x", "")
	if rec.Code != 400 {
		t.Fatalf("编号不合法应回 400：code=%d", rec.Code)
	}
	rec = f.do(http.MethodGet, "/api/replay/"+strconv.FormatInt(1<<40, 10), "")
	if rec.Code != 404 {
		t.Fatalf("不存在的记录应回 404：code=%d", rec.Code)
	}

	rec = f.do(http.MethodDelete, "/api/replay/"+strconv.FormatInt(ids[0], 10), "")
	if rec.Code != 200 {
		t.Fatalf("删除：code=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = f.do(http.MethodDelete, "/api/replay/"+strconv.FormatInt(ids[0], 10), "")
	if rec.Code != 404 {
		t.Fatalf("重复删除应回 404：code=%d", rec.Code)
	}

	rec = f.do(http.MethodPost, "/api/replay/delete", `{"ids":[`+strconv.FormatInt(ids[1], 10)+`]}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"deleted":1`) {
		t.Fatalf("按编号批量删除：code=%d body=%s", rec.Code, rec.Body.String())
	}
	// 三个都空 = 清空全部：拒绝。
	rec = f.do(http.MethodPost, "/api/replay/delete", `{}`)
	if rec.Code != 400 {
		t.Fatalf("不带任何范围的批量删除应回 400：code=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = f.do(http.MethodPost, "/api/replay/delete", `{"ids_range":"abc"}`)
	if rec.Code != 400 {
		t.Fatalf("区间不合法应回 400：code=%d body=%s", rec.Code, rec.Body.String())
	}
	// 按任务清空。
	rec = f.do(http.MethodPost, "/api/replay/delete", `{"task_id":"`+strconv.FormatInt(taskB, 10)+`"}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"deleted":1`) {
		t.Fatalf("按任务清空：code=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(f.records(strconv.FormatInt(taskB, 10))) != 0 {
		t.Fatal("按任务清空后该任务不应再有记录")
	}
}
