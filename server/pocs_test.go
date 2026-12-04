package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/poc"
)

// PoC 知识库接口的用例：增删改查与检索、统计、导入根目录、上传 / JSON 导入（真库，隔离库由 artex-wf.py 指定）。
// 目录导入的用例在 poc_import_test.go；两个文件共用这里的夹具。
//
// 约定：同身份（同名称同正文）只能有一条；同步导入里解析不了的文件逐个报出来，不影响别的。

type pocFixture struct {
	*replayFixture
	root, outside string
}

// newPocFixture 把导入根目录指到一个临时目录（只有它里面的目录能导入）；outside 是根目录外的另一个临时目录。
func newPocFixture(t *testing.T) *pocFixture {
	t.Helper()
	f := &pocFixture{replayFixture: newReplayFixture(t)}
	f.root = t.TempDir()
	f.outside = t.TempDir()
	t.Setenv("ARTEX_POC_IMPORT_DIRS", f.root)
	if _, err := f.d.Exec(`DELETE FROM pocs`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.d.Exec(`DELETE FROM pocs`) })
	return f
}

// call 发一个带令牌的请求（上传要自己拼请求头，所以和 do 分开）。
func (f *pocFixture) call(req *http.Request) *httptest.ResponseRecorder {
	f.t.Helper()
	req.Header.Set("Authorization", "Bearer "+f.token)
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, req)
	return rec
}

func (f *pocFixture) entry(rec *httptest.ResponseRecorder) poc.Entry {
	f.t.Helper()
	var e poc.Entry
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		f.t.Fatalf("响应不是一条 PoC：%v %s", err, rec.Body.String())
	}
	return e
}

func (f *pocFixture) count() int {
	f.t.Helper()
	var n int
	if err := f.d.QueryRow(`SELECT count(*) FROM pocs`).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *pocFixture) keys() []string {
	f.t.Helper()
	rows, err := f.d.Query(`SELECT key FROM pocs ORDER BY key`)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	keys := []string{}
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			f.t.Fatal(err)
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	return keys
}

// pocJobView 是任务接口的返回形状（照 JSON 解，不依赖内部的类型）。
type pocJobView struct {
	ID         string              `json:"id"`
	Path       string              `json:"path"`
	State      string              `json:"state"`
	Scanned    int                 `json:"scanned"`
	Files      int                 `json:"files"`
	Inserted   int                 `json:"inserted"`
	Updated    int                 `json:"updated"`
	Failed     int                 `json:"failed"`
	Truncated  bool                `json:"truncated"`
	Formats    map[string]int      `json:"formats"`
	Errors     []map[string]string `json:"errors"`
	Error      string              `json:"error"`
	StartedAt  time.Time           `json:"started_at"`
	FinishedAt *time.Time          `json:"finished_at"`
}

func (f *pocFixture) importJob(id string) (pocJobView, int) {
	f.t.Helper()
	rec := f.do(http.MethodGet, "/api/pocs/import-jobs/"+id, "")
	var job pocJobView
	if rec.Code != http.StatusOK {
		return job, rec.Code
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &job); err != nil {
		f.t.Fatalf("任务响应不是 JSON：%v %s", err, rec.Body.String())
	}
	return job, rec.Code
}

// startImport 发起一次目录导入并等它结束。
func (f *pocFixture) startImport(path string) pocJobView {
	f.t.Helper()
	body, err := json.Marshal(map[string]string{"path": path})
	if err != nil {
		f.t.Fatal(err)
	}
	rec := f.do(http.MethodPost, "/api/pocs/import-dir", string(body))
	if rec.Code != http.StatusAccepted {
		f.t.Fatalf("发起目录导入应 202，got %d %s", rec.Code, rec.Body.String())
	}
	started := struct {
		ID string `json:"id"`
	}{}
	if err := json.Unmarshal(rec.Body.Bytes(), &started); err != nil || started.ID == "" {
		f.t.Fatalf("发起目录导入的响应里没有任务号：%s", rec.Body.String())
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		job, code := f.importJob(started.ID)
		if code != http.StatusOK {
			f.t.Fatalf("查不到任务 %s：%d", started.ID, code)
		}
		if job.State != "running" {
			return job
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("目录导入 30 秒没结束：%+v", job)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func pocTestTemplate(id, name string) []byte {
	return []byte("id: " + id + "\ninfo:\n  name: " + name +
		"\n  author: test\n  severity: high\n  tags: test\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/{{id}}\"\n")
}

func pocWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// makeJunction 在 Windows 上建一个目录联接（junction），不需要管理员权限。不是 Windows、或建不成时返回 false。
func makeJunction(t *testing.T, link, target string) bool {
	t.Helper()
	if runtime.GOOS != "windows" {
		return false
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Logf("mklink /J 没建成，跳过目录联接的用例：%v %s", err, out)
		return false
	}
	// 先摘掉联接，再轮到 TempDir 清理，免得清理时顺着联接删到目标里去。
	t.Cleanup(func() { _ = os.Remove(link) })
	return true
}

// ---- 上传 / JSON 导入 ----

func TestPocImportJSONAndUpload(t *testing.T) {
	f := newPocFixture(t)
	type outcome struct {
		Inserted, Updated, Failed int
		Errors                    []struct{ File, Error string }
	}
	read := func(rec *httptest.ResponseRecorder) outcome {
		t.Helper()
		var out outcome
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("导入响应不是 JSON：%v %s", err, rec.Body.String())
		}
		return out
	}

	// JSON 条目：数组、{pocs:[...]} 都行；同步导入；按「名称 + 正文」认身份，重复的是更新。
	body := `[{"name":"json a","content":"GET /a"},{"name":"json b","content":"GET /b"}]`
	if rec := f.do(http.MethodPost, "/api/pocs/import", body); rec.Code != http.StatusOK {
		t.Fatalf("JSON 导入：%d %s", rec.Code, rec.Body.String())
	} else if out := read(rec); out.Inserted != 2 || out.Updated != 0 || out.Failed != 0 {
		t.Fatalf("JSON 导入：%+v", out)
	}
	if rec := f.do(http.MethodPost, "/api/pocs/import", body); rec.Code != http.StatusOK {
		t.Fatalf("JSON 再导入：%d %s", rec.Code, rec.Body.String())
	} else if out := read(rec); out.Inserted != 0 || out.Updated != 2 {
		t.Fatalf("JSON 再导入应全是更新：%+v", out)
	}
	// 非法的条目逐条报出来，不影响别的。
	if rec := f.do(http.MethodPost, "/api/pocs/import",
		`[{"name":"   ","content":"x"},{"name":"json c","content":"GET /c"}]`); rec.Code != http.StatusOK {
		t.Fatalf("带非法条目的导入：%d %s", rec.Code, rec.Body.String())
	} else if out := read(rec); out.Inserted != 1 || out.Failed != 1 || len(out.Errors) != 1 || out.Errors[0].Error == "" {
		t.Fatalf("带非法条目的导入：%+v", out)
	}
	if rec := f.do(http.MethodPost, "/api/pocs/import", `not json`); rec.Code != http.StatusBadRequest {
		t.Fatalf("不是 JSON 应 400，got %d", rec.Code)
	}
	// 条数有上限：超了整批不收，一条都不入库（同步导入不能被一个超大请求占住）。
	entries := []string{}
	for i := range pocImportEntriesMax + 1 {
		entries = append(entries, fmt.Sprintf(`{"name":"cap %d","content":"y"}`, i))
	}
	if rec := f.do(http.MethodPost, "/api/pocs/import", "["+strings.Join(entries, ",")+"]"); rec.Code != http.StatusBadRequest {
		t.Fatalf("条数超过上限应 400，got %d %s", rec.Code, rec.Body.String())
	}
	if n := f.count(); n != 3 {
		t.Fatalf("超上限的那批不应入库，库里却有 %d 条", n)
	}

	// 上传：文件名带路径时只取文件名；多个文件、字段名叫 files 或 file 都收。
	upload := func(field, filename string, content []byte) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		part, err := mw.CreateFormFile(field, filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(content); err != nil {
			t.Fatal(err)
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/pocs/import", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		return f.call(req)
	}
	tpl := pocTestTemplate("uploaded-template", "Uploaded Template")
	rec := upload("files", `..\..\..\evil\CVE-9999-0001.yaml`, tpl)
	if rec.Code != http.StatusOK || read(rec).Inserted != 1 {
		t.Fatalf("上传：%d %s", rec.Code, rec.Body.String())
	}
	var key, name string
	var content string
	if err := f.d.QueryRow(`SELECT key, name, content FROM pocs WHERE source='nuclei'`).Scan(&key, &name, &content); err != nil {
		t.Fatal(err)
	}
	if key != "nuclei:uploaded-template" || name != "Uploaded Template" || content != string(tpl) {
		t.Fatalf("上传的条目应按内容解析、不按文件名：%q %q", key, name)
	}
	rec = upload("file", "big.txt", []byte(strings.Repeat("a", poc.MaxContentBytes+1)))
	if rec.Code != http.StatusOK {
		t.Fatalf("上传超大文件：%d %s", rec.Code, rec.Body.String())
	}
	if out := read(rec); out.Inserted != 0 || out.Failed != 1 || !strings.Contains(out.Errors[0].Error, "字节") {
		t.Fatalf("超过上限的文件应记一条失败：%+v", out)
	}
	// 文件个数也有上限：超了整批不收。
	savedFiles := pocImportFilesMax
	pocImportFilesMax = 2
	t.Cleanup(func() { pocImportFilesMax = savedFiles })
	before := f.count()
	var many bytes.Buffer
	mwMany := multipart.NewWriter(&many)
	for _, filename := range []string{"1.txt", "2.txt", "3.txt"} {
		part, err := mwMany.CreateFormFile("files", filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write([]byte("body of " + filename)); err != nil {
			t.Fatal(err)
		}
	}
	if err := mwMany.Close(); err != nil {
		t.Fatal(err)
	}
	manyReq := httptest.NewRequest(http.MethodPost, "/api/pocs/import", &many)
	manyReq.Header.Set("Content-Type", mwMany.FormDataContentType())
	if rec := f.call(manyReq); rec.Code != http.StatusBadRequest || f.count() != before {
		t.Fatalf("文件个数超过上限应 400 且一条都不入库：got %d %s count=%d", rec.Code, rec.Body.String(), f.count())
	}
	// 一个文件都没有：400。
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/pocs/import", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if rec := f.call(req); rec.Code != http.StatusBadRequest {
		t.Fatalf("没有文件的上传应 400，got %d", rec.Code)
	}
}

// ---- 增删改查、统计、导入根目录 ----

func TestPocEndpointsCRUD(t *testing.T) {
	f := newPocFixture(t)
	base := "/api/pocs"

	// 没带令牌：401。
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, base, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("没带令牌应 401，got %d", rec.Code)
	}

	rec = f.do(http.MethodPost, base, `{"name":"手工条目","content":"GET /x","tags":["a","b"],"cve":"CVE-2021-44228"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("新建：%d %s", rec.Code, rec.Body.String())
	}
	created := f.entry(rec)
	if created.ID == 0 || created.Key == "" || !created.Enabled || created.Verified || len(created.Tags) != 2 || len(created.CVE) != 1 {
		t.Fatalf("新建的条目：%+v", created)
	}
	// 同名称同正文是同一个身份：409；空名称：400。
	if rec := f.do(http.MethodPost, base, `{"name":"手工条目","content":"GET /x"}`); rec.Code != http.StatusConflict {
		t.Fatalf("重复应 409，got %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.do(http.MethodPost, base, `{"name":"   "}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("空名称应 400，got %d", rec.Code)
	}
	path := base + "/" + strconv.FormatInt(created.ID, 10)
	if rec := f.do(http.MethodGet, path, ""); rec.Code != http.StatusOK || f.entry(rec).Name != "手工条目" {
		t.Fatalf("读取：%d %s", rec.Code, rec.Body.String())
	}
	if rec := f.do(http.MethodGet, base+"/999999999", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("不存在的条目应 404，got %d", rec.Code)
	}

	// PATCH 只改给了的那一项。
	if rec := f.do(http.MethodPatch, path, `{"enabled":false}`); rec.Code != http.StatusOK {
		t.Fatalf("PATCH：%d %s", rec.Code, rec.Body.String())
	} else if e := f.entry(rec); e.Enabled || e.Verified || e.Category != "" || e.Name != "手工条目" {
		t.Fatalf("只改 enabled：%+v", e)
	}
	if rec := f.do(http.MethodPatch, path, `{"category":"exploit","verified":true}`); rec.Code != http.StatusOK {
		t.Fatalf("PATCH：%d %s", rec.Code, rec.Body.String())
	} else if e := f.entry(rec); e.Category != "exploit" || !e.Verified || e.Enabled {
		t.Fatalf("改类别与已验证：%+v", e)
	}
	if rec := f.do(http.MethodPatch, path, `{"category":"weapon"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("不认识的类别应 400，got %d", rec.Code)
	}
	if rec := f.do(http.MethodPatch, path, `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("什么都没给应 400，got %d", rec.Code)
	}

	// 列表与检索：默认不带正文；筛选项生效。
	if rec := f.do(http.MethodPost, base, `{"name":"另一条","content":"POST /y","severity":"high"}`); rec.Code != http.StatusCreated {
		t.Fatalf("新建第二条：%d %s", rec.Code, rec.Body.String())
	}
	type listResponse struct {
		Pocs   []poc.Entry `json:"pocs"`
		Total  int         `json:"total"`
		Limit  int         `json:"limit"`
		Offset int         `json:"offset"`
	}
	list := func(query string) (listResponse, int) {
		t.Helper()
		rec := f.do(http.MethodGet, base+query, "")
		var out listResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out, rec.Code
	}
	if out, code := list("?q=手工"); code != http.StatusOK || out.Total != 1 || len(out.Pocs) != 1 || out.Pocs[0].Content != "" || out.Pocs[0].ID != created.ID {
		t.Fatalf("检索：%d %+v", code, out)
	}
	if out, _ := list("?q=手工&content=1"); len(out.Pocs) != 1 || out.Pocs[0].Content != "GET /x" {
		t.Fatalf("content=1 应带正文：%+v", out.Pocs)
	}
	if out, code := list("?enabled=0"); code != http.StatusOK || out.Total != 1 {
		t.Fatalf("enabled=0：%d %+v", code, out)
	}
	if out, code := list("?enabled=1"); code != http.StatusOK || out.Total != 1 {
		t.Fatalf("enabled=1：%d %+v", code, out)
	}
	if out, code := list("?category=exploit"); code != http.StatusOK || out.Total != 1 {
		t.Fatalf("category=exploit：%d %+v", code, out)
	}
	// 「未标注」筛得中：参数带了但值是空的，就是只要没写这一项的（与类别同一个约定）。
	// 手工建的两条都没有严重度与类型；来源后端默认记成 manual，所以按「来源未标注」筛是空的。
	for query, want := range map[string]int{"?severity=": 1, "?vuln_type=": 2, "?source=": 0} {
		if out, code := list(query); code != http.StatusOK || out.Total != want {
			t.Fatalf("「%s」应只要没标注的：want %d，got %d %+v", query, want, code, out)
		}
	}
	if out, code := list("?severity="); code != http.StatusOK || len(out.Pocs) != 1 || out.Pocs[0].Name != "手工条目" {
		t.Fatalf("severity= 应只剩没标严重度的「手工条目」：%d %+v", code, out)
	}
	if out, code := list("?limit=1&offset=1"); code != http.StatusOK || out.Total != 2 || len(out.Pocs) != 1 || out.Limit != 1 || out.Offset != 1 {
		t.Fatalf("分页：%d %+v", code, out)
	}
	if rec := f.do(http.MethodGet, base+"?enabled=maybe", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("enabled 不是布尔值应 400，got %d", rec.Code)
	}
	if rec := f.do(http.MethodGet, base+"?limit=abc", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("limit 不是整数应 400，got %d", rec.Code)
	}

	// PUT 整体替换；enabled / verified 没给就保留原值（这里是关、已验证——都是人做的决定）。
	if rec := f.do(http.MethodPut, path, `{"name":"改名","content":"新正文"}`); rec.Code != http.StatusOK {
		t.Fatalf("PUT：%d %s", rec.Code, rec.Body.String())
	} else if e := f.entry(rec); e.Name != "改名" || e.Content != "新正文" || e.Enabled || e.Category != "" || !e.Verified {
		t.Fatalf("PUT 之后：%+v", e)
	}
	// 显式取消才改回去。
	if rec := f.do(http.MethodPut, path, `{"name":"改名","content":"新正文","verified":false}`); rec.Code != http.StatusOK {
		t.Fatalf("PUT：%d %s", rec.Code, rec.Body.String())
	} else if e := f.entry(rec); e.Verified {
		t.Fatalf("显式 verified=false 应取消已验证：%+v", e)
	}
	if rec := f.do(http.MethodDelete, path, ""); rec.Code != http.StatusOK {
		t.Fatalf("删除：%d %s", rec.Code, rec.Body.String())
	}
	if rec := f.do(http.MethodDelete, path, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("再删应 404，got %d", rec.Code)
	}
	if rec := f.do(http.MethodGet, path, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("删掉后应 404，got %d", rec.Code)
	}
}

func TestPocStatsAndImportRoots(t *testing.T) {
	f := newPocFixture(t)
	if rec := f.do(http.MethodPost, "/api/pocs", `{"name":"a","content":"x","severity":"high"}`); rec.Code != http.StatusCreated {
		t.Fatalf("新建：%d %s", rec.Code, rec.Body.String())
	}
	rec := f.do(http.MethodGet, "/api/pocs/stats", "")
	var stats struct {
		Total       int            `json:"total"`
		Enabled     int            `json:"enabled"`
		Verified    int            `json:"verified"`
		BySeverity  map[string]int `json:"by_severity"`
		SearchIndex string         `json:"search_index"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("统计：%d %s", rec.Code, rec.Body.String())
	}
	if stats.Total != 1 || stats.Enabled != 1 || stats.Verified != 0 || stats.BySeverity["high"] != 1 || stats.SearchIndex == "" {
		t.Fatalf("统计：%+v", stats)
	}

	// 导入根目录：报出配置的根目录在不在；不在的不替人建。
	rec = f.do(http.MethodGet, "/api/pocs/import-roots", "")
	var roots []struct {
		Path   string `json:"path"`
		Exists bool   `json:"exists"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &roots); err != nil || rec.Code != http.StatusOK || len(roots) != 1 {
		t.Fatalf("导入根目录：%d %s", rec.Code, rec.Body.String())
	}
	if roots[0].Path == "" || !roots[0].Exists {
		t.Fatalf("导入根目录：%+v", roots)
	}
	missing := filepath.Join(t.TempDir(), "not-created")
	t.Setenv("ARTEX_POC_IMPORT_DIRS", f.root+string(os.PathListSeparator)+missing)
	rec = f.do(http.MethodGet, "/api/pocs/import-roots", "")
	roots = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &roots); err != nil || len(roots) != 2 || roots[1].Exists {
		t.Fatalf("不存在的导入根目录：%s", rec.Body.String())
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("不存在的导入根目录不应被自动建出来（stat err=%v）", err)
	}
}
