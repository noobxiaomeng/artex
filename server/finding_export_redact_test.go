package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 导出脱敏：漏洞导出的每种格式、单条导出、任务报告，带出系统之前把凭据换掉；响应正文原样；
// 显式 redact=0 才原样导出，响应头如实标出。库里的原文不动。

// exportSecrets 是夹具里埋的凭据：脱敏导出的任何位置都不该再出现它们。
// namesecret 埋在 finding 的 name（标题）里：md/src/csv 的标题、json 的 name、md-zip 的条目名、
// src 的「漏洞地址」都取自 Name，导出前必须一起脱。
var exportSecrets = []string{
	"secret-cookie", "secret-token", "qsecret", "secret-pass", "sumsecret", "evtoken", "rsecret", "rcookie",
	"namesecret", "classsecret",
}

func seedSecretExchange(t *testing.T, s *Server, id string) {
	t.Helper()
	tdb := s.m.traffic.DB()
	reqHead := "POST /login?token=qsecret HTTP/1.1\r\nHost: app.example.test\r\nCookie: sid=secret-cookie\r\n" +
		"Authorization: Bearer secret-token\r\nContent-Type: application/x-www-form-urlencoded\r\n"
	reqBody := "user=admin&password=secret-pass"
	respHead := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: sid=secret-cookie2; Path=/\r\n"
	respBody := `{"token":"leaked-token","user":"admin"}`
	if _, err := tdb.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,1,'app.example.test','POST','/','http://app.example.test/login?token=qsecret',200,'application/json',?,?,'')`, id, len(reqBody), len(respBody)); err != nil {
		t.Fatal(err)
	}
	if _, err := tdb.Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,?,?,?,?)`, id, []byte(reqHead), []byte(respHead), []byte(reqBody), []byte(respBody)); err != nil {
		t.Fatal(err)
	}
}

type exportFixture struct {
	*Server
	request  func(string, string, string) *httptest.ResponseRecorder
	finding  *db.RecordedFinding
	taskID   int64
	expID    int64
	respBody string
}

func newExportFixture(t *testing.T) *exportFixture {
	t.Helper()
	s, f, request := trafficEvidenceServer(t)
	ctx := context.Background()
	seedSecretExchange(t, s, "secret-flow")
	list, err := s.evidenceStore().Bind(ctx, f.FindingID, []db.TrafficRef{{TrafficID: "secret-flow", Role: "proof"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Bindings) != 1 {
		t.Fatalf("绑定数量：%d", len(list.Bindings))
	}
	// 正文里的原样凭据在入库前就该被看到：先确认夹具确实带着它们（否则下面的「不出现」是空话）。
	snap := list.Bindings[0].Snapshot
	if !strings.Contains(snap.ReqHead, "sid=secret-cookie") || snap.ReqLen == 0 {
		t.Fatalf("夹具的请求头不对：%q", snap.ReqHead)
	}
	const evidence = "curl -s https://app.example.test/api -H 'Authorization: Bearer evtoken'"
	const report = "## 概述\n\n详情。\n\n## 复现步骤\n\n```http\nGET /x?token=rsecret HTTP/1.1\nCookie: sid=rcookie\n```\n"
	// name / vulnclass 也埋凭据：导出标题取自它们（md/src/csv 标题、json 的 name、md-zip 条目名）。
	const name = "个人数据泄露 https://app.example.test/me?token=namesecret"
	const vulnclass = "IDOR https://app.example.test/o?token=classsecret"
	if _, err = s.m.pg.Exec(`UPDATE findings SET name=$5, vulnclass=$6, summary=$2, evidence=$3, report=$4, report_evidence_version=evidence_version WHERE id=$1`,
		f.FindingID, "访问 https://app.example.test/me?token=sumsecret 后返回个人数据", evidence, report, name, vulnclass); err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.Exec(`UPDATE findings SET intake_status='eligible' WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	fx := &exportFixture{Server: s, request: request, finding: f, respBody: `{"token":"leaked-token","user":"admin"}`}
	if err = s.m.pg.QueryRow(`SELECT id, exploration_id FROM tasks WHERE id=(SELECT task_id FROM findings WHERE id=$1)`, f.FindingID).Scan(&fx.taskID, &fx.expID); err != nil {
		t.Fatal(err)
	}
	return fx
}

// assertNoSecrets 在一份导出内容里找夹具埋的凭据；found 给出实际看到的内容方便定位。
func assertNoSecrets(t *testing.T, where, content string) {
	t.Helper()
	for _, secret := range exportSecrets {
		if strings.Contains(content, secret) {
			t.Fatalf("%s 里带着凭据 %q：%s", where, secret, content)
		}
	}
}

func (f *exportFixture) get(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := f.request("GET", path, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s：%d %s", path, rec.Code, rec.Body.String())
	}
	return rec
}

func zipEntry(t *testing.T, raw []byte, name string) string {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("不是合法的 zip：%v", err)
	}
	for _, entry := range reader.File {
		if entry.Name == name {
			r, err := entry.Open()
			if err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			if _, err = buf.ReadFrom(r); err != nil {
				t.Fatal(err)
			}
			return buf.String()
		}
	}
	t.Fatalf("证据包里没有 %s", name)
	return ""
}

func TestFindingExportMarkdownRedacted(t *testing.T) {
	f := newExportFixture(t)
	base := "/api/exploration/findings/" + strconv.FormatInt(f.finding.FindingID, 10)

	rec := f.get(t, base+"/export.md")
	body := rec.Body.String()
	assertNoSecrets(t, "单条导出", body)
	for _, want := range []string{"[REDACTED]", "token=%5BREDACTED%5D", exportRedactionNotice} {
		if !strings.Contains(body, want) {
			t.Fatalf("单条导出里应有 %q：%s", want, body)
		}
	}
	if got := rec.Header().Get("X-ARTEX-Redacted"); got != "1" {
		t.Fatalf("响应头应标出已脱敏：%q", got)
	}

	// 显式 redact=0：原样带出，响应头也如实标出。（单条导出本来就不带流量包头与正文，
	// 这里核对的是摘要、证据、详细报告里的原文。）
	raw := f.get(t, base+"/export.md?redact=0")
	if !strings.Contains(raw.Body.String(), "token=sumsecret") || !strings.Contains(raw.Body.String(), "Bearer evtoken") ||
		strings.Contains(raw.Body.String(), "[REDACTED]") || raw.Header().Get("X-ARTEX-Redacted") != "0" {
		t.Fatalf("redact=0 应原样导出：%s", raw.Body.String())
	}

	// 库里的原文没动。
	saved, err := f.Server.m.pg.GetFinding(f.finding.FindingID)
	if err != nil || saved == nil {
		t.Fatalf("读漏洞：%v", err)
	}
	assertContains(t, saved.Evidence, "Bearer evtoken", "库里的证据原文")
	assertContains(t, saved.Report, "sid=rcookie", "库里的详细报告")
}

func assertContains(t *testing.T, content, want, where string) {
	t.Helper()
	if !strings.Contains(content, want) {
		t.Fatalf("%s 应包含 %q：%q", where, want, content)
	}
}

func TestFindingsExportFormatsRedacted(t *testing.T) {
	f := newExportFixture(t)
	id := strconv.FormatInt(f.finding.FindingID, 10)
	export := "/api/exploration/findings/export?scope=selected&ids=" + id + "&format="

	for _, format := range []string{"md-single", "src", "csv", "json"} {
		rec := f.get(t, export+format)
		assertNoSecrets(t, format+" 导出", rec.Body.String())
		// 地址里的占位符是百分号编码的（%5BREDACTED%5D），其余位置是 [REDACTED]。
		if !strings.Contains(rec.Body.String(), "[REDACTED]") && !strings.Contains(rec.Body.String(), "%5BREDACTED%5D") {
			t.Fatalf("%s 导出里应有脱敏占位：%s", format, rec.Body.String())
		}
		if got := rec.Header().Get("X-ARTEX-Redacted"); got != "1" {
			t.Fatalf("%s：响应头应标出已脱敏：%q", format, got)
		}
		raw := f.get(t, export+format+"&redact=0")
		if !strings.Contains(raw.Body.String(), "sumsecret") || !strings.Contains(raw.Body.String(), "namesecret") {
			t.Fatalf("%s：redact=0 应原样导出（含标题里的凭据）：%s", format, raw.Body.String())
		}
	}
}

func TestFindingsEvidenceZipRedacted(t *testing.T) {
	f := newExportFixture(t)
	id := strconv.FormatInt(f.finding.FindingID, 10)
	rec := f.get(t, "/api/exploration/findings/export?scope=selected&ids="+id+"&format=md-zip")
	var bindingID int64
	if err := f.Server.m.pg.QueryRow(`SELECT id FROM finding_traffic_bindings WHERE finding_id=$1 ORDER BY id LIMIT 1`, f.finding.FindingID).Scan(&bindingID); err != nil {
		t.Fatal(err)
	}
	prefix := fmt.Sprintf("evidence/%s/%d/", id, bindingID)

	// md-zip 的条目名取自 Name（标题）：标题里的凭据不能出现在条目名里。
	reader, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("不是合法的 zip：%v", err)
	}
	for _, entry := range reader.File {
		assertNoSecrets(t, "md-zip 条目名 "+entry.Name, entry.Name)
	}

	manifest := zipEntry(t, rec.Body.Bytes(), prefix+"manifest.json")
	var parsed struct {
		Redacted bool `json:"redacted"`
		Snapshot struct {
			URL      string `json:"url"`
			ReqHead  string `json:"req_head"`
			RespHead string `json:"resp_head"`
		} `json:"snapshot"`
	}
	if err := json.Unmarshal([]byte(manifest), &parsed); err != nil {
		t.Fatalf("manifest 不是 JSON：%v %s", err, manifest)
	}
	assertNoSecrets(t, "manifest", manifest)
	if !parsed.Redacted || parsed.Snapshot.URL != "http://app.example.test/login?token=%5BREDACTED%5D" {
		t.Fatalf("manifest：%s", manifest)
	}

	requestHTTP := zipEntry(t, rec.Body.Bytes(), prefix+"request.http")
	assertNoSecrets(t, "request.http", requestHTTP)
	assertContains(t, requestHTTP, "Cookie: [REDACTED]", "request.http")
	assertContains(t, requestHTTP, "password=%5BREDACTED%5D", "request.http")
	assertContains(t, zipEntry(t, rec.Body.Bytes(), prefix+"request.bin"), "user=admin&password=%5BREDACTED%5D", "request.bin")

	// 响应只脱头；正文可能正是漏洞的证据，原样带出。
	responseHTTP := zipEntry(t, rec.Body.Bytes(), prefix+"response.http")
	assertNoSecrets(t, "response.http", responseHTTP)
	assertContains(t, responseHTTP, "Set-Cookie: [REDACTED]", "response.http")
	assertContains(t, responseHTTP, "leaked-token", "response.http")
	if got := zipEntry(t, rec.Body.Bytes(), prefix+"response.bin"); got != f.respBody {
		t.Fatalf("response.bin 应原样：%q", got)
	}
	assertContains(t, zipEntry(t, rec.Body.Bytes(), exportZipNoticeName), "已脱敏", "导出说明")

	// redact=0：证据包原样，没有说明文件，manifest 没有标记。
	raw := f.get(t, "/api/exploration/findings/export?scope=selected&ids="+id+"&format=md-zip&redact=0")
	assertContains(t, zipEntry(t, raw.Body.Bytes(), prefix+"request.http"), "sid=secret-cookie", "原样证据包")
	if strings.Contains(zipEntry(t, raw.Body.Bytes(), prefix+"manifest.json"), `"redacted"`) {
		t.Fatal("原样导出的 manifest 不应有 redacted 标记")
	}
	reader, err = zip.NewReader(bytes.NewReader(raw.Body.Bytes()), int64(raw.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range reader.File {
		if entry.Name == exportZipNoticeName {
			t.Fatal("原样导出不应带导出说明")
		}
	}
}

func TestTaskReportRedacted(t *testing.T) {
	f := newExportFixture(t)
	ctx := context.Background()
	if _, err := f.Server.evidenceStore().Record(ctx, db.RecordFindingInput{
		TaskID: f.taskID, ExplorationID: f.expID, Worker: "test", VulnClass: "TEST",
		Name: "带凭据的报告 https://app.example.test/x?token=namesecret", Severity: "high",
		Summary:  "访问 https://app.example.test/me?token=sumsecret 后返回个人数据",
		Evidence: "curl -s https://app.example.test/api -H 'Authorization: Bearer evtoken'",
	}, nil); err != nil {
		t.Fatal(err)
	}
	path := "/api/report?task=" + strconv.FormatInt(f.taskID, 10)
	rec := f.get(t, path)
	assertNoSecrets(t, "任务报告", rec.Body.String())
	assertContains(t, rec.Body.String(), "带凭据的报告", "任务报告")
	if got := rec.Header().Get("X-ARTEX-Redacted"); got != "1" {
		t.Fatalf("响应头应标出已脱敏：%q", got)
	}
	raw := f.get(t, path+"&redact=0").Body.String()
	assertContains(t, raw, "Bearer evtoken", "原样任务报告")
	// 标题行取自节点 payload 的 name：原样导出时它必须还在（否则上面的「不出现」是空话）。
	assertContains(t, raw, "namesecret", "原样任务报告标题")
}

func TestRedactHelpers(t *testing.T) {
	// redactExchange：请求脱头与正文；响应只脱头；二进制正文不动；没改动时原样返回同一份。
	head, body := redactExchange("POST /login HTTP/1.1\r\nCookie: a=b\r\nContent-Type: application/x-www-form-urlencoded\r\n", []byte("u=a&password=s"))
	if strings.Contains(head, "a=b") || string(body) != "u=a&password=%5BREDACTED%5D" {
		t.Fatalf("请求：%q %q", head, body)
	}
	respHead, respBody := redactExchange("HTTP/1.1 200 OK\r\nSet-Cookie: a=b\r\n", []byte(`{"password":"x"}`))
	if !strings.Contains(respHead, "[REDACTED]") || string(respBody) != `{"password":"x"}` {
		t.Fatalf("响应：%q %q", respHead, respBody)
	}
	binary := []byte{0, 1, 255, '\n', '\r', '\n', 'x'}
	if gotHead, gotBody := redactExchange("HTTP/1.1 200 OK\r\n", binary); gotHead != "HTTP/1.1 200 OK\r\n" || !bytes.Equal(gotBody, binary) {
		t.Fatalf("没改动时应原样：%q %v", gotHead, gotBody)
	}

	// redactNodePayload：没有可脱的内容时 ok 为 false（payload 原样用，不重新格式化数字）。
	if _, ok := redactNodePayload([]byte(`{"severity":"high","cvss4_score":8.10,"summary":"普通描述"}`)); ok {
		t.Fatal("没有凭据时不应改写 payload")
	}
	// name / vulnclass 也脱：任务报告的标题行取自它们。
	payload, ok := redactNodePayload([]byte(`{"name":"泄露 https://a.test/n?token=abc","vulnclass":"IDOR https://a.test/c?token=def","summary":"见 https://a.test/x?token=abc","evidence":{"poc":"Cookie: a=b"},"cvss4_score":8.10}`))
	if !ok {
		t.Fatal("有凭据时应改写 payload")
	}
	assertNoSecrets(t, "节点 payload", string(payload))
	if strings.Contains(string(payload), "token=abc") || strings.Contains(string(payload), "token=def") || !strings.Contains(string(payload), `"cvss4_score":8.1`) {
		t.Fatalf("节点 payload：%s", payload)
	}
}
