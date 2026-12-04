package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/artex/poc"
	"github.com/Autumn-27/artex/redact"
)

// 本文件的用例钉住「已确认的漏洞组一键沉淀为 PoC」：人点按钮即人审批——成员全部已确认 / 已修复的漏洞组，
// 以统一报告为正文写进本地 PoC 库（类别 verify、来源 finding、已验证），之后 search_poc 能检索到；
// 并在归并历史里记一笔。同一个组重复沉淀更新同一条，人工改过的启用 / 已验证不被动。

type casePocFixture struct {
	t     *testing.T
	s     *Server
	task  int64
	ids   []int64
	cid   int64
	asset int64
	key   string
}

// newCasePocFixture 建一个有 3 条上报的漏洞组（成员挂在同一个带指纹的资产上，默认待审）。
// withReport 为 true 时写好统一报告。
func newCasePocFixture(t *testing.T, title string, withReport bool) *casePocFixture {
	t.Helper()
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	assertIsolatedPostgres(t, pg)
	task, err := pg.CreateTask("case poc", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg, assets: pg.Assets()}}
	f := &casePocFixture{t: t, s: s, task: task.ID}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM pocs WHERE key=$1`, f.key)
		_, _ = pg.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_, _ = pg.Exec(`DELETE FROM assets WHERE id=$1`, f.asset)
		_ = pg.DeleteTask(task.ID)
	})
	f.asset, err = pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:          fmt.Sprintf("https://case-poc-%d.example.com/", task.ID),
		Technologies: []string{"Apache-Tomcat"},
		TaskID:       task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, sev := range []string{"high", "medium", "low"} {
		id, err := pg.AddFinding(task.ID, 0, "IDOR", "orders", sev, "same endpoint", "proof "+sev, "worker", []int64{f.asset})
		if err != nil {
			t.Fatal(err)
		}
		f.ids = append(f.ids, id)
	}
	ctx := context.Background()
	if f.cid, err = pg.MergeFindingCase(ctx, task.ID, f.ids, title, "同一类越权", "reporter"); err != nil {
		t.Fatal(err)
	}
	f.key = fmt.Sprintf("case:%d:%d", task.ID, f.cid)
	if withReport {
		c, err := pg.GetFindingCase(f.cid)
		if err != nil || c == nil {
			t.Fatalf("读漏洞组: %+v %v", c, err)
		}
		if err := pg.UpdateFindingCaseReport(ctx, f.cid, c.Version, title, completeFindingReviewReport, "high", "数据可被任意读取"); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *casePocFixture) setStatus(status string, ids ...int64) {
	f.t.Helper()
	if _, err := f.s.m.pg.Exec(`UPDATE findings SET status=$1 WHERE id = ANY($2)`, status, ids); err != nil {
		f.t.Fatal(err)
	}
}

// call 点一次「沉淀为 PoC」，返回解出来的结果、状态码与原始正文。
func (f *casePocFixture) call() (pocAddResult, int, string) {
	f.t.Helper()
	r := httptest.NewRequest("POST", "/", nil)
	r.SetPathValue("id", strconv.FormatInt(f.cid, 10))
	w := httptest.NewRecorder()
	f.s.saveFindingCasePoc(w, r)
	var res pocAddResult
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	return res, w.Code, w.Body.String()
}

func (f *casePocFixture) savedEvents() []db.FindingCaseEvent {
	f.t.Helper()
	events, err := f.s.m.pg.FindingCaseEvents(f.cid)
	if err != nil {
		f.t.Fatal(err)
	}
	out := []db.FindingCaseEvent{}
	for _, e := range events {
		if e.Action == "save_poc" {
			out = append(out, e)
		}
	}
	return out
}

func (f *casePocFixture) entry(id int64) *poc.Entry {
	f.t.Helper()
	e, err := f.s.m.pg.GetPoc(f.t.Context(), id)
	if err != nil || e == nil {
		f.t.Fatalf("读 PoC #%d: %+v %v", id, e, err)
	}
	return e
}

func TestSaveFindingCasePoc(t *testing.T) {
	t.Run("成员全部确认后写入：统一报告作正文，来源 finding、类别 verify、已验证，search_poc 能检索到", func(t *testing.T) {
		const title = "Actuator 未授权访问（CVE-2021-21234）"
		f := newCasePocFixture(t, title, true)
		f.setStatus(db.FindingConfirmed, f.ids...)
		res, code, body := f.call()
		if code != 200 {
			t.Fatalf("状态码 %d：%s", code, body)
		}
		if !res.OK || !res.Inserted || res.Action != "已新增" || res.Source != "finding" ||
			res.Category != poc.CategoryVerify || !res.Verified || res.Name != title || res.ID == 0 || res.Hint == "" {
			t.Fatalf("返回不对：%+v", res)
		}
		e := f.entry(res.ID)
		if e.Key != f.key {
			t.Errorf("身份键应是 %q（同一个组重复沉淀更新同一条）： %q", f.key, e.Key)
		}
		if e.Name != title || e.Severity != "high" || !e.Verified || !e.Enabled || e.Source != "finding" || e.Category != poc.CategoryVerify {
			t.Errorf("元数据不对：%+v", e)
		}
		if !slices.Equal(e.CVE, []string{"CVE-2021-21234"}) {
			t.Errorf("CVE 应从标题里抽出来：%v", e.CVE)
		}
		if e.Product != "apache tomcat" || e.VulnType != "idor" {
			t.Errorf("产品应取成员资产上的指纹、类型取成员的漏洞类：product=%q vuln_type=%q", e.Product, e.VulnType)
		}
		for _, tag := range []string{"finding-case", fmt.Sprintf("task:%d", f.task), "tech:tomcat"} {
			if !slices.Contains(e.Tags, tag) {
				t.Errorf("标签里应有 %q：%v", tag, e.Tags)
			}
		}
		for _, want := range []string{"## 根因分析", "3 条", "orders", "case-poc-", "数据可被任意读取"} {
			if !strings.Contains(e.Content, want) {
				t.Errorf("正文里应有 %q：\n%s", want, e.Content)
			}
		}
		if !strings.Contains(e.Description, "同一类越权") {
			t.Errorf("描述应带上归并依据：%q", e.Description)
		}
		events := f.savedEvents()
		if len(events) != 1 || events[0].Actor != "human" || !strings.Contains(events[0].Reason, fmt.Sprintf("#%d", res.ID)) {
			t.Fatalf("归并历史应记一笔人工「沉淀为 PoC」并带上 PoC 编号：%+v", events)
		}
		var eventIDs []int64
		if err := json.Unmarshal(events[0].FindingIDs, &eventIDs); err != nil || !slices.Equal(eventIDs, f.ids) {
			t.Errorf("事件应带上全部成员 %v：%s（%v）", f.ids, events[0].FindingIDs, err)
		}
		// 之后 search_poc 能按 CVE、产品检索到。
		enabled := true
		for _, filter := range []db.PocFilter{{CVE: "CVE-2021-21234"}, {Product: "tomcat"}, {Tag: "finding-case"}} {
			filter.Enabled = &enabled
			hits, _, err := f.s.m.pg.SearchPocs(t.Context(), filter)
			if err != nil {
				t.Fatal(err)
			}
			found := slices.ContainsFunc(hits, func(p *poc.Entry) bool { return p.ID == res.ID })
			if !found {
				t.Errorf("按 %+v 应检索到这条 PoC：%+v", filter, hits)
			}
		}
	})
	t.Run("CVE 最多带 10 个：标题里的排最前，其次是统一报告里的", func(t *testing.T) {
		const title = "Actuator 未授权访问（CVE-2021-21234）"
		f := newCasePocFixture(t, title, true)
		c, err := f.s.m.pg.GetFindingCase(f.cid)
		if err != nil || c == nil {
			t.Fatalf("读漏洞组: %+v %v", c, err)
		}
		extra := make([]string, 0, 11)
		for i := 1; i <= 11; i++ {
			extra = append(extra, fmt.Sprintf("CVE-2020-%04d", i))
		}
		report := completeFindingReviewReport + "\n\n## 参考编号\n\n" + strings.Join(extra, " ")
		if err := f.s.m.pg.UpdateFindingCaseReport(context.Background(), f.cid, c.Version, title, report, "high", "数据可被任意读取"); err != nil {
			t.Fatal(err)
		}
		f.setStatus(db.FindingConfirmed, f.ids...)
		res, code, body := f.call()
		if code != 200 {
			t.Fatalf("状态码 %d：%s", code, body)
		}
		want := append([]string{"CVE-2021-21234"}, extra[:9]...)
		if got := f.entry(res.ID).CVE; !slices.Equal(got, want) {
			t.Fatalf("CVE = %v，期望标题里的 1 个加统一报告里的前 9 个", got)
		}
	})

	t.Run("再点一次更新同一条；人工改过的启用 / 已验证保留，返回的是库里实际的样子", func(t *testing.T) {
		f := newCasePocFixture(t, "订单越权", true)
		f.setStatus(db.FindingConfirmed, f.ids...)
		first, code, body := f.call()
		if code != 200 {
			t.Fatalf("首次状态码 %d：%s", code, body)
		}
		if _, err := f.s.m.pg.Exec(`UPDATE pocs SET enabled=false, verified=false WHERE id=$1`, first.ID); err != nil {
			t.Fatal(err)
		}
		again, code, body := f.call()
		if code != 200 {
			t.Fatalf("再次状态码 %d：%s", code, body)
		}
		if again.ID != first.ID || again.Inserted || again.Action != "已更新" {
			t.Fatalf("再次沉淀应更新同一条：%+v（首次 #%d）", again, first.ID)
		}
		e := f.entry(again.ID)
		if e.Enabled || e.Verified {
			t.Errorf("人工停用 / 取消已验证不该被再次沉淀改回去：%+v", e)
		}
		if again.Verified {
			t.Errorf("返回应反映库里实际的样子（verified=false）：%+v", again)
		}
		if events := f.savedEvents(); len(events) != 2 {
			t.Errorf("两次沉淀应各记一笔：%d 笔", len(events))
		}
	})

	t.Run("还有未确认的成员时不写，说明差多少", func(t *testing.T) {
		f := newCasePocFixture(t, "订单越权", true)
		f.setStatus(db.FindingConfirmed, f.ids[0])
		_, code, body := f.call()
		if code != 409 || !strings.Contains(body, "2 条") || !strings.Contains(body, "共 3 条") {
			t.Fatalf("应 409 并说明还有 2 条未确认（共 3 条）：code=%d body=%s", code, body)
		}
		if n := f.pocCount(); n != 0 {
			t.Errorf("不该写入 PoC 库，实际 %d 条", n)
		}
		if events := f.savedEvents(); len(events) != 0 {
			t.Errorf("不该记事件：%+v", events)
		}
	})

	t.Run("已修复的成员算已确认", func(t *testing.T) {
		f := newCasePocFixture(t, "订单越权", true)
		f.setStatus(db.FindingConfirmed, f.ids[0])
		f.setStatus(db.FindingFixed, f.ids[1:]...)
		if _, code, body := f.call(); code != 200 {
			t.Fatalf("已确认 + 已修复应能沉淀：code=%d body=%s", code, body)
		}
	})

	t.Run("误报 / 忽略的成员同样挡住", func(t *testing.T) {
		for _, status := range []string{db.FindingFalsePositive, db.FindingIgnored, db.FindingDuplicate, db.FindingPending} {
			t.Run(status, func(t *testing.T) {
				f := newCasePocFixture(t, "订单越权", true)
				f.setStatus(db.FindingConfirmed, f.ids[:2]...)
				f.setStatus(status, f.ids[2])
				if _, code, body := f.call(); code != 409 {
					t.Fatalf("有 %s 的成员时不该沉淀：code=%d body=%s", status, code, body)
				}
				if n := f.pocCount(); n != 0 {
					t.Errorf("不该写入 PoC 库，实际 %d 条", n)
				}
			})
		}
	})

	t.Run("没有统一报告时不写，提示先生成", func(t *testing.T) {
		f := newCasePocFixture(t, "订单越权", false)
		f.setStatus(db.FindingConfirmed, f.ids...)
		_, code, body := f.call()
		if code != 409 || !strings.Contains(body, "统一报告") {
			t.Fatalf("没有统一报告应 409 并提示先生成：code=%d body=%s", code, body)
		}
	})

	t.Run("已解散的组不写", func(t *testing.T) {
		f := newCasePocFixture(t, "订单越权", true)
		f.setStatus(db.FindingConfirmed, f.ids...)
		if _, err := f.s.m.pg.Exec(`UPDATE finding_cases SET active=false WHERE id=$1`, f.cid); err != nil {
			t.Fatal(err)
		}
		if _, code, body := f.call(); code != 409 || !strings.Contains(body, "解散") {
			t.Fatalf("已解散的组应 409：code=%d body=%s", code, body)
		}
	})

	t.Run("不存在的组 404", func(t *testing.T) {
		f := newCasePocFixture(t, "订单越权", true)
		r := httptest.NewRequest("POST", "/", nil)
		r.SetPathValue("id", strconv.FormatInt(f.cid+1000000, 10))
		w := httptest.NewRecorder()
		f.s.saveFindingCasePoc(w, r)
		if w.Code != 404 {
			t.Fatalf("不存在的组应 404：%d %s", w.Code, w.Body)
		}
	})
}

// PoC 库跨任务共用，别的任务的模型经 search_poc 读得到：组标题、统一报告、成员摘要、归并依据里的测试会话
// 与地址上的 token 沉淀前要脱掉，规则与导出相同（凭据头整值换掉、查询串里名字像凭据的参数换值）。
func TestSaveFindingCasePocRedactsCredentials(t *testing.T) {
	const title = "登录态可重放 https://shop.example.com/?token=Title123"
	f := newCasePocFixture(t, title, true)
	f.setStatus(db.FindingConfirmed, f.ids...)
	pg, ctx := f.s.m.pg, context.Background()
	c, err := pg.GetFindingCase(f.cid)
	if err != nil || c == nil {
		t.Fatalf("读漏洞组: %+v %v", c, err)
	}
	report := completeFindingReviewReport + "\n\n## 验证\n\n```http\nGET /api/me?access_token=T0ken123 HTTP/1.1\n" +
		"Host: shop.example.com\nCookie: session=s3cr3t\n```\n\n重置链接：https://shop.example.com/reset?api_key=Key123\n"
	if err := pg.UpdateFindingCaseReport(ctx, f.cid, c.Version, title, report, "high",
		"换个账号仍返回数据 https://shop.example.com/orders?uid=1&token=Reason123"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE finding_cases SET reason=$1 WHERE id=$2`,
		"同一条重放链路 https://shop.example.com/replay?token=Why123", f.cid); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE findings SET summary=$1 WHERE id = ANY($2)`,
		"换个账号仍返回数据：https://shop.example.com/orders?token=Sum123", f.ids); err != nil {
		t.Fatal(err)
	}

	res, code, body := f.call()
	if code != 200 {
		t.Fatalf("沉淀失败：%d %s", code, body)
	}
	entry := f.entry(res.ID)
	fields := map[string]string{
		"名称": entry.Name, "描述": entry.Description, "正文": entry.Content, "响应": body,
	}
	for _, secret := range []string{"s3cr3t", "Title123", "T0ken123", "Key123", "Reason123", "Why123", "Sum123"} {
		for name, text := range fields {
			if strings.Contains(text, secret) {
				t.Errorf("PoC 的%s里带着凭据 %q", name, secret)
			}
		}
	}
	if !strings.Contains(entry.Content, "Cookie: "+redact.Placeholder) {
		t.Errorf("围栏报文里的 Cookie 头应整值换掉，正文：\n%s", entry.Content)
	}
	if !strings.Contains(entry.Content, "access_token=%5BREDACTED%5D") {
		t.Errorf("请求行里名字像凭据的参数应换值，正文：\n%s", entry.Content)
	}
}

func (f *casePocFixture) pocCount() int {
	f.t.Helper()
	var n int
	if err := f.s.m.pg.QueryRow(`SELECT count(*) FROM pocs WHERE key=$1`, f.key).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}
