package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/poc"
	"github.com/Autumn-27/artex/vulnintel"
)

// 本文件的用例钉住「fofa_scout 的指纹 → 产品 → 离线漏洞库」：路由给 fofa_scout 的测绘意图收尾时，系统按它
// 登记的资产上的产品逐个查离线漏洞库（NVD + CISA KEV），把「先看哪几条」写成一条挂在意图下的事实，与本地
// PoC 的预查（fofa_scout_poc.go）前后脚。同样是确定性的代码、不靠模型自觉。

// viScoutCVEIDs 是每个用例都会写进离线漏洞库的五条（编号用 2099 年段，不与别的用例的数据混）：
// tomcat 四条——7005（CVSS 10.0、在野利用）、7001（9.8、在野利用）、7003（7.5）、7002（5.3）；nginx 一条 7004（8.1）。
var viScoutCVEIDs = []string{"CVE-2099-7001", "CVE-2099-7002", "CVE-2099-7003", "CVE-2099-7004", "CVE-2099-7005"}

// viScoutPocKeys 是每个用例都会写进本地 PoC 库的两条：7001 的验证类（各档位都看得到）、7005 的利用类（SRC 档看不到）。
var viScoutPocKeys = []string{"vi-scout-tomcat-ajp", "vi-scout-tomcat-rce"}

func viScoutSeed(t *testing.T, m *Manager) {
	t.Helper()
	day := func(d int) time.Time { return time.Date(2024, 5, d, 0, 0, 0, 0, time.UTC) }
	tomcat := []vulnintel.Constraint{{Source: "nvd", ProductKey: "apache tomcat", CPEURI: "cpe:2.3:a:apache:tomcat",
		Rules: []vulnintel.Rule{{Affected: true, Op: "range", Start: "9.0.0", StartIncl: true, End: "9.0.31"}}}}
	nginx := []vulnintel.Constraint{{Source: "nvd", ProductKey: "nginx", CPEURI: "cpe:2.3:a:nginx:nginx",
		Rules: []vulnintel.Rule{{Affected: true, Op: "any"}}}}
	recs := []vulnintel.Record{
		{ID: "CVE-2099-7001", Published: day(1), LastModified: day(2), Status: "Analyzed", Summary: "Apache Tomcat AJP 文件读取（Ghostcat）",
			CVSS31Score: 9.8, CVSS31Severity: "CRITICAL", KEVAdded: "2020-03-18", Constraints: tomcat},
		{ID: "CVE-2099-7002", Published: day(2), LastModified: day(2), Status: "Analyzed", Summary: "Tomcat information disclosure",
			CVSS31Score: 5.3, CVSS31Severity: "MEDIUM", Constraints: tomcat},
		{ID: "CVE-2099-7003", Published: day(3), LastModified: day(3), Status: "Analyzed", Summary: "Tomcat request smuggling",
			CVSS31Score: 7.5, CVSS31Severity: "HIGH", Constraints: tomcat},
		{ID: "CVE-2099-7004", Published: day(4), LastModified: day(4), Status: "Analyzed", Summary: "NGINX request smuggling",
			CVSS31Score: 8.1, CVSS31Severity: "HIGH", Constraints: nginx},
		{ID: "CVE-2099-7005", Published: day(5), LastModified: day(5), Status: "Analyzed", Summary: "Apache Tomcat RCE",
			CVSS31Score: 10, CVSS31Severity: "CRITICAL", KEVAdded: "2024-06-01", Constraints: tomcat},
	}
	// cve_products 与 epss 对 cves 没有外键，逐张表删。
	t.Cleanup(func() {
		for _, sql := range []string{
			`DELETE FROM vulnintel.cve_products WHERE cve_id = ANY($1::text[])`,
			`DELETE FROM vulnintel.epss WHERE cve_id = ANY($1::text[])`,
			`DELETE FROM vulnintel.cves WHERE id = ANY($1::text[])`,
		} {
			if _, err := m.pg.Exec(sql, viScoutCVEIDs); err != nil {
				t.Errorf("清理测试用的 CVE（%s）: %v", sql, err)
			}
		}
	})
	if _, err := m.pg.UpsertCVEs(t.Context(), recs); err != nil {
		t.Fatal(err)
	}
	enabled := true
	for _, in := range []poc.Input{
		{Key: viScoutPocKeys[0], Name: "Tomcat AJP 文件读取", CVE: []string{"CVE-2099-7001"}, Category: poc.CategoryVerify,
			Source: poc.SourceManual, Content: "GET /example HTTP/1.1", Enabled: &enabled},
		{Key: viScoutPocKeys[1], Name: "Tomcat RCE 利用", CVE: []string{"CVE-2099-7005"}, Category: poc.CategoryExploit,
			Source: poc.SourceManual, Content: "POST /rce HTTP/1.1", Enabled: &enabled},
	} {
		if _, err := m.pg.CreatePoc(t.Context(), in); err != nil {
			t.Fatalf("建本地 PoC %s：%v", in.Key, err)
		}
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM pocs WHERE key = ANY($1::text[])`, viScoutPocKeys) })
}

// scoutMarkedFacts 取这条意图产出的事实里 payload 带某个标记的那些。
func scoutMarkedFacts(t *testing.T, f *scoutFixture, marker string) []*db.Node {
	t.Helper()
	out := []*db.Node{}
	for _, n := range f.linkedFacts() {
		var payload map[string]json.RawMessage
		if json.Unmarshal(n.Payload, &payload) == nil {
			if _, ok := payload[marker]; ok {
				out = append(out, n)
			}
		}
	}
	return out
}

func TestScoutVulnFact(t *testing.T) {
	term := func(label string, tokens ...string) productTerm { return productTerm{Label: label, Tokens: tokens} }
	cve := func(id string, score float64, kev bool, summary string) *vulnintel.CVE {
		return &vulnintel.CVE{ID: id, CVSS31Score: score, KEV: kev, Summary: summary, KEVAdded: "2024-06-01"}
	}

	t.Run("有 CVE 的产品逐个列出：总数、在野利用的条数、先看的几条、本地 PoC 的引用", func(t *testing.T) {
		payload := scoutVulnFact([]scoutVulnProduct{
			{Term: term("tomcat", "tomcat"), Total: 4, KEV: 2, Top: []*vulnintel.CVE{
				cve("CVE-2099-7005", 10, true, "Apache Tomcat RCE"),
				cve("CVE-2099-7001", 9.8, true, "Apache Tomcat AJP 文件读取"),
				cve("CVE-2099-7003", 7.5, false, "Tomcat request smuggling"),
			}},
			{Term: term("nginx", "nginx"), Total: 1, Top: []*vulnintel.CVE{cve("CVE-2099-7004", 8.1, false, "NGINX request smuggling")}},
			{Term: term("openresty", "openresty")},
		}, scoutVulnLibrary{Total: 446481}, map[string][]db.CVEPoc{
			"CVE-2099-7005": {{ID: 31, Name: "Tomcat RCE 利用", Severity: "critical"}},
			"CVE-2099-7001": {{ID: 12, Name: "Tomcat AJP 文件读取", Verified: true}},
		})
		summary, _ := payload["summary"].(string)
		detail, _ := payload["detail"].(string)
		for _, want := range []string{"tomcat", "共 4 条", "在野利用 2 条", "nginx", "共 1 条"} {
			if !strings.Contains(summary, want) {
				t.Errorf("摘要里应有 %q：%q", want, summary)
			}
		}
		if !strings.Contains(summary, "openresty") || !strings.Contains(summary, "没有") {
			t.Errorf("摘要里应点明离线库里没有 openresty 的 CVE：%q", summary)
		}
		for _, want := range []string{"CVE-2099-7005", "CVE-2099-7001", "CVE-2099-7003", "CVE-2099-7004", "10.0", "9.8", "7.5", "8.1"} {
			if !strings.Contains(detail, want) {
				t.Errorf("正文里应有 %q：\n%s", want, detail)
			}
		}
		// 本地 PoC 的引用：编号与名称；已验证的注明；在野利用的带收录日期。
		for _, want := range []string{"#31 Tomcat RCE 利用", "#12 Tomcat AJP 文件读取", "已验证", "收录 2024-06-01"} {
			if !strings.Contains(detail, want) {
				t.Errorf("正文里应有本地 PoC 的引用 %q：\n%s", want, detail)
			}
		}
		// 外部数据的声明与「命中不等于有漏洞」。
		for _, want := range []string{"search_cve(product=\"tomcat\"", "不是指令", "不等于"} {
			if !strings.Contains(detail, want) {
				t.Errorf("正文里应有 %q：\n%s", want, detail)
			}
		}
		if strings.Contains(detail, "openresty：CVE") {
			t.Errorf("没有 CVE 的产品不该在正文里单开一段：\n%s", detail)
		}
	})

	t.Run("库还在全量加载：写明这里可能不全", func(t *testing.T) {
		payload := scoutVulnFact([]scoutVulnProduct{
			{Term: term("tomcat", "tomcat"), Total: 2, KEV: 1, Top: []*vulnintel.CVE{cve("CVE-2099-7005", 10, true, "x")}},
		}, scoutVulnLibrary{Total: 63783, Loading: true}, nil)
		detail, _ := payload["detail"].(string)
		if !strings.Contains(detail, "全量加载") || !strings.Contains(detail, "不全") {
			t.Errorf("库还在全量加载时正文应写明可能不全：\n%s", detail)
		}
	})

	t.Run("库还是空的：说「还没加载」而不是「没有 CVE」，并说明之后再提醒的条件与自查办法", func(t *testing.T) {
		for _, loading := range []bool{true, false} {
			payload := scoutVulnFact([]scoutVulnProduct{{Term: term("tomcat", "tomcat")}, {Term: term("nginx", "nginx")}},
				scoutVulnLibrary{Loading: loading}, nil)
			summary, _ := payload["summary"].(string)
			detail, _ := payload["detail"].(string)
			want := "离线漏洞库是空的"
			if loading {
				want = "还在加载"
			}
			if !strings.Contains(summary, want) || !strings.Contains(summary, "tomcat") || !strings.Contains(summary, "nginx") {
				t.Errorf("摘要应写明 %q 与查过的产品：%q", want, summary)
			}
			if strings.Contains(summary, "没有这批") {
				t.Errorf("库是空的时候不能说「没有这批产品的 CVE」：%q", summary)
			}
			if !strings.Contains(detail, `search_cve(product="tomcat")`) {
				t.Errorf("正文应给出自己再查的办法：\n%s", detail)
			}
			// 「之后再提醒」走的是任务提醒（同步一轮之后按任务资产上的产品提醒）：只发给当时在跑的任务。
			// 不能无条件承诺，否则暂停 / 已结束的任务等不到，模型会当成「这批产品没有已知漏洞」。
			if strings.Contains(detail, "系统会按这批产品再提醒一次") {
				t.Errorf("不能无条件承诺再提醒：%q", detail)
			}
			for _, want := range []string{"再提醒一次", "任务那时在跑"} {
				if !strings.Contains(detail, want) {
					t.Errorf("正文应说明之后再提醒的前提（%q）：\n%s", want, detail)
				}
			}
		}
	})

	t.Run("库里有东西、查过的产品都没有 CVE：否定事实并指路", func(t *testing.T) {
		payload := scoutVulnFact([]scoutVulnProduct{
			{Term: term("openresty", "openresty")},
			{Term: term("tengine", "tengine")},
		}, scoutVulnLibrary{Total: 446481}, nil)
		summary, _ := payload["summary"].(string)
		detail, _ := payload["detail"].(string)
		for _, want := range []string{"没有", "openresty", "tengine"} {
			if !strings.Contains(summary, want) {
				t.Errorf("否定事实的摘要里应有 %q：%q", want, summary)
			}
		}
		if !strings.Contains(detail, "联网") {
			t.Errorf("否定事实应指路改走联网检索：\n%s", detail)
		}
	})

	t.Run("正文有上限：超长时截断并注明", func(t *testing.T) {
		long := strings.Repeat("很长的描述。", 200) // 1400 个字符，单条就会被截短
		products := make([]scoutVulnProduct, 0, scoutPocMaxProducts)
		for i := range scoutPocMaxProducts {
			name := fmt.Sprintf("product%02d", i)
			products = append(products, scoutVulnProduct{Term: term(name, name), Total: 3, Top: []*vulnintel.CVE{
				cve(fmt.Sprintf("CVE-2099-%02d01", i), 9, false, long),
				cve(fmt.Sprintf("CVE-2099-%02d02", i), 8, false, long),
				cve(fmt.Sprintf("CVE-2099-%02d03", i), 7, false, long),
			}})
		}
		payload := scoutVulnFact(products, scoutVulnLibrary{Total: 100}, nil)
		detail, _ := payload["detail"].(string)
		if n := []rune(detail); !strings.HasSuffix(detail, "）") || !strings.Contains(detail, "已截断") {
			t.Errorf("超长的正文应被截断并注明：%d 个字符，结尾 %q", len(n), string(n[max(len(n)-24, 0):]))
		}
		if n := len([]rune(detail)); n > scoutVulnMaxRunes+60 {
			t.Errorf("截断后的正文应贴近上限 %d：实际 %d 个字符", scoutVulnMaxRunes, n)
		}
	})
}

func TestLinkScoutVulns(t *testing.T) {
	// 建好夹具、写好离线漏洞库的样本、登记资产、走一次钩子，返回夹具与那条带 vuln_intel_link 标记的事实。
	run := func(t *testing.T, profile string, techs ...[]string) (*scoutFixture, *db.Node) {
		t.Helper()
		f := newScoutFixture(t, profile, FofaScoutAgentKey)
		viScoutSeed(t, f.m)
		for _, list := range techs {
			f.addAsset(list...)
		}
		f.e.linkScoutVulns(f.ctx(), f.task, f.intent, f.emit)
		facts := scoutMarkedFacts(t, f, "vuln_intel_link")
		if len(facts) != 1 {
			t.Fatalf("应写出 1 条「测绘产品的已知漏洞」事实，实际 %d 条", len(facts))
		}
		return f, facts[0]
	}

	t.Run("按产品列出先看的 CVE（在野利用的在前、其次 CVSS 高的），带可见的本地 PoC，挂在意图下", func(t *testing.T) {
		// SRC 档看不到利用类的本地 PoC；通用档 2026-12-10 起看得到，见下一个用例。
		f, fact := run(t, "src", []string{"Apache-Tomcat"}, []string{"nginx/1.25.3"})
		if fact.Kind != db.KindFact || fact.Origin != FofaScoutAgentKey || fact.State != "confirmed" {
			t.Fatalf("事实的形态不对：kind=%s origin=%s state=%s", fact.Kind, fact.Origin, fact.State)
		}
		payload, text := factText(t, fact)
		summary, _ := payload["summary"].(string)
		detail, _ := payload["detail"].(string)
		for _, want := range []string{"tomcat", "CVE 共 4 条", "在野利用 2 条", "nginx", "CVE 共 1 条"} {
			if !strings.Contains(summary, want) {
				t.Errorf("摘要里应有 %q：%q", want, summary)
			}
		}
		// tomcat 先看的三条：7005（10.0、KEV）、7001（9.8、KEV）、7003（7.5）；5.3 的 7002 排不进前三。
		at := func(s string) int { return strings.Index(detail, s) }
		if at("CVE-2099-7005") < 0 || at("CVE-2099-7005") >= at("CVE-2099-7001") || at("CVE-2099-7001") >= at("CVE-2099-7003") {
			t.Errorf("tomcat 的三条应按「先看哪个」排（7005、7001、7003）：\n%s", detail)
		}
		if strings.Contains(detail, "CVE-2099-7002") {
			t.Errorf("每个产品最多列 %d 条，5.3 分的那条不该出现：\n%s", scoutVulnPerProduct, detail)
		}
		if !strings.Contains(detail, "CVE-2099-7004") {
			t.Errorf("nginx 的那一条应在正文里：\n%s", detail)
		}
		for _, want := range []string{"Tomcat AJP 文件读取", "search_cve(product=", "不等于"} {
			if !strings.Contains(text, want) {
				t.Errorf("事实里应有 %q：\n%s", want, text)
			}
		}
		if strings.Contains(text, "Tomcat RCE 利用") {
			t.Errorf("SRC 档看不到利用类，事实里不该列它：\n%s", text)
		}
		link, ok := payload["vuln_intel_link"].(map[string]any)
		if !ok || link["intent_id"] != float64(f.intent.ID) {
			t.Errorf("事实应带 vuln_intel_link 标记（记来源意图 %d）：%v", f.intent.ID, payload["vuln_intel_link"])
		}
		if len(f.acts) != 1 || f.acts[0].Kind != "text" || f.acts[0].Summary != summary {
			t.Errorf("应发一条文字活动、摘要同事实：%+v", f.acts)
		}
	})

	t.Run("红队档看得到利用类的本地 PoC", func(t *testing.T) {
		_, fact := run(t, "redteam", []string{"Tomcat"})
		_, text := factText(t, fact)
		if !strings.Contains(text, "Tomcat RCE 利用") {
			t.Fatalf("红队档应列出利用类的本地 PoC：\n%s", text)
		}
	})

	t.Run("重复收尾不重复写", func(t *testing.T) {
		f, _ := run(t, "general", []string{"Tomcat"})
		f.e.linkScoutVulns(f.ctx(), f.task, f.intent, f.emit)
		if facts := scoutMarkedFacts(t, f, "vuln_intel_link"); len(facts) != 1 {
			t.Fatalf("第二次收尾后应还是 1 条，实际 %d 条", len(facts))
		}
		if len(f.acts) != 1 {
			t.Fatalf("第二次收尾不应再发活动，实际发了 %d 条", len(f.acts))
		}
	})

	t.Run("不是路由给 fofa_scout 的意图不写", func(t *testing.T) {
		f := newScoutFixture(t, "general", "worker")
		f.addAsset("Tomcat")
		f.e.linkScoutVulns(f.ctx(), f.task, f.intent, f.emit)
		if facts := scoutMarkedFacts(t, f, "vuln_intel_link"); len(facts) != 0 || len(f.acts) != 0 {
			t.Fatalf("普通 worker 的意图不该写事实、不该发活动：facts=%d acts=%d", len(facts), len(f.acts))
		}
	})

	t.Run("资产上没有指纹（或只剩泛词）不写", func(t *testing.T) {
		f := newScoutFixture(t, "general", FofaScoutAgentKey)
		f.addAsset()
		f.addAsset("SPA")
		f.e.linkScoutVulns(f.ctx(), f.task, f.intent, f.emit)
		if facts := scoutMarkedFacts(t, f, "vuln_intel_link"); len(facts) != 0 || len(f.acts) != 0 {
			t.Fatalf("没有产品词就不该写事实、不该发活动：facts=%d acts=%d", len(facts), len(f.acts))
		}
	})

	t.Run("离线库里有东西、但这批产品都没有 CVE：写一条否定事实并指路", func(t *testing.T) {
		_, fact := run(t, "general", []string{"OpenResty"}, []string{"Tengine"})
		payload, text := factText(t, fact)
		summary, _ := payload["summary"].(string)
		for _, want := range []string{"没有", "openresty", "tengine"} {
			if !strings.Contains(summary, want) {
				t.Errorf("否定事实的摘要里应有 %q：%q", want, summary)
			}
		}
		if !strings.Contains(text, "联网") {
			t.Errorf("否定事实应指路改走联网检索：\n%s", text)
		}
	})

	t.Run("NVD 还在全量加载：事实里写明这里可能不全", func(t *testing.T) {
		f := newScoutFixture(t, "general", FofaScoutAgentKey)
		viScoutSeed(t, f.m)
		if err := f.m.pg.SetSyncState(t.Context(), db.SyncState{Source: "nvd", Phase: "full_load"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM vulnintel.sync_state WHERE source = 'nvd'`) })
		f.addAsset("Tomcat")
		f.e.linkScoutVulns(f.ctx(), f.task, f.intent, f.emit)
		facts := scoutMarkedFacts(t, f, "vuln_intel_link")
		if len(facts) != 1 {
			t.Fatalf("应写出 1 条事实，实际 %d 条", len(facts))
		}
		payload, _ := factText(t, facts[0])
		detail, _ := payload["detail"].(string)
		if !strings.Contains(detail, "全量加载") || !strings.Contains(detail, "不全") {
			t.Errorf("NVD 还在全量加载时正文应写明可能不全：\n%s", detail)
		}
	})

	t.Run("与本地 PoC 的预查各写各的，互不影响", func(t *testing.T) {
		f := newScoutFixture(t, "general", FofaScoutAgentKey)
		f.addAsset("Tomcat")
		f.e.linkScoutPocs(f.ctx(), f.task, f.intent, f.emit)
		f.e.linkScoutVulns(f.ctx(), f.task, f.intent, f.emit)
		if pocs, vulns := scoutMarkedFacts(t, f, "poc_link"), scoutMarkedFacts(t, f, "vuln_intel_link"); len(pocs) != 1 || len(vulns) != 1 {
			t.Fatalf("两种事实应各 1 条：poc_link %d 条、vuln_intel_link %d 条", len(pocs), len(vulns))
		}
	})
}

// TestRunIntentLinksScoutVulns 走真实的 runIntent：worker 经 insert_assets 登记了带指纹的资产、正常收尾之后，
// 事实已经挂在意图下——钩子接在收尾路径上，而不是只在某个入口被人调用。
// TestLinkScoutVulnsGeneralSeesExploitPocs 通用档 2026-12-10 起看得到利用类的本地 PoC（此前只有红队档看得到）。
// 单独成一条用例：夹具的种子按内容认条目，同一条用例里换档再建一次夹具会撞「已存在」。
func TestLinkScoutVulnsGeneralSeesExploitPocs(t *testing.T) {
	f := newScoutFixture(t, "general", FofaScoutAgentKey)
	viScoutSeed(t, f.m)
	f.addAsset("Tomcat")
	f.e.linkScoutVulns(f.ctx(), f.task, f.intent, f.emit)
	facts := scoutMarkedFacts(t, f, "vuln_intel_link")
	if len(facts) != 1 {
		t.Fatalf("应写出 1 条「测绘产品的已知漏洞」事实，实际 %d 条", len(facts))
	}
	_, text := factText(t, facts[0])
	if !strings.Contains(text, "Tomcat RCE 利用") {
		t.Fatalf("通用档应列出利用类的本地 PoC：\n%s", text)
	}
}

func TestRunIntentLinksScoutVulns(t *testing.T) {
	f := newScoutFixture(t, "general", FofaScoutAgentKey)
	viScoutSeed(t, f.m)
	provider := &scoutScriptedProvider{url: f.assetURL(), techs: []string{"Apache-Tomcat"}}
	worker := agent.NewWorker(provider, "scout-test", t.TempDir(), nil, 0, 5)
	if err := f.task.Store.SetIntentState(f.intent.ID, "running"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM assets a USING exploration_anchors ea WHERE ea.asset_id=a.id AND ea.node_id=$1`, f.intent.ID)
	})

	if !f.e.runIntent(f.e.execContextFor(t.Context(), f.task.ID), f.task, FofaScoutSlotName, worker, f.intent, "", "") {
		t.Fatal("runIntent 返回 false")
	}
	facts := scoutMarkedFacts(t, f, "vuln_intel_link")
	if len(facts) != 1 {
		t.Fatalf("收尾后应挂着 1 条「测绘产品的已知漏洞」事实，实际 %d 条", len(facts))
	}
	if _, text := factText(t, facts[0]); !strings.Contains(text, "CVE-2099-7005") {
		t.Fatalf("事实里应有 tomcat 的 CVE-2099-7005：\n%s", text)
	}
}
