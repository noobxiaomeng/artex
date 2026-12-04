package db

import (
	"encoding/json"
	"strings"
	"testing"
)

// 发现的关联 CVE 与「在野利用」标记（路线 3.8 的 a 档）：登记时把编号存下来、回包里就带着 KEV 标记；
// 之后各处读出来（详情、分页列表）都带这三样；KEV 标记跟着离线漏洞库走——后来进了目录，读出来就是真的。
func TestFindingCVEAndKEV(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	tk, err := d.CreateTask("finding cve", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	// 离线漏洞库里放两条：一条在 KEV 目录里，一条不在。用完按前缀删。
	_, err = d.Exec(`INSERT INTO vulnintel.cves (id, published_at, last_modified, summary, kev, kev_added)
VALUES ('CVE-2099-9301', now() - interval '2 days', now() - interval '1 day', 'kev one', true, '2099-01-02'),
       ('CVE-2099-9302', now() - interval '2 days', now() - interval '1 day', 'plain one', false, '')`)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM vulnintel.cves WHERE id LIKE 'CVE-2099-93%'`)
	es := d.Exploration(tk.ExplorationID)
	record := func(cve string) *RecordedFinding {
		t.Helper()
		out, err := es.RecordFinding(t.Context(), RecordFindingInput{
			TaskID: tk.ID, VulnClass: "TEST", Severity: "high", Summary: "cve " + cve, Evidence: "$ curl -s https://a.test/x", Worker: "fixture", CVE: cve,
		})
		if err != nil {
			t.Fatalf("登记带 cve=%q 的漏洞: %v", cve, err)
		}
		return out
	}

	// 在野利用的：回包里编号是大写规范形，带着 KEV 标记与收录日期。
	kev := record("cve-2099-9301")
	if kev.CVE != "CVE-2099-9301" || kev.KEV == nil || !*kev.KEV || kev.KEVAdded != "2099-01-02" {
		t.Fatalf("在野利用的 CVE 应回 cve=%q kev=%v added=%q", kev.CVE, kev.KEV, kev.KEVAdded)
	}
	// 不在目录里的：有编号，标记明写成 false。
	plain := record("CVE-2099-9302")
	if plain.CVE != "CVE-2099-9302" || plain.KEV == nil || *plain.KEV || plain.KEVAdded != "" {
		t.Fatalf("不在目录里的 CVE 应回 cve=%q kev=%v added=%q", plain.CVE, plain.KEV, plain.KEVAdded)
	}
	// 没给编号的：三样都空。
	none := record("")
	if none.CVE != "" || none.KEV != nil || none.KEVAdded != "" {
		t.Fatalf("没给 cve 时三样都该空：%q %v %q", none.CVE, none.KEV, none.KEVAdded)
	}
	// 编号形态不对的：拒绝这一笔（agent 层已经先规范过，这里是 db 层兜底，与 severity 的校验同一个位置）。
	if _, err := es.RecordFinding(t.Context(), RecordFindingInput{
		TaskID: tk.ID, VulnClass: "TEST", Severity: "high", Summary: "bad", Evidence: "x", Worker: "fixture", CVE: "CVE-1",
	}); err == nil || !strings.Contains(err.Error(), "CVE") {
		t.Fatalf("编号形态不对应拒绝：err=%v", err)
	}

	// 详情、分页列表都带出来。
	got, err := d.GetFinding(kev.FindingID)
	if err != nil || got == nil || got.CVE != "CVE-2099-9301" || !got.KEV || got.KEVAdded != "2099-01-02" {
		t.Fatalf("详情应带出 cve / kev / kev_added：err=%v got=%+v", err, got)
	}
	page, _, err := d.ListFindingsPage(FindingFilter{}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[int64]*DBFinding{}
	for _, f := range page {
		byID[f.ID] = f
	}
	if f := byID[plain.FindingID]; f == nil || f.CVE != "CVE-2099-9302" || f.KEV {
		t.Fatalf("列表里不在目录里的那条：%+v", f)
	}
	if f := byID[none.FindingID]; f == nil || f.CVE != "" || f.KEV || f.KEVAdded != "" {
		t.Fatalf("列表里没给编号的那条：%+v", f)
	}
	// 仪表盘汇总、报告、沉淀 PoC 走的是另一条扫描（scanFindings）：同样带出来。
	all, err := d.ListFindings(500)
	if err != nil {
		t.Fatal(err)
	}
	var listed *DBFinding
	for _, f := range all {
		if f.ID == kev.FindingID {
			listed = f
		}
	}
	if listed == nil || listed.CVE != "CVE-2099-9301" || !listed.KEV || listed.KEVAdded != "2099-01-02" {
		t.Fatalf("ListFindings 里在野利用的那条应带 cve / kev / kev_added：%+v", listed)
	}

	// 标记跟着库走：这条 CVE 后来进了目录（比如下一次 KEV 回填），不改发现表也读得出标记。
	if _, err := d.Exec(`UPDATE vulnintel.cves SET kev = true, kev_added = '2099-03-04' WHERE id = 'CVE-2099-9302'`); err != nil {
		t.Fatal(err)
	}
	if got, err = d.GetFinding(plain.FindingID); err != nil || got == nil || !got.KEV || got.KEVAdded != "2099-03-04" {
		t.Fatalf("进了目录之后应读出标记：err=%v got=%+v", err, got)
	}

	// 探索图里这条发现的节点也带着编号（规划者看图时知道它是哪条 CVE）。
	payloadOf := func(nodeID int64) map[string]any {
		t.Helper()
		node, err := es.GetNode(nodeID)
		if err != nil || node == nil || node.Kind != KindFinding {
			t.Fatalf("读发现的节点 %d：err=%v node=%+v", nodeID, err, node)
		}
		payload := map[string]any{}
		if err := json.Unmarshal(node.Payload, &payload); err != nil {
			t.Fatalf("解发现节点 %d 的 payload：%v", nodeID, err)
		}
		return payload
	}
	if payload := payloadOf(kev.NodeID); payload["cve"] != "CVE-2099-9301" {
		t.Fatalf("发现节点的 payload 应带 cve：%v", payload)
	}
	if _, has := payloadOf(none.NodeID)["cve"]; has {
		t.Fatalf("没给编号时 payload 不该出现 cve")
	}
}
