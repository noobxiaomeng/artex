package db

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/poc"
)

// TestSearchPocsRanksRelevanceOverRecency：带检索条件的查询按相关性排（已验证、带 CVE、严重度、
// 验证类优先），不按更新时间。2026-12-02 需求轴审查 I-4：原先只按 updated_at 倒序，一万多条同批导入时
// 顺序退化成 id 倒序，再导一遍整体翻转，模型拿到的是「最后导入的几条」。
func TestSearchPocsRanksRelevanceOverRecency(t *testing.T) {
	d := pocTestDB(t)
	ctx := context.Background()
	recon, err := d.CreatePoc(ctx, poc.Input{Name: "WordPress plugin detect", Product: "wordpress", Severity: "info", Category: poc.CategoryRecon})
	if err != nil {
		t.Fatal(err)
	}
	rceA, err := d.CreatePoc(ctx, poc.Input{Name: "WordPress A RCE", Product: "wordpress", Severity: "critical", Category: poc.CategoryVerify, CVE: []string{"CVE-2024-0001"}})
	if err != nil {
		t.Fatal(err)
	}
	xss, err := d.CreatePoc(ctx, poc.Input{Name: "WordPress B XSS", Product: "wordpress", Severity: "high", Category: poc.CategoryVerify, VulnType: "xss"})
	if err != nil {
		t.Fatal(err)
	}
	lfi, err := d.CreatePoc(ctx, poc.Input{Name: "WordPress C LFI", Product: "wordpress", Severity: "critical", Category: poc.CategoryVerify, CVE: []string{"CVE-2024-0002"}, VulnType: "lfi"})
	if err != nil {
		t.Fatal(err)
	}
	// 让最不相关的信息收集条目成为「最新更新」的：按旧口径它会排第一。
	if _, err := d.Exec(`UPDATE pocs SET updated_at = now() + interval '1 day' WHERE id = $1`, recon.ID); err != nil {
		t.Fatal(err)
	}

	list, total, err := d.SearchPocs(ctx, PocFilter{Query: "wordpress", Limit: 10})
	if err != nil || total != 4 || len(list) != 4 {
		t.Fatalf("SearchPocs = %d 条（total %d）, %v", len(list), total, err)
	}
	want := []int64{lfi.ID, rceA.ID, xss.ID, recon.ID}
	for i, id := range want {
		if list[i].ID != id {
			names := make([]string, 0, len(list))
			for _, e := range list {
				names = append(names, e.Name)
			}
			t.Fatalf("第 %d 位是 #%d（%s），want #%d；整个顺序 %v", i, list[i].ID, list[i].Name, id, names)
		}
	}

	// 没有检索条件时（管理界面的列表）仍是新的在前。
	if _, err := d.Exec(`UPDATE pocs SET updated_at = $2::timestamptz WHERE id = $1`, recon.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	list, _, err = d.SearchPocs(ctx, PocFilter{Limit: 10})
	if err != nil || list[0].ID != recon.ID {
		t.Fatalf("不带检索条件时应当新的在前，得到 %v, %v", list, err)
	}
}

// TestSearchPocsPutsExactProductFirst：按产品过滤时，产品名恰好等于过滤词的条目排在前面
// （产品词检索是 fofa_scout 收尾与复测上下文的入口，精确匹配比「包含」更可能是要找的）。
func TestSearchPocsPutsExactProductFirst(t *testing.T) {
	d := pocTestDB(t)
	ctx := context.Background()
	plugin, err := d.CreatePoc(ctx, poc.Input{Name: "Grafana plugin detect", Product: "grafana-plugin", Severity: "info", Category: poc.CategoryRecon})
	if err != nil {
		t.Fatal(err)
	}
	exact, err := d.CreatePoc(ctx, poc.Input{Name: "Grafana helper", Product: "grafana", Severity: "low", Category: poc.CategoryVerify})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreatePoc(ctx, poc.Input{Name: "Grafana plugin helper", Product: "grafana plugins", Severity: "low", Category: poc.CategoryVerify}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE pocs SET updated_at = now() + interval '1 day' WHERE id = $1`, plugin.ID); err != nil {
		t.Fatal(err)
	}
	list, total, err := d.SearchPocs(ctx, PocFilter{Product: "grafana", Limit: 10})
	if err != nil || total != 3 {
		t.Fatalf("SearchPocs total = %d, %v", total, err)
	}
	if list[0].ID != exact.ID || list[2].ID != plugin.ID {
		names := make([]string, 0, len(list))
		for _, e := range list {
			names = append(names, e.Name)
		}
		t.Fatalf("产品名精确匹配的应排第一、信息收集的排最后，得到 %v", names)
	}

	// 自由检索词里的词恰好是产品名时同样排前（模型用 query 检索是常态）。
	list, _, err = d.SearchPocs(ctx, PocFilter{Query: "grafana", Limit: 10})
	if err != nil || len(list) != 3 || list[0].ID != exact.ID {
		t.Fatalf("自由检索词等于产品名的应排第一，得到 %v, %v", list, err)
	}
}
