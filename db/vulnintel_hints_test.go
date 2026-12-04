package db

import (
	"slices"
	"testing"
	"time"

	"github.com/Autumn-27/artex/vulnintel"
)

// 本文件的用例走真实库（隔离库 artex_test），钉住「同步一轮之后给任务提醒」要用到的几处存取：
// 按任务取资产指纹、一批 CVE 里挑出该提醒的并排好序、按产品词元反查、task_hints 的去重。

// hintTestTask 建一个任务，用例结束时删掉（task_hints 随任务级联）。
func hintTestTask(t *testing.T, d *DB) *Task {
	t.Helper()
	task, err := d.CreateTask("漏洞提醒", "目标", nil, 0, 0)
	if err != nil {
		t.Fatalf("创建任务: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task
}

func TestTechnologiesByTask(t *testing.T) {
	d := openReproDB(t)
	a, b := hintTestTask(t, d), hintTestTask(t, d)
	var urls []string
	// add 写一个资产并挂到给的任务上；同一个地址再写一次会并进原资产（任务、指纹都并）。
	add := func(url string, techs []string, taskIDs ...int64) {
		t.Helper()
		if !slices.Contains(urls, url) {
			urls = append(urls, url)
		}
		for _, id := range taskIDs {
			if _, err := d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{URL: url, Technologies: techs, TaskID: id}); err != nil {
				t.Fatalf("写入资产 %s: %v", url, err)
			}
		}
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM assets WHERE url = ANY($1::text[])`, urls); err != nil {
			t.Errorf("清理测试资产: %v", err)
		}
	})
	add("https://hint-a1.example.com/", []string{"Tomcat 8.5.38", "nginx/1.25.3"}, a.ID)
	add("https://hint-a2.example.com/", []string{"Tomcat 8.5.38", " Apache-Tomcat ", "", "  "}, a.ID)
	add("https://hint-shared.example.com/", []string{"Redis"}, a.ID, b.ID)
	add("https://hint-b1.example.com/", []string{"OpenResty"}, b.ID)

	all, err := d.Assets().TechnologiesByTask(a.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	// 出现它的资产多的排前面；同数的先后看库的排序规则，只比集合。
	if len(all) == 0 || all[0] != "Tomcat 8.5.38" {
		t.Fatalf("两个资产带 Tomcat 8.5.38，它该排第一：%q", all)
	}
	if rest := all[1:]; !slices.Equal(rest, []string{"Apache-Tomcat", "Redis", "nginx/1.25.3"}) &&
		!slices.Equal(rest, []string{"Apache-Tomcat", "nginx/1.25.3", "Redis"}) {
		t.Fatalf("其余应是没有首尾空白的 Redis、nginx/1.25.3、Apache-Tomcat（空项丢掉）：%q", rest)
	}
	limited, err := d.Assets().TechnologiesByTask(a.ID, 2)
	if err != nil || !slices.Equal(limited, all[:2]) {
		t.Fatalf("limit=2 应是不限结果的前两条：limited=%q err=%v all=%q", limited, err, all)
	}
	shared, err := d.Assets().TechnologiesByTask(b.ID, 0)
	if err != nil || !slices.Equal(shared, []string{"OpenResty", "Redis"}) {
		t.Fatalf("任务 b 名下只有自己的资产与共用的那个：%q err=%v", shared, err)
	}
	if none, err := d.Assets().TechnologiesByTask(999999999, 0); err != nil || none == nil || len(none) != 0 {
		t.Fatalf("没有资产的任务给空切片：none=%#v err=%v", none, err)
	}
}

// hintCVEs 写一批 CVSS 各不相同的 CVE：8001 / 8007 / 8003 在野利用（8003 没有分），其余只看分。
func hintCVEs(t *testing.T, d *DB) {
	t.Helper()
	recs := []vulnintel.Record{
		viRecord("CVE-2099-8001", "kev 9.8", "tomcat"),
		viRecord("CVE-2099-8002", "7.5", "nginx"),
		viRecord("CVE-2099-8003", "kev unscored", "redis"),
		viRecord("CVE-2099-8004", "9.0", "tomcat"),
		viRecord("CVE-2099-8005", "8.9", "tomcat"),
		viRecord("CVE-2099-8006", "10.0", "nginx"),
		viRecord("CVE-2099-8007", "kev 9.8 high epss", "tomcat"),
		viRecord("CVE-2099-8008", "multi-word products", "apache tomcat", "red hat enterprise linux"),
		viRecord("CVE-2099-8009", "no products"),
	}
	recs[1].CVSS31Score, recs[3].CVSS31Score, recs[4].CVSS31Score = 7.5, 9.0, 8.9
	recs[5].CVSS31Score, recs[2].CVSS31Score = 10.0, 0
	recs[7].CVSS31Score, recs[8].CVSS31Score = 5.0, 5.0
	for _, i := range []int{0, 2, 6} {
		recs[i].KEVAdded = "2024-05-01"
	}
	if _, err := d.UpsertCVEs(t.Context(), recs); err != nil {
		t.Fatal(err)
	}
	// 8001 与 8007 同为在野利用、同为 9.8：EPSS 高的在前。
	rows := []vulnintel.EPSSRow{{CVE: "CVE-2099-8001", Score: 0.1}, {CVE: "CVE-2099-8007", Score: 0.9}}
	if err := d.ApplyEPSS(t.Context(), rows, time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
}

var hintAllIDs = []string{
	"CVE-2099-8001", "CVE-2099-8002", "CVE-2099-8003", "CVE-2099-8004", "CVE-2099-8005",
	"CVE-2099-8006", "CVE-2099-8007", "CVE-2099-8008", "CVE-2099-8009", "CVE-2099-9999",
}

func TestNotableCVEIDs(t *testing.T) {
	d := vulnintelTestDB(t)
	hintCVEs(t, d)
	cases := []struct {
		name    string
		minCVSS float64
		ids     []string
		want    []string
	}{
		{name: "缺省阈值 9.0：在野利用的全要（没分的也要），其余要 CVSS 不低于 9.0 的", minCVSS: 9.0, ids: hintAllIDs,
			want: []string{"CVE-2099-8007", "CVE-2099-8001", "CVE-2099-8003", "CVE-2099-8006", "CVE-2099-8004"}},
		{name: "阈值调低后中等分的进来", minCVSS: 7.0, ids: hintAllIDs,
			want: []string{"CVE-2099-8007", "CVE-2099-8001", "CVE-2099-8003", "CVE-2099-8006", "CVE-2099-8004",
				"CVE-2099-8005", "CVE-2099-8002"}},
		{name: "阈值 10：在野利用的照样要", minCVSS: 10, ids: hintAllIDs,
			want: []string{"CVE-2099-8007", "CVE-2099-8001", "CVE-2099-8003", "CVE-2099-8006"}},
		{name: "只看给的那些编号", minCVSS: 0, ids: []string{"CVE-2099-8002", "CVE-2099-8005"},
			want: []string{"CVE-2099-8005", "CVE-2099-8002"}},
		{name: "给的编号库里没有", minCVSS: 9.0, ids: []string{"CVE-2099-9999"}, want: []string{}},
		{name: "空批", minCVSS: 9.0, ids: nil, want: []string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := d.NotableCVEIDs(t.Context(), c.ids, c.minCVSS)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, c.want) {
				t.Fatalf("结果不对：\n got %q\nwant %q", got, c.want)
			}
		})
	}
}

func TestCVEsByIDs(t *testing.T) {
	d := vulnintelTestDB(t)
	hintCVEs(t, d)
	got, err := d.CVEsByIDs(t.Context(), []string{"CVE-2099-8003", "CVE-2099-9999", "CVE-2099-8001"})
	if err != nil {
		t.Fatal(err)
	}
	// 顺序跟着入参走；库里没有的编号跳过；带 EPSS 分数。
	if len(got) != 2 || got[0].ID != "CVE-2099-8003" || got[1].ID != "CVE-2099-8001" {
		t.Fatalf("应按入参顺序给两条：%+v", got)
	}
	if got[0].Summary != "kev unscored" || !got[0].KEV || got[0].KEVAdded != "2024-05-01" || got[0].CVSS31Score != 0 {
		t.Fatalf("8003 应是没分、在野利用的：%+v", got[0])
	}
	if got[1].CVSS31Score != 9.8 || got[1].EPSS != 0.1 {
		t.Fatalf("8001 应带 CVSS 9.8、EPSS 0.1：%+v", got[1])
	}
	if none, err := d.CVEsByIDs(t.Context(), nil); err != nil || len(none) != 0 {
		t.Fatalf("空批给空：none=%v err=%v", none, err)
	}
}

func TestCVEsForProducts(t *testing.T) {
	d := vulnintelTestDB(t)
	hintCVEs(t, d)
	cases := []struct {
		name   string
		tokens []string
		ids    []string
		want   map[string][][]string
	}{
		{name: "词元有交集的 CVE，各产品的词元全给", tokens: []string{"tomcat"}, ids: hintAllIDs,
			want: map[string][][]string{
				"CVE-2099-8001": {{"tomcat"}}, "CVE-2099-8004": {{"tomcat"}}, "CVE-2099-8005": {{"tomcat"}},
				"CVE-2099-8007": {{"tomcat"}}, "CVE-2099-8008": {{"apache", "tomcat"}, {"red", "hat", "enterprise", "linux"}},
			}},
		{name: "多个词元：有任一交集就行", tokens: []string{"nginx", "tomcat"}, ids: hintAllIDs,
			want: map[string][][]string{
				"CVE-2099-8001": {{"tomcat"}}, "CVE-2099-8002": {{"nginx"}}, "CVE-2099-8004": {{"tomcat"}},
				"CVE-2099-8005": {{"tomcat"}}, "CVE-2099-8006": {{"nginx"}}, "CVE-2099-8007": {{"tomcat"}},
				"CVE-2099-8008": {{"apache", "tomcat"}, {"red", "hat", "enterprise", "linux"}},
			}},
		{name: "只在给的编号里找", tokens: []string{"nginx", "tomcat"}, ids: []string{"CVE-2099-8002", "CVE-2099-8003"},
			want: map[string][][]string{"CVE-2099-8002": {{"nginx"}}}},
		{name: "词元对不上就没有", tokens: []string{"openresty"}, ids: hintAllIDs, want: map[string][][]string{}},
		{name: "没有词元", tokens: nil, ids: hintAllIDs, want: map[string][][]string{}},
		{name: "没有编号", tokens: []string{"tomcat"}, ids: nil, want: map[string][][]string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := d.CVEsForProducts(t.Context(), c.tokens, c.ids)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(c.want) {
				t.Fatalf("条数不对：got %v\nwant %v", got, c.want)
			}
			for id, want := range c.want {
				if !slices.EqualFunc(got[id], want, slices.Equal[[]string, string]) {
					t.Fatalf("%s 的产品词元不对：got %v want %v", id, got[id], want)
				}
			}
		})
	}
}

func TestTaskHintsNewAndMark(t *testing.T) {
	d := vulnintelTestDB(t)
	a, b := hintTestTask(t, d), hintTestTask(t, d)
	ctx := t.Context()
	if got, err := d.TaskHintsNew(ctx, a.ID, []string{"CVE-2099-8001", "CVE-2099-8002"}); err != nil || !slices.Equal(got,
		[]string{"CVE-2099-8001", "CVE-2099-8002"}) {
		t.Fatalf("头一回都算新的，保持顺序：got=%q err=%v", got, err)
	}
	if err := d.TaskHintsMark(ctx, a.ID, []string{"CVE-2099-8001"}); err != nil {
		t.Fatal(err)
	}
	// 提醒过的不再出现；没提醒过的还在原来的位置上；重复给的只留一个。
	if got, err := d.TaskHintsNew(ctx, a.ID, []string{"CVE-2099-8003", "CVE-2099-8001", "CVE-2099-8002", "CVE-2099-8002"}); err != nil ||
		!slices.Equal(got, []string{"CVE-2099-8003", "CVE-2099-8002"}) {
		t.Fatalf("提醒过的 8001 不该再出现：got=%q err=%v", got, err)
	}
	if err := d.TaskHintsMark(ctx, a.ID, []string{"CVE-2099-8001", "CVE-2099-8002"}); err != nil {
		t.Fatalf("重复记不报错: %v", err)
	}
	if got, err := d.TaskHintsNew(ctx, a.ID, []string{"CVE-2099-8001", "CVE-2099-8002"}); err != nil || len(got) != 0 {
		t.Fatalf("都提醒过了应是空：got=%q err=%v", got, err)
	}
	// 各记各的：任务 b 没被提醒过。
	if got, err := d.TaskHintsNew(ctx, b.ID, []string{"CVE-2099-8001"}); err != nil || !slices.Equal(got, []string{"CVE-2099-8001"}) {
		t.Fatalf("任务 b 名下 8001 还算新的：got=%q err=%v", got, err)
	}
	if err := d.TaskHintsMark(ctx, a.ID, nil); err != nil {
		t.Fatalf("空批不报错: %v", err)
	}
	if got, err := d.TaskHintsNew(ctx, a.ID, nil); err != nil || len(got) != 0 {
		t.Fatalf("空批给空：got=%q err=%v", got, err)
	}
	if err := d.TaskHintsMark(ctx, 999999999, []string{"CVE-2099-8001"}); err == nil {
		t.Fatal("任务不存在时报错，不悄悄吞掉")
	}
}
