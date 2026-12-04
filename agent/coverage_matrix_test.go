package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func matrixIntent(id int64, state, summary string, assets []int64, yields int) db.CoverageIntentRecord {
	payload, _ := json.Marshal(map[string]any{"summary": summary})
	return db.CoverageIntentRecord{ID: id, State: state, Payload: payload, AssetIDs: assets, Yields: yields}
}

func matrixAssets() []db.CoverageScopeAsset {
	return []db.CoverageScopeAsset{
		{ID: 1, Type: "subdomain", Label: "a.example", Tested: true},
		{ID: 2, Type: "subdomain", Label: "b.example"},
		{ID: 3, Type: "endpoint", Label: "c.example/api"},
		{ID: 4, Type: "ip", Label: "10.0.0.4"},
	}
}

func dimensionRow(m *CoverageMatrix, id string) CoverageDimensionSummary {
	for _, row := range m.ByDimension {
		if row.Dimension == id {
			return row
		}
	}
	return CoverageDimensionSummary{}
}

// 意图状态 → 格子状态：running / open（含 paused）/ done（终态且有产出）/ zero_yield（终态无产出）。
func TestIntentCoverageStatus(t *testing.T) {
	cases := []struct {
		state  string
		yields int
		want   string
	}{
		{"running", 0, "running"},
		{"open", 0, "open"},
		{"paused", 0, "open"},
		{"done", 0, "zero_yield"},
		{"done", 2, "done"},
		{"blocked", 0, "zero_yield"},
		{"exhausted", 1, "done"},
		{"stopped", 0, "zero_yield"},
		{"weird", 3, ""},
	}
	for _, tc := range cases {
		if got := intentCoverageStatus(tc.state, tc.yields); got != tc.want {
			t.Errorf("intentCoverageStatus(%q, %d) = %q, want %q", tc.state, tc.yields, got, tc.want)
		}
	}
}

// 没有资产：各列表是空的（但不是 null），计数为 0。
func TestBuildCoverageMatrixNoAssets(t *testing.T) {
	m := BuildCoverageMatrix(nil, nil, nil)
	if m == nil || m.Assets != 0 || m.Cells == nil || m.ByDimension == nil || m.TopGaps == nil {
		t.Fatalf("空矩阵应是零计数加空列表：%+v", m)
	}
	encoded, _ := json.Marshal(m)
	for _, key := range []string{`"cells":[`, `"by_dimension":[`, `"top_gaps":[`} {
		if !strings.Contains(string(encoded), key) {
			t.Fatalf("JSON 里列表不该是 null：%s", encoded)
		}
	}
}

// 四个资产、五条意图、一条漏洞：资产层的已测 / 未测、每格的最好状态、漏洞优先、
// 未分类列照常计数但不进缺口排名、缺口按分数排序并带样本。
func TestBuildCoverageMatrixCells(t *testing.T) {
	intents := []db.CoverageIntentRecord{
		matrixIntent(11, "open", "测上传绕过", []int64{1}, 0),
		matrixIntent(12, "running", "SQL 注入探测", []int64{1, 2}, 0),
		matrixIntent(13, "done", "验证水平越权", []int64{1}, 2),
		matrixIntent(14, "exhausted", "SSRF 探测", []int64{2}, 0),
		matrixIntent(15, "done", "看一下整体情况", []int64{3}, 0),
		matrixIntent(16, "done", "锚在范围外资产上的意图", []int64{99}, 0),
	}
	findings := []db.CoverageFindingRecord{
		{ID: 1, Vulnclass: "命令执行", Name: "后台命令注入", Severity: "high", Summary: "可执行系统命令", AssetIDs: []int64{1}},
	}
	m := BuildCoverageMatrix(matrixAssets(), intents, findings)

	if m.Assets != 4 || m.Tested != 3 || m.InProgress != 0 || m.UntestedAssets != 1 || m.Findings != 1 {
		t.Fatalf("资产层计数不对（已测 3 = 事实锚 / 漏洞 / 终态意图，未测 1）：assets=%d tested=%d in_progress=%d untested=%d findings=%d",
			m.Assets, m.Tested, m.InProgress, m.UntestedAssets, m.Findings)
	}

	byDim := map[string]CoverageCounts{}
	for _, row := range m.ByDimension {
		byDim[row.Dimension] = row.CoverageCounts
		if row.Label == "" || row.Total != 4 {
			t.Fatalf("每个维度都该有标签、总数 = 资产数：%+v", row)
		}
	}
	if len(m.ByDimension) != 12 {
		t.Fatalf("维度汇总应是 11 个加未分类：%d", len(m.ByDimension))
	}
	want := map[string]CoverageCounts{
		"authz":       {Total: 4, Untested: 3, Done: 1},
		"injection":   {Total: 4, Untested: 2, Running: 2},
		"upload":      {Total: 4, Untested: 3, Open: 1},
		"ssrf":        {Total: 4, Untested: 3, ZeroYield: 1},
		"rce":         {Total: 4, Untested: 3, Finding: 1},
		"other":       {Total: 4, Untested: 3, ZeroYield: 1},
		"payment":     {Total: 4, Untested: 4},
		"cred-reuse":  {Total: 4, Untested: 4},
		"data-export": {Total: 4, Untested: 4},
		"privesc":     {Total: 4, Untested: 4},
		"lateral":     {Total: 4, Untested: 4},
		"recon":       {Total: 4, Untested: 4},
	}
	for dim, counts := range want {
		if got := byDim[dim]; got != counts {
			t.Errorf("维度 %s 的计数 = %+v, want %+v", dim, got, counts)
		}
	}

	cells := map[string]CoverageCell{}
	for _, c := range m.Cells {
		cells[c.AssetType+"\x00"+c.Dimension] = c
	}
	subInjection := cells["subdomain\x00injection"]
	if subInjection.Total != 2 || subInjection.Running != 2 || subInjection.Untested != 0 {
		t.Errorf("子域 × 注入 应是 2 个资产、2 个在跑、0 个未测：%+v", subInjection)
	}
	if c := cells["ip\x00authz"]; c.Total != 1 || c.Untested != 1 || len(c.Samples) != 1 || c.Samples[0] != "10.0.0.4" {
		t.Errorf("IP × 越权 应是 1 个未测、带样本：%+v", c)
	}
	if c := cells["endpoint\x00other"]; c.Total != 1 || c.ZeroYield != 1 {
		t.Errorf("端点 × 未分类 应是 1 个零产出：%+v", c)
	}
	if _, ok := cells["subdomain\x00rce"]; !ok || cells["subdomain\x00rce"].Finding != 1 || cells["subdomain\x00rce"].Untested != 1 {
		t.Errorf("子域 × 命令执行 应有 1 个漏洞（漏洞按类别落到维度）：%+v", cells["subdomain\x00rce"])
	}

	if len(m.TopGaps) != 8 {
		t.Fatalf("缺口排名最多 8 个：%+v", m.TopGaps)
	}
	// 分数 = 未测数 × 资产类型权重 × 维度权重：端点（3）× 越权 / 注入 / 命令执行（3）× 1 = 9；
	// 子域（2）× 凭据复用 / 数据导出 / 支付（2）× 2 = 8；再往下是 6 分的格子，同分按维度名升序。
	type gapWant struct {
		typ, dim string
		untested int
	}
	order := []gapWant{
		{"endpoint", "authz", 1}, {"endpoint", "injection", 1}, {"endpoint", "rce", 1},
		{"subdomain", "cred-reuse", 2}, {"subdomain", "data-export", 2}, {"subdomain", "payment", 2},
		{"subdomain", "authz", 1}, {"endpoint", "cred-reuse", 1},
	}
	for i, k := range order {
		g := m.TopGaps[i]
		if g.AssetType != k.typ || g.Dimension != k.dim || g.Untested != k.untested || g.Label == "" || g.Score <= 0 {
			t.Errorf("第 %d 个缺口应是 %s × %s（未测 %d），实际 %+v", i+1, k.typ, k.dim, k.untested, g)
		}
	}
	for _, g := range m.TopGaps {
		if g.Dimension == DimOther {
			t.Errorf("未分类不进缺口排名：%+v", g)
		}
	}
	if samples := m.TopGaps[0].Samples; len(samples) != 1 || samples[0] != "c.example/api" {
		t.Errorf("端点 × 越权 的样本应是 c.example/api：%v", samples)
	}
}

// 同一格子里有几条意图时取最好的状态：running > open > done > zero_yield；
// 资产上有这个维度的漏洞时算 finding，压过意图状态。
func TestBuildCoverageMatrixBestStateAndFinding(t *testing.T) {
	assets := []db.CoverageScopeAsset{{ID: 1, Type: "subdomain", Label: "a.example"}}
	t.Run("open 压过 zero_yield", func(t *testing.T) {
		intents := []db.CoverageIntentRecord{
			matrixIntent(1, "exhausted", "越权测试", []int64{1}, 0),
			matrixIntent(2, "open", "换个身份再测越权", []int64{1}, 0),
		}
		if row := dimensionRow(BuildCoverageMatrix(assets, intents, nil), "authz"); row.Open != 1 || row.ZeroYield != 0 {
			t.Fatalf("应取 open：%+v", row)
		}
	})
	t.Run("done 压过 zero_yield，running 压过一切", func(t *testing.T) {
		intents := []db.CoverageIntentRecord{
			matrixIntent(1, "exhausted", "越权测试", []int64{1}, 0),
			matrixIntent(2, "done", "越权测试再来", []int64{1}, 1),
		}
		if row := dimensionRow(BuildCoverageMatrix(assets, intents, nil), "authz"); row.Done != 1 {
			t.Fatalf("有产出的 done 应压过零产出：%+v", row)
		}
		intents = append(intents, matrixIntent(3, "running", "越权第三轮", []int64{1}, 0))
		if row := dimensionRow(BuildCoverageMatrix(assets, intents, nil), "authz"); row.Running != 1 {
			t.Fatalf("running 应压过其他：%+v", row)
		}
	})
	t.Run("漏洞压过意图状态", func(t *testing.T) {
		intents := []db.CoverageIntentRecord{matrixIntent(1, "open", "越权测试", []int64{1}, 0)}
		findings := []db.CoverageFindingRecord{{ID: 1, Vulnclass: "越权", Name: "订单遍历", AssetIDs: []int64{1}}}
		if row := dimensionRow(BuildCoverageMatrix(assets, intents, findings), "authz"); row.Finding != 1 || row.Open != 0 {
			t.Fatalf("该格应记 finding：%+v", row)
		}
	})
	t.Run("只被事实锚定的资产：算已测，但各维度仍是未测", func(t *testing.T) {
		assets := []db.CoverageScopeAsset{{ID: 1, Type: "subdomain", Label: "a.example", Tested: true}}
		m := BuildCoverageMatrix(assets, nil, nil)
		if m.Tested != 1 || m.UntestedAssets != 0 || dimensionRow(m, "authz").Untested != 1 {
			t.Fatalf("事实锚定只影响资产层：tested=%d untested=%d authz=%+v", m.Tested, m.UntestedAssets, dimensionRow(m, "authz"))
		}
	})
	t.Run("只有进行中意图的资产算进行中", func(t *testing.T) {
		m := BuildCoverageMatrix(assets, []db.CoverageIntentRecord{matrixIntent(1, "running", "扫描端口", []int64{1}, 0)}, nil)
		if m.Tested != 0 || m.InProgress != 1 || m.UntestedAssets != 0 {
			t.Fatalf("tested=%d in_progress=%d untested=%d", m.Tested, m.InProgress, m.UntestedAssets)
		}
	})
	t.Run("只有暂停意图的资产也算进行中", func(t *testing.T) {
		m := BuildCoverageMatrix(assets, []db.CoverageIntentRecord{matrixIntent(1, "paused", "扫描端口", []int64{1}, 0)}, nil)
		if m.Tested != 0 || m.InProgress != 1 || m.UntestedAssets != 0 {
			t.Fatalf("tested=%d in_progress=%d untested=%d", m.Tested, m.InProgress, m.UntestedAssets)
		}
	})
}

// 未分类不进缺口排名，哪怕正面的缺口凑不满 8 个：排名里只有能派活的方向。
func TestBuildCoverageMatrixOtherIsNeverAGap(t *testing.T) {
	assets := []db.CoverageScopeAsset{{ID: 1, Type: "root_domain", Label: "example.com"}}
	// 八个高权重维度都有人看过了，只剩提权 / 横向 / 侦察没测；未分类那一格也没人测，但不该上榜。
	var intents []db.CoverageIntentRecord
	for _, summary := range []string{"验证水平越权", "SQL 注入探测", "命令执行", "测上传绕过", "SSRF 探测", "批量取数", "支付回调可改价", "弱口令测试"} {
		intents = append(intents, matrixIntent(int64(len(intents))+1, "done", summary, []int64{1}, 1))
	}
	m := BuildCoverageMatrix(assets, intents, nil)
	if len(m.TopGaps) != 3 || m.TopGaps[0].Dimension != "lateral" || m.TopGaps[1].Dimension != "privesc" || m.TopGaps[2].Dimension != "recon" {
		t.Fatalf("只剩提权 / 横向 / 侦察三个缺口（同分按维度名升序），未分类不上榜：%+v", m.TopGaps)
	}
	if row := dimensionRow(m, "other"); row.Untested != 1 {
		t.Fatalf("未分类那一格照常计数：%+v", row)
	}
}

// 样本最多 3 个；缺口最多 8 个、同分按未测数降序再按维度名升序，顺序稳定。
func TestBuildCoverageMatrixGapOrder(t *testing.T) {
	var assets []db.CoverageScopeAsset
	for i := 0; i < 5; i++ {
		assets = append(assets, db.CoverageScopeAsset{ID: int64(100 + i), Type: "service", Label: "svc-" + string(rune('a'+i))})
	}
	m := BuildCoverageMatrix(assets, nil, nil)
	if len(m.TopGaps) != 8 {
		t.Fatalf("缺口最多 8 个：%d", len(m.TopGaps))
	}
	if g := m.TopGaps[0]; g.AssetType != "service" || g.Untested != 5 || len(g.Samples) != 3 || g.Samples[0] != "svc-a" {
		t.Fatalf("第一个缺口：service × 权重最高的维度，未测 5、样本 3 个：%+v", g)
	}
	for i := 1; i < len(m.TopGaps); i++ {
		if m.TopGaps[i-1].Score < m.TopGaps[i].Score {
			t.Fatalf("缺口应按分数降序：%+v", m.TopGaps)
		}
	}
	if m.TopGaps[0].Dimension != "authz" || m.TopGaps[1].Dimension != "injection" || m.TopGaps[2].Dimension != "rce" {
		t.Fatalf("同分同未测时按维度名升序：%+v", m.TopGaps[:3])
	}
}
