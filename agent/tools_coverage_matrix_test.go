package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
)

func overviewDimension(m CoverageMatrixOverview, id string) CoverageDimensionSummary {
	for _, row := range m.ByDimension {
		if row.Dimension == id {
			return row
		}
	}
	return CoverageDimensionSummary{}
}

// 规划者每轮的态势里带两样新东西：终态反思（最新一窗）与资产 × 维度的覆盖矩阵。
// 矩阵随资产覆盖度开关，反思不随；没有反思时不出现在态势里。
func TestGraphOverviewCarriesReflectionsAndMatrix(t *testing.T) {
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	dbtest.AssertCurrentDatabase(t, pg)
	t.Cleanup(func() { _ = pg.Close() })
	task, err := pg.CreateTask("overview matrix", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	ts := pg.Exploration(task.ExplorationID)
	assets := pg.Assets()
	assetID, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: fmt.Sprintf("overview-matrix-%d.test", task.ID), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{assetID}) })

	tools := NewToolSet(ts, "planner")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(assets, nil)
	if overview := tools.graphOverviewData(); overview["reflections"] != nil {
		t.Fatalf("没有反思时态势里不该有 reflections 键：%v", overview["reflections"])
	}

	done, err := ts.AddIntent(map[string]any{"summary": "测上传绕过"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.SetIntentState(done, "exhausted"); err != nil {
		t.Fatal(err)
	}
	if err := ts.SetIntentReflection(t.Context(), done, db.IntentReflection{
		Dimension: "upload", Reason: "budget", Lesson: "用到上限仍无产出（原因 预算用尽）：换手法。",
		RecordedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	running, err := ts.AddIntent(map[string]any{"summary": "SQL 注入探测"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.SetIntentState(running, "running"); err != nil {
		t.Fatal(err)
	}

	overview := tools.graphOverviewData()
	reflections, ok := overview["reflections"].([]map[string]any)
	if !ok || len(reflections) != 1 {
		t.Fatalf("态势里应有一条反思：%#v", overview["reflections"])
	}
	if reflections[0]["intent_id"] != done || reflections[0]["lesson"] != "用到上限仍无产出（原因 预算用尽）：换手法。" || reflections[0]["state"] != "exhausted" {
		t.Fatalf("反思的紧凑形态不对：%#v", reflections[0])
	}
	matrix, ok := overview["coverage_matrix"].(CoverageMatrixOverview)
	if !ok {
		t.Fatalf("态势里应有覆盖矩阵：%#v", overview["coverage_matrix"])
	}
	if matrix.Assets != 1 || matrix.Tested != 1 || matrix.UntestedAssets != 0 {
		t.Fatalf("资产层计数不对：%+v", matrix)
	}
	upload, injection := overviewDimension(matrix, "upload"), overviewDimension(matrix, "injection")
	if upload.Dimension == "" || upload.ZeroYield != 1 || injection.Dimension == "" || injection.Running != 1 {
		t.Fatalf("上传应是零产出 1、注入应是在跑 1：%+v / %+v", upload, injection)
	}
	for _, gap := range matrix.TopGaps {
		if gap.Dimension == "upload" || gap.Dimension == "injection" {
			t.Fatalf("有人看过的维度不该进缺口排名：%+v", gap)
		}
	}
	if !strings.Contains(matrix.Note, "未测不等于有漏洞") {
		t.Fatalf("矩阵应自带一句读法说明：%q", matrix.Note)
	}
	if len(matrix.TopGaps) != 8 || matrix.TopGaps[0].Dimension != "authz" || matrix.Assets != 1 || len(matrix.ByDimension) != 12 {
		t.Fatalf("给规划者的矩阵应带资产数、各维度计数与缺口排名（最多 8 个、越权在前）：%+v", matrix)
	}
	encoded, _ := json.Marshal(matrix)
	if strings.Contains(string(encoded), `"cells"`) {
		t.Fatalf("给规划者的矩阵不带逐格明细（省 token）：%s", encoded)
	}

	tools.SetCoverageEnabled(false)
	overview = tools.graphOverviewData()
	if _, exists := overview["coverage_matrix"]; exists {
		t.Fatal("资产覆盖度关着时矩阵不进态势")
	}
	if overview["reflections"] == nil {
		t.Fatal("反思不随覆盖度开关")
	}
}

// 态势后面的读法说明是代码持有的（不依赖可编辑的规划者模板）：有哪个键才解释哪个键。
func TestOverviewReadingNote(t *testing.T) {
	if got := overviewReadingNote(map[string]any{}); got != "" {
		t.Fatalf("没有新键就不加说明：%q", got)
	}
	got := overviewReadingNote(map[string]any{"reflections": []any{}, "coverage_matrix": CoverageMatrixOverview{}})
	if !strings.Contains(got, "reflections") || !strings.Contains(got, "coverage_matrix") || !strings.Contains(got, "未测不等于有漏洞") {
		t.Fatalf("应解释两个键并写明未测不等于有漏洞：%q", got)
	}
	if got := overviewReadingNote(map[string]any{"reflections": []any{}}); !strings.HasPrefix(got, "\n【读法】") || strings.Contains(got, "coverage_matrix") {
		t.Fatalf("只有反思时只解释反思：%q", got)
	}
}
