package agent

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
)

// 执行者开工前的「同方向历史经验」：从探索图里终态意图的反思中挑同维度或同资产的
// 几条，追加在系统提示末尾；没有相关的、或没有图，就什么都不加。
func TestWorkerLessonsBlock(t *testing.T) {
	var w Worker
	current := func(summary string, ids ...int64) *db.Node {
		raw, _ := json.Marshal(map[string]any{"summary": summary, "asset_ids": ids})
		return &db.Node{Kind: db.KindIntent, State: "running", Payload: raw}
	}
	if got := w.lessonsBlock(nil, current("测上传")); got != "" {
		t.Fatalf("没有图就不加：%q", got)
	}

	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	dbtest.AssertCurrentDatabase(t, pg)
	t.Cleanup(func() { _ = pg.Close() })
	task, err := pg.CreateTask("lessons", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	ts := pg.Exploration(task.ExplorationID)
	assets := pg.Assets()
	assetID, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: fmt.Sprintf("lessons-%d.test", task.ID), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{assetID}) })
	old, err := ts.AddIntent(map[string]any{"summary": "测上传绕过"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.SetIntentState(old, "exhausted"); err != nil {
		t.Fatal(err)
	}
	if err := ts.SetIntentReflection(t.Context(), old, db.IntentReflection{
		Dimension: "upload", Reason: "budget", Lesson: "用到上限仍无产出（原因 预算用尽）。", RecordedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AddIntent(map[string]any{"summary": "扫描端口"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}

	got := w.lessonsBlock(ts, current("换个身份再测上传", assetID+1000))
	if !strings.HasPrefix(got, lessonsHeader) || !strings.Contains(got, "#"+strconv.FormatInt(old, 10)) || !strings.Contains(got, "用到上限仍无产出") {
		t.Fatalf("同维度的那条教训应被带上：%q", got)
	}
	got = w.lessonsBlock(ts, current("横向移动", assetID))
	if !strings.Contains(got, "#"+strconv.FormatInt(old, 10)) {
		t.Fatalf("锚定资产有交集的也应被带上：%q", got)
	}
	if got := w.lessonsBlock(ts, current("横向移动", assetID+1000)); got != "" {
		t.Fatalf("不相干就不加：%q", got)
	}
}
