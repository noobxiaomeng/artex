package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Autumn-27/artex/db"
	"strings"
	"testing"
)

func TestIntelligenceGateRemovesTokenOverheadAndRejectsLiveWrites(t *testing.T) {
	oldEnabled, oldRecord := IntelligenceEnabled, IntelligenceRecord
	oldResolve, oldAugment := ToolResolve, ToolAugment
	defer func() {
		IntelligenceEnabled, IntelligenceRecord = oldEnabled, oldRecord
		ToolResolve, ToolAugment = oldResolve, oldAugment
	}()
	ToolResolve = nil
	ToolAugment = nil
	enabled := false
	calls := 0
	IntelligenceEnabled = func() bool { return enabled }
	IntelligenceRecord = func(_ context.Context, taskID, nodeID int64, worker string, in db.IntelligenceInput) (int64, error) {
		calls++
		if taskID != 42 || nodeID != 7 || worker != "qa" {
			t.Fatalf("bad attribution: %d %d %s", taskID, nodeID, worker)
		}
		return 123, nil
	}
	ts := NewToolSet(nil, "qa")
	ts.SetTaskID(42)
	ts.SetOwnerNode(7)
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 42, IntentID: 7})
	tools, def, cleanup := AugmentTools(ctx, "worker", ts.WorkerTools())
	cleanup()
	if def.IntelligenceGuidance != "" {
		t.Fatal("disabled prompt overhead")
	}
	for _, tool := range tools {
		if tool.Name() == "record_intelligence" {
			t.Fatal("disabled tool exposed")
		}
		if tool.Name() == "record_fact" && strings.Contains(mustJSON(tool.InputSchema()), "intelligence") {
			t.Fatal("disabled schema overhead")
		}
	}
	enabled = true
	tools, def, cleanup = AugmentTools(ctx, "worker", ts.WorkerTools())
	cleanup()
	if def.IntelligenceGuidance == "" {
		t.Fatal("missing guidance")
	}
	input := json.RawMessage(`{"kind":"lead","title":"config path","content":"/tmp/qa","evidence":"fixture","confidence":"observed"}`)
	found := false
	for _, tool := range tools {
		if tool.Name() != "record_intelligence" {
			continue
		}
		found = true
		result, err := tool.Call(ctx, input, nil)
		if err != nil || result.IsError || calls != 1 || ts.Writes().Total() != 1 {
			t.Fatal("record failed", err, result.Flatten())
		}
		enabled = false
		result, err = tool.Call(ctx, input, nil)
		if err != nil || !result.IsError || calls != 1 {
			t.Fatal("live disable did not block write")
		}
	}
	if !found {
		t.Fatal("missing enabled tool")
	}
	enabled = true
	tools, def, cleanup = AugmentTools(context.Background(), "worker", ts.WorkerTools())
	cleanup()
	if def.IntelligenceGuidance != "" {
		t.Fatal("taskless guidance")
	}
	for _, tool := range tools {
		if tool.Name() == "record_intelligence" {
			t.Fatal("taskless tool")
		}
	}
}
func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }
func TestIntelligenceAssetAndFactWriteback(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("intelligence tool integration", "local fixtures", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "qa")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	node, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "fixture"}, 5, nil, "qa")
	if err != nil {
		t.Fatal(err)
	}
	ts.SetOwnerNode(node)
	oldEnabled, oldRecord := IntelligenceEnabled, IntelligenceRecord
	defer func() { IntelligenceEnabled, IntelligenceRecord = oldEnabled, oldRecord }()
	IntelligenceEnabled = func() bool { return true }
	IntelligenceRecord = func(ctx context.Context, tid, nid int64, w string, in db.IntelligenceInput) (int64, error) {
		item, err := d.RecordIntelligence(ctx, tid, nid, w, in)
		if err != nil {
			return 0, err
		}
		return item.ID, nil
	}
	defer d.Exec(`DELETE FROM assets WHERE domain='intelligence-tool.example' OR root_domain='intelligence-tool.example'`)
	result := callInsertAssets(t, ts, map[string]any{"assets": []any{map[string]any{"type": "service", "url": "https://intelligence-tool.example", "auth": []any{map[string]any{"username": "qa", "password": "fixture"}}}}})
	if errs, ok := result["errors"].([]any); ok && len(errs) > 0 {
		t.Fatal(result)
	}
	raw := json.RawMessage(`{"summary":"found useful fixture","intelligence":[{"kind":"lead","title":"fixture path","content":"/tmp/config","evidence":"read fixture","confidence":"observed"}]}`)
	res, err := ts.recordFact().Call(context.Background(), raw, nil)
	if err != nil || res.IsError {
		t.Fatal("fact intelligence", err, res.Flatten())
	}
	page, err := d.ListIntelligence(t.Context(), db.IntelligenceFilter{TaskID: task.ID})
	if err != nil || page.Total != 2 || page.Counts["credential"] != 1 || page.Counts["lead"] != 1 {
		t.Fatalf("writebacks missing: %+v %v", page, err)
	}
	for _, item := range page.Items {
		if item.NodeID == nil {
			t.Fatal("lost source node")
		}
	}
}

// 库/驱动失败时回给模型的必须是固定文案：库的原始错误里有表名、约束名、SQLSTATE、
// 连接身份，会随对话进 transcript 与 activity.detail 落库（与 impact.go 的收束同口径）。
// 可识别的业务错误（db.ErrIntelligenceInvalid）仍原样告诉模型哪里写错了。
func TestIntelligenceToolsDoNotLeakStoreErrors(t *testing.T) {
	rawStoreErr := errors.New(`ERROR: duplicate key value violates unique constraint "task_intelligence_dedup_key" (SQLSTATE 23505)`)
	oldEnabled, oldRecord, oldQuery := IntelligenceEnabled, IntelligenceRecord, IntelligenceQuery
	defer func() {
		IntelligenceEnabled, IntelligenceRecord, IntelligenceQuery = oldEnabled, oldRecord, oldQuery
	}()
	IntelligenceEnabled = func() bool { return true }

	ts := NewToolSet(nil, "qa")
	ts.SetTaskID(42)
	ts.SetOwnerNode(7)
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 42, IntentID: 7})

	assertNoStoreLeak := func(t *testing.T, text string) {
		t.Helper()
		for _, leaked := range []string{"SQLSTATE", "23505", "task_intelligence_dedup_key", "database is closed", "sql:"} {
			if strings.Contains(text, leaked) {
				t.Fatalf("库的原始错误漏给了模型（%s）：%q", leaked, text)
			}
		}
		if !strings.Contains(text, "重试") {
			t.Fatalf("应当提示可以重试：%q", text)
		}
	}

	t.Run("record_intelligence 写入失败", func(t *testing.T) {
		IntelligenceRecord = func(context.Context, int64, int64, string, db.IntelligenceInput) (int64, error) {
			return 0, rawStoreErr
		}
		res, err := ts.recordIntelligence().Call(ctx,
			json.RawMessage(`{"kind":"lead","title":"t","content":"c","evidence":"e","confidence":"observed"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Fatalf("写入失败应当作错误结果回给模型：%q", res.Flatten())
		}
		assertNoStoreLeak(t, res.Flatten())
	})

	t.Run("record_intelligence 业务错误原样回显", func(t *testing.T) {
		IntelligenceRecord = func(context.Context, int64, int64, string, db.IntelligenceInput) (int64, error) {
			return 0, fmt.Errorf("%w: title/content/evidence 不能为空", db.ErrIntelligenceInvalid)
		}
		res, err := ts.recordIntelligence().Call(ctx,
			json.RawMessage(`{"kind":"lead","title":"t","content":"c","evidence":"e","confidence":"observed"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if text := res.Flatten(); !res.IsError || !strings.Contains(text, "title/content/evidence 不能为空") {
			t.Fatalf("可识别的业务错误应当原样告诉模型：isError=%v %q", res.IsError, text)
		}
	})

	t.Run("record_intelligence 装配侧的业务错误（开关被切掉）原样回显", func(t *testing.T) {
		// server/assembly.go 的 IntelligenceRecord 在开关关闭时返回这个形状的错误：
		// 若它退回普通 fmt.Errorf，这里会被降级成「请稍后重试」，丢掉可执行的那句话。
		IntelligenceRecord = func(context.Context, int64, int64, string, db.IntelligenceInput) (int64, error) {
			return 0, IntelligenceBusinessError{Msg: "任务情报自动记录已关闭"}
		}
		res, err := ts.recordIntelligence().Call(ctx,
			json.RawMessage(`{"kind":"lead","title":"t","content":"c","evidence":"e","confidence":"observed"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if text := res.Flatten(); !res.IsError || !strings.Contains(text, "任务情报自动记录已关闭") {
			t.Fatalf("装配侧的业务错误应当原样回显：isError=%v %q", res.IsError, text)
		}
	})

	t.Run("get_credential 查询失败", func(t *testing.T) {
		IntelligenceQuery = func(context.Context, db.IntelligenceFilter) (*db.IntelligencePage, error) {
			return nil, errors.New(`ERROR: relation "task_intelligence" does not exist (SQLSTATE 42P01)`)
		}
		res, err := ts.getCredential().Call(ctx, json.RawMessage(`{}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Fatalf("查询失败应当作错误结果回给模型：%q", res.Flatten())
		}
		assertNoStoreLeak(t, res.Flatten())
	})
}

// insert_assets / record_fact 随资产与事实一起写回情报，失败时同样只回固定文案。
func TestIntelligenceWritebackDoesNotLeakStoreErrors(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("intelligence writeback errors", "local fixtures", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "qa")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	node, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "fixture"}, 5, nil, "qa")
	if err != nil {
		t.Fatal(err)
	}
	ts.SetOwnerNode(node)
	oldEnabled, oldRecord := IntelligenceEnabled, IntelligenceRecord
	defer func() { IntelligenceEnabled, IntelligenceRecord = oldEnabled, oldRecord }()
	IntelligenceEnabled = func() bool { return true }
	IntelligenceRecord = func(context.Context, int64, int64, string, db.IntelligenceInput) (int64, error) {
		return 0, errors.New(`ERROR: duplicate key value violates unique constraint "task_intelligence_dedup_key" (SQLSTATE 23505)`)
	}
	defer d.Exec(`DELETE FROM assets WHERE domain='intelligence-err.example' OR root_domain='intelligence-err.example'`)

	result := callInsertAssets(t, ts, map[string]any{"assets": []any{map[string]any{
		"type": "service", "url": "https://intelligence-err.example",
		"auth": []any{map[string]any{"username": "qa", "password": "fixture"}},
	}}})
	errs, _ := result["errors"].([]any)
	if len(errs) == 0 {
		t.Fatalf("情报写入失败应当在 errors 里报出来：%v", result)
	}
	text := fmt.Sprint(errs[0])
	if strings.Contains(text, "SQLSTATE") || strings.Contains(text, "task_intelligence_dedup_key") {
		t.Fatalf("insert_assets 的报错漏了库的原始错误：%q", text)
	}
	if !strings.Contains(text, "重试") {
		t.Fatalf("insert_assets 的报错应当提示可以重试：%q", text)
	}

	res, err := ts.recordFact().Call(context.Background(),
		json.RawMessage(`{"summary":"fixture fact","intelligence":[{"kind":"lead","title":"t","content":"c","evidence":"e","confidence":"observed"}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text = res.Flatten()
	if strings.Contains(text, "SQLSTATE") || strings.Contains(text, "task_intelligence_dedup_key") {
		t.Fatalf("record_fact 的报错漏了库的原始错误：%q", text)
	}
	if !strings.Contains(text, "重试") {
		t.Fatalf("record_fact 的报错应当提示可以重试：%q", text)
	}
}
