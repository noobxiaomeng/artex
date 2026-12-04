package db

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/engagement"
)

// 作战模式的任务侧落点：模式 key 随任务存取；人工确认、演进、快照的读写；信号的汇出；随归档恢复。

func TestTaskStoresEngagementMode(t *testing.T) {
	d := openReproDB(t)
	plain := replayTestTask(t, d)
	if plain.EngagementMode != "" || plain.EngagementStage != "" {
		t.Fatalf("不绑模式的任务：%+v", plain)
	}
	task, err := d.CreateTaskWithOptions("replay fixture", "goal", TaskCreateOptions{EngagementMode: "src"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if task.EngagementMode != "src" {
		t.Fatalf("建任务返回的 engagement_mode=%q", task.EngagementMode)
	}
	loaded, err := d.GetTask(task.ID)
	if err != nil || loaded == nil || loaded.EngagementMode != "src" {
		t.Fatalf("GetTask：err=%v mode=%q", err, loaded.EngagementMode)
	}
	list, err := d.ListTasks()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range list {
		if row.ID == task.ID {
			found = row.EngagementMode == "src"
		}
	}
	if !found {
		t.Fatal("列表里应带着 engagement_mode")
	}
}

func TestTaskEngagementStateRoundTrip(t *testing.T) {
	d := openReproDB(t)
	ctx := context.Background()
	task := replayTestTask(t, d)

	// 还没有记录：零值，不是错误。
	state, err := d.GetTaskEngagement(ctx, task.ID)
	if err != nil || len(state.ManualGates) != 0 || len(state.Evolutions) != 0 || state.Snapshot.Mode != "" {
		t.Fatalf("初始：%+v err=%v", state, err)
	}
	yes, no := true, false
	if err := d.SetEngagementGate(ctx, task.ID, "src-triage-classified", &yes); err != nil {
		t.Fatal(err)
	}
	if err := d.SetEngagementGate(ctx, task.ID, "src-report-queue", &no); err != nil {
		t.Fatal(err)
	}
	if state, err = d.GetTaskEngagement(ctx, task.ID); err != nil || len(state.ManualGates) != 2 || !state.ManualGates["src-triage-classified"] || state.ManualGates["src-report-queue"] {
		t.Fatalf("人工确认：%+v err=%v", state.ManualGates, err)
	}
	// 撤回一条人工记录。
	if err := d.SetEngagementGate(ctx, task.ID, "src-report-queue", nil); err != nil {
		t.Fatal(err)
	}
	if state, _ = d.GetTaskEngagement(ctx, task.ID); len(state.ManualGates) != 1 {
		t.Fatalf("撤回后：%+v", state.ManualGates)
	}

	// 采纳演进：带 to_stage 的会定当前阶段；重复采纳只覆盖。
	first := EvolutionRecord{ID: "src-evo-shell", ToStage: "src-verify"}
	if err := d.AddEngagementEvolution(ctx, task.ID, first); err != nil {
		t.Fatal(err)
	}
	if err := d.AddEngagementEvolution(ctx, task.ID, EvolutionRecord{ID: "src-evo-leak", ToMode: "code-audit"}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddEngagementEvolution(ctx, task.ID, EvolutionRecord{ID: "src-evo-shell", ToStage: "src-verify"}); err != nil {
		t.Fatal(err)
	}
	if state, err = d.GetTaskEngagement(ctx, task.ID); err != nil || len(state.Evolutions) != 2 || state.Evolutions[0].ID != "src-evo-shell" ||
		state.Evolutions[1].ToMode != "code-audit" || state.StageOverride != "src-verify" {
		t.Fatalf("演进：%+v override=%q err=%v", state.Evolutions, state.StageOverride, err)
	}

	// 快照落库，并把当前阶段写到 tasks.engagement_stage。
	progress := engagement.Progress{Mode: "src", CurrentStage: "src-triage", CurrentIndex: 1, AllDone: false,
		Stages: []engagement.StageState{{ID: "src-intake", Done: true}, {ID: "src-triage"}}}
	if err := d.SaveEngagementSnapshot(ctx, task.ID, progress); err != nil {
		t.Fatal(err)
	}
	if state, err = d.GetTaskEngagement(ctx, task.ID); err != nil || len(state.Snapshot.Stages) != 2 || state.Snapshot.CurrentStage != "src-triage" || state.UpdatedAt.IsZero() {
		t.Fatalf("快照：%+v err=%v", state.Snapshot, err)
	}
	if loaded, err := d.GetTask(task.ID); err != nil || loaded.EngagementStage != "src-triage" {
		t.Fatalf("当前阶段应写到任务上：err=%v stage=%q", err, loaded.EngagementStage)
	}
	// 快照改了，人工确认与演进不能丢。
	if state.ManualGates["src-triage-classified"] != true || len(state.Evolutions) != 2 || state.StageOverride != "src-verify" {
		t.Fatalf("存快照不应冲掉别的：%+v", state)
	}
	// 清掉人工确认，其余保留。
	if err := d.ClearEngagementGates(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	if state, _ = d.GetTaskEngagement(ctx, task.ID); len(state.ManualGates) != 0 || len(state.Evolutions) != 2 || len(state.Snapshot.Stages) != 2 {
		t.Fatalf("清人工确认：%+v", state)
	}
}

func TestLoadEngagementSignals(t *testing.T) {
	d := openReproDB(t)
	ctx := context.Background()
	task := replayTestTask(t, d)
	store := d.Exploration(task.ExplorationID)

	sig, err := d.LoadEngagementSignals(ctx, task.ID, task.ExplorationID)
	if err != nil || sig != (engagement.Signals{}) {
		t.Fatalf("空任务：%+v err=%v", sig, err)
	}
	// 起源事实（任务描述本身）不算产出。
	if _, err := store.AddNode(KindFact, map[string]any{"summary": "任务：测试"}, 0, StateOrigin, "seed", nil); err != nil {
		t.Fatal(err)
	}
	if sig, err = d.LoadEngagementSignals(ctx, task.ID, task.ExplorationID); err != nil || sig.Facts != 0 {
		t.Fatalf("起源事实不应计入：%+v err=%v", sig, err)
	}
	// 起源事实的 summary 就是任务描述。绑了作战模式时描述末尾拼着作战简报，阶段路线里有「SRC分诊完成」
	// 这几个字：它不是分诊产出，不能让 src_triage_done 一建任务就为真
	// （2026-11-30 联调时在临时实例上发现：新建的 SRC 任务，「有效 URL 已完成分类」直接显示按数据通过）。
	if _, err := store.AddNode(KindFact, map[string]any{"summary": "任务：测试\n\n【作战模式】SRC 漏洞挖掘\n2. 全清单轻量分诊 — 标注可达性，然后 SRC分诊完成"}, 0, StateOrigin, "seed", nil); err != nil {
		t.Fatal(err)
	}
	if sig, err = d.LoadEngagementSignals(ctx, task.ID, task.ExplorationID); err != nil || sig != (engagement.Signals{}) {
		t.Fatalf("起源事实里的作战简报不应算分诊完成：%+v err=%v", sig, err)
	}
	recorded, err := store.RecordFinding(ctx, RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "一个漏洞", Severity: "high", Evidence: "证据原文"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET status='confirmed', report='## 概述' WHERE id=$1`, recorded.FindingID); err != nil {
		t.Fatal(err)
	}
	intent, err := store.AddIntent(map[string]any{"summary": "做一件事"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetIntentState(intent, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddIntent(map[string]any{"summary": "另一件事"}, 5, nil, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddNode(KindFact, map[string]any{"summary": "分诊完成，共 12 个 URL；SRC分诊完成"}, 0, "confirmed", "test", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddGoal(map[string]any{"summary": "目标"}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO assets(type,domain,task_ids) VALUES('subdomain','sig-engagement.example.test',ARRAY[$1::bigint])`, task.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE domain='sig-engagement.example.test'`) })

	sig, err = d.LoadEngagementSignals(ctx, task.ID, task.ExplorationID)
	want := engagement.Signals{Assets: 1, Facts: 1, SRCTriageDone: true, Findings: 1, Confirmed: 1, Evidenced: 1, Reported: 1, Intents: 2, IntentDone: 1, GoalsTotal: 1}
	if err != nil || sig != want {
		t.Fatalf("信号：got %+v\nwant %+v\nerr=%v", sig, want, err)
	}
}

func TestTaskEngagementSurvivesArchiveRestore(t *testing.T) {
	d := openReproDB(t)
	ctx := context.Background()
	fx := newReproFixture(t, d)
	if _, err := d.Exec(`UPDATE tasks SET engagement_mode='src', engagement_stage='src-triage' WHERE id=$1`, fx.task.ID); err != nil {
		t.Fatal(err)
	}
	yes := true
	if err := d.SetEngagementGate(ctx, fx.task.ID, "src-triage-classified", &yes); err != nil {
		t.Fatal(err)
	}
	if err := d.AddEngagementEvolution(ctx, fx.task.ID, EvolutionRecord{ID: "src-evo-shell", ToStage: "src-verify"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, fx.task.ID) })
	if err := d.SetPaused(fx.task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(fx.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(ctx); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(fx.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.DataCounts["task_engagements"] != 1 {
		t.Fatalf("归档应带走作战状态：counts=%v", snapshot.DataCounts)
	}
	if err = d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/engagement-test.tar.zst", "fixture", 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, err = d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatal(err)
	}
	task, err := d.GetTask(fx.task.ID)
	if err != nil || task == nil || task.EngagementMode != "src" || task.EngagementStage != "src-triage" {
		t.Fatalf("恢复后任务上的模式与阶段应还在：err=%v task=%+v", err, task)
	}
	state, err := d.GetTaskEngagement(ctx, fx.task.ID)
	if err != nil || !state.ManualGates["src-triage-classified"] || len(state.Evolutions) != 1 || state.StageOverride != "src-verify" {
		t.Fatalf("恢复后的作战状态：err=%v state=%+v", err, state)
	}
}

func TestTaskCreateOptionsConstraints(t *testing.T) {
	d := openReproDB(t)
	// 约束随任务在同一事务里落库：允许类在前、禁止类在后，来源原样保留。
	task, err := d.CreateTaskWithOptions("replay fixture", "goal", TaskCreateOptions{
		Constraints: []TaskConstraintInput{{Kind: "deny", Text: "禁止使用拒绝服务类验证", Origin: "mode"}, {Kind: "allow", Text: "只测主站"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	list, err := d.Exploration(task.ExplorationID).ListConstraints()
	if err != nil || len(list) != 2 {
		t.Fatalf("约束：n=%d err=%v", len(list), err)
	}
	if list[0].Kind != "allow" || list[0].Text != "只测主站" || list[0].Origin != "" || list[1].Kind != "deny" || list[1].Origin != "mode" {
		t.Fatalf("约束的次序或内容：%+v", list)
	}

	// 不合法的约束让整个建事务回滚：任务和探索都不留。
	var before, after int
	if err := d.QueryRow(`SELECT count(*) FROM explorations`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]TaskConstraintInput{{{Kind: "maybe", Text: "x"}}, {{Kind: "deny", Text: "   "}}} {
		if _, err := d.CreateTaskWithOptions("replay fixture", "goal", TaskCreateOptions{Constraints: bad}); err == nil {
			t.Fatalf("不合法的约束 %+v 应当报错", bad)
		}
	}
	if err := d.QueryRow(`SELECT count(*) FROM explorations`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatalf("回滚后不该留下探索：before=%d after=%d", before, after)
	}
}
