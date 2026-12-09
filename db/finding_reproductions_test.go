package db

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// reproFixture 建一个任务、一条漏洞、一条绑定到该漏洞的流量、一条同任务的留档。
type reproFixture struct {
	task      *Task
	findingID int64
	trafficID string
	replayID  int64
}

func newReproFixture(t *testing.T, d *DB) reproFixture {
	t.Helper()
	ctx := context.Background()
	task := replayTestTask(t, d)
	recorded, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "repro fixture", Severity: "medium"})
	if err != nil {
		t.Fatal(err)
	}
	snap := TrafficEvidenceSnapshot{SourceTrafficID: "t-repro-1", CapturedAt: 1, URL: "https://app.example.test/login", Method: "POST", Status: 200,
		ContentType: "text/html", ReqHead: "POST /login HTTP/1.1\r\n", RespHead: "HTTP/1.1 200 OK\r\n",
		ReqHash: strings.Repeat("a", 64), RespHash: strings.Repeat("b", 64), ReqLen: 1, RespLen: 1}
	snap.ID = TrafficSnapshotID(snap)
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := InsertEvidenceSnapshotTx(tx, snap); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position) VALUES($1,$2,'proof','fixture',0)`, recorded.FindingID, snap.ID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	replay, err := d.CreateReplay(ctx, replayTestRecord(strconv.FormatInt(task.ID, 10), "https://app.example.test/login"))
	if err != nil {
		t.Fatal(err)
	}
	return reproFixture{task: task, findingID: recorded.FindingID, trafficID: "t-repro-1", replayID: replay.ID}
}

func reproSample(f reproFixture) FindingReproduction {
	return FindingReproduction{
		EntryPoint:    "https://app.example.test/me?token=abc&id=7",
		Prerequisites: []string{" 普通账号 ", ""},
		Steps: []ReproductionStep{{
			TrafficID: f.trafficID, ReplayID: f.replayID,
			Request:  "POST /login?token=q HTTP/1.1\r\nCookie: sid=secret\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=a&password=p",
			Response: "HTTP/1.1 200 OK\r\nSet-Cookie: sid=zzz\r\n\r\n{\"password\":\"leaked\"}",
			Expected: "返回 200", Proves: "越权读到他人资料",
		}},
	}
}

func openReproDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestRecordFindingSavesReproduction(t *testing.T) {
	d := openReproDB(t)
	ctx := context.Background()
	task := replayTestTask(t, d)
	in := RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "with repro", Severity: "high", Reproduction: &FindingReproduction{
		Steps: []ReproductionStep{{Request: "GET /me?token=q HTTP/1.1\r\nHost: a.test\r\nAuthorization: Bearer x\r\n\r\n", Proves: "p"}},
	}}
	recorded, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if recorded.ReproductionStatus != ReproductionStatusSaved || recorded.ReproductionNote != "" {
		t.Fatalf("复现应已保存：status=%q note=%q", recorded.ReproductionStatus, recorded.ReproductionNote)
	}
	got, err := d.GetFindingReproduction(ctx, recorded.FindingID)
	if err != nil || got == nil || len(got.Steps) != 1 {
		t.Fatalf("应读回一条步骤：err=%v got=%+v", err, got)
	}
	if want := "GET /me?token=%5BREDACTED%5D HTTP/1.1\r\nHost: a.test\r\nAuthorization: [REDACTED]\r\n\r\n"; got.Steps[0].Request != want {
		t.Fatalf("上报时带进来的请求原文应脱敏：\n got %q\nwant %q", got.Steps[0].Request, want)
	}
	if got.Source != ReproductionSourceAgent || got.UpdatedAt.IsZero() {
		t.Fatalf("上报写入应记来源 agent 与时间：%+v", got)
	}
	if got.Steps[0].Traffic != nil || got.Steps[0].Replay != nil {
		t.Fatalf("没有引用的步骤不应带摘要：%+v", got.Steps[0])
	}
	// 带引用的完整样本：引用已绑定流量与同任务留档。
	fx := newReproFixture(t, d)
	sample := reproSample(fx)
	var saved *FindingReproduction
	saved, err = d.SetFindingReproduction(ctx, fx.findingID, sample, ReproductionSourceManual)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Source != ReproductionSourceManual || saved.UpdatedAt.IsZero() {
		t.Fatalf("人工保存应记来源与时间：%+v", saved)
	}
	got, err = d.GetFindingReproduction(ctx, fx.findingID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(saved, got) {
		t.Fatalf("保存后的返回应与读回的一致：\n saved %+v\n got   %+v", saved, got)
	}
	step := got.Steps[0]
	if got.EntryPoint != "https://app.example.test/me?token=%5BREDACTED%5D&id=7" {
		t.Fatalf("入口点里的凭据参数应脱敏：%q", got.EntryPoint)
	}
	if !reflect.DeepEqual(got.Prerequisites, []string{"普通账号"}) {
		t.Fatalf("前置条件应去空白、去空项：%v", got.Prerequisites)
	}
	if want := "POST /login?token=%5BREDACTED%5D HTTP/1.1\r\nCookie: [REDACTED]\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=a&password=%5BREDACTED%5D"; step.Request != want {
		t.Fatalf("请求原文应脱敏：\n got %q\nwant %q", step.Request, want)
	}
	if want := "HTTP/1.1 200 OK\r\nSet-Cookie: [REDACTED]\r\n\r\n{\"password\":\"leaked\"}"; step.Response != want {
		t.Fatalf("响应只脱头、正文不动：\n got %q\nwant %q", step.Response, want)
	}
	if step.Traffic == nil || step.Traffic.BindingID <= 0 || step.Traffic.Method != "POST" || step.Traffic.Role != "proof" {
		t.Fatalf("读接口应带绑定流量的摘要：%+v", step.Traffic)
	}
	// 读接口的摘要必须带上快照的 source_traffic_id：写侧的 traffic_id 认的是它，
	// 页面据此回写才能通过引用校验（binding_id 是另一个 ID 空间，拿它回写必被拒）。
	if step.Traffic.SourceTrafficID != fx.trafficID {
		t.Fatalf("摘要应带快照的 source_traffic_id（写侧认的那个）：got %q want %q", step.Traffic.SourceTrafficID, fx.trafficID)
	}
	if step.Traffic.SourceTrafficID == strconv.FormatInt(step.Traffic.BindingID, 10) {
		t.Fatalf("source_traffic_id 不能与绑定行主键混为一谈：%+v", step.Traffic)
	}
	if step.Replay == nil || step.Replay.ID != fx.replayID || step.Replay.Method != "POST" {
		t.Fatalf("读接口应带留档摘要：%+v", step.Replay)
	}
}

func TestRecordFindingReproductionSkipsBadInput(t *testing.T) {
	d := openReproDB(t)
	ctx := context.Background()
	other := replayTestTask(t, d)
	otherReplay, err := d.CreateReplay(ctx, replayTestRecord(strconv.FormatInt(other.ID, 10), "https://other.example.test/x"))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		repro FindingReproduction
		note  string
	}{
		"未绑定的流量":  {FindingReproduction{Steps: []ReproductionStep{{TrafficID: "t-not-bound", Proves: "p"}}}, "未绑定"},
		"别的任务的留档": {FindingReproduction{Steps: []ReproductionStep{{ReplayID: otherReplay.ID, Proves: "p"}}}, "不属于本任务"},
		"没有步骤":    {FindingReproduction{}, "至少"},
		"没有证明点":   {FindingReproduction{Steps: []ReproductionStep{{Request: "GET / HTTP/1.1"}}}, "proves"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			task, err := d.CreateTask("repro skip "+name, "fixture", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.DeleteTask(task.ID) }()
			repro := tc.repro
			recorded, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: name, Severity: "low", Reproduction: &repro})
			if err != nil {
				t.Fatalf("复现有问题不应影响漏洞登记：%v", err)
			}
			if recorded.ReproductionStatus != ReproductionStatusSkipped || !strings.Contains(recorded.ReproductionNote, tc.note) {
				t.Fatalf("应报告跳过及原因：status=%q note=%q", recorded.ReproductionStatus, recorded.ReproductionNote)
			}
			if got, err := d.GetFindingReproduction(ctx, recorded.FindingID); err != nil || got != nil {
				t.Fatalf("跳过时不应落库：err=%v got=%+v", err, got)
			}
		})
	}
	// 不带复现：状态为空，行为与从前一致。
	task, err := d.CreateTask("repro none", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()
	recorded, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "none", Severity: "low"})
	if err != nil || recorded.ReproductionStatus != "" || recorded.ReproductionNote != "" {
		t.Fatalf("不带复现时不应有状态字段：err=%v %+v", err, recorded)
	}
	if got, err := d.GetFindingReproduction(ctx, recorded.FindingID); err != nil || got != nil {
		t.Fatalf("没有复现应返回空：err=%v got=%+v", err, got)
	}
}

func TestSetFindingReproductionManualIsProtected(t *testing.T) {
	d := openReproDB(t)
	ctx := context.Background()
	fx := newReproFixture(t, d)
	sample := reproSample(fx)
	if _, err := d.SetFindingReproduction(ctx, fx.findingID, sample, ReproductionSourceAgent); err != nil {
		t.Fatal(err)
	}
	// 人工编辑之后，Agent 再写不覆盖。
	manual := sample
	manual.EntryPoint = "https://app.example.test/manual"
	if _, err := d.SetFindingReproduction(ctx, fx.findingID, manual, ReproductionSourceManual); err != nil {
		t.Fatal(err)
	}
	agent := sample
	agent.EntryPoint = "https://app.example.test/agent-overwrite"
	if _, err := d.SetFindingReproduction(ctx, fx.findingID, agent, ReproductionSourceAgent); !errors.Is(err, ErrReproductionManual) {
		t.Fatalf("人工编辑后 Agent 不应覆盖，got %v", err)
	}
	got, err := d.GetFindingReproduction(ctx, fx.findingID)
	if err != nil || got == nil || got.EntryPoint != "https://app.example.test/manual" || got.Source != ReproductionSourceManual {
		t.Fatalf("人工版本应保持不变：err=%v got=%+v", err, got)
	}
	// 人工再改：覆盖，来源仍是人工。
	manual2 := manual
	manual2.EntryPoint = "https://app.example.test/manual-2"
	if _, err = d.SetFindingReproduction(ctx, fx.findingID, manual2, ReproductionSourceManual); err != nil {
		t.Fatal(err)
	}
	// 引用不合法：整体拒绝，不半存。
	bad := manual2
	bad.Steps = []ReproductionStep{{TrafficID: "t-not-bound", Proves: "p"}}
	if _, err = d.SetFindingReproduction(ctx, fx.findingID, bad, ReproductionSourceManual); err == nil {
		t.Fatal("引用未绑定流量应报错")
	}
	if got, err = d.GetFindingReproduction(ctx, fx.findingID); err != nil || got == nil || got.EntryPoint != "https://app.example.test/manual-2" {
		t.Fatalf("被拒绝的写入不应留下任何改动：err=%v got=%+v", err, got)
	}
	// 非法来源。
	if _, err = d.SetFindingReproduction(ctx, fx.findingID, manual2, "robot"); err == nil {
		t.Fatal("非法来源应报错")
	}
	// 删除。
	if err = d.DeleteFindingReproduction(ctx, fx.findingID); err != nil {
		t.Fatal(err)
	}
	if got, err = d.GetFindingReproduction(ctx, fx.findingID); err != nil || got != nil {
		t.Fatalf("删除后应为空：err=%v got=%+v", err, got)
	}
	// 不存在的漏洞。
	if _, err = d.SetFindingReproduction(ctx, 1<<40, manual2, ReproductionSourceManual); !errors.Is(err, ErrFindingNotFound) {
		t.Fatalf("漏洞不存在应报 ErrFindingNotFound，got %v", err)
	}
	if _, err = d.GetFindingReproduction(ctx, 1<<40); !errors.Is(err, ErrFindingNotFound) {
		t.Fatalf("漏洞不存在应报 ErrFindingNotFound，got %v", err)
	}
}

// 交来的复现不合法（形态、引用、来源）时报的是 InputErr：文字不变，带 ErrInputInvalid——调用方据此
// 把原因原样回给模型，而把库的失败只进日志（见 server 的 evidenceToolFailure）。
// 漏洞不存在、已有人工版本是另外两个哨兵，不算「内容不合法」。
func TestSetFindingReproductionReportsInputErrors(t *testing.T) {
	d := openReproDB(t)
	ctx := context.Background()
	fx := newReproFixture(t, d)
	sample := reproSample(fx)
	cases := map[string]FindingReproduction{
		"没有步骤":      {},
		"缺少证明点":     {Steps: []ReproductionStep{{Request: "GET / HTTP/1.1"}}},
		"引用未绑定的流量":  {Steps: []ReproductionStep{{TrafficID: "t-not-bound", Proves: "p"}}},
		"引用别的任务的留档": {Steps: []ReproductionStep{{ReplayID: fx.replayID + 1<<20, Proves: "p"}}},
	}
	for name, repro := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := d.SetFindingReproduction(ctx, fx.findingID, repro, ReproductionSourceManual); !errors.Is(err, ErrInputInvalid) {
				t.Fatalf("内容不合法应报 ErrInputInvalid，got %v", err)
			}
		})
	}
	if _, err := d.SetFindingReproduction(ctx, fx.findingID, sample, "robot"); !errors.Is(err, ErrInputInvalid) {
		t.Fatalf("非法来源应报 ErrInputInvalid，got %v", err)
	}
	if _, err := d.SetFindingReproduction(ctx, fx.findingID, sample, ReproductionSourceAgent); err != nil || errors.Is(err, ErrInputInvalid) {
		t.Fatalf("合法的写入不应报内容不合法：got %v", err)
	}
	if _, err := d.SetFindingReproduction(ctx, 1<<40, sample, ReproductionSourceManual); !errors.Is(err, ErrFindingNotFound) || errors.Is(err, ErrInputInvalid) {
		t.Fatalf("漏洞不存在不是内容不合法：got %v", err)
	}
	// 已有人工版本时 Agent 再写：另一个哨兵，同样不算内容不合法。
	if _, err := d.SetFindingReproduction(ctx, fx.findingID, sample, ReproductionSourceManual); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingReproduction(ctx, fx.findingID, sample, ReproductionSourceAgent); !errors.Is(err, ErrReproductionManual) || errors.Is(err, ErrInputInvalid) {
		t.Fatalf("已有人工版本不是内容不合法：got %v", err)
	}
}

func repeatString(item string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = item
	}
	return out
}

func TestNormalizeFindingReproductionRejectsBadShape(t *testing.T) {
	long := strings.Repeat("x", reproductionMaxMessage+1)
	many := make([]ReproductionStep, reproductionMaxSteps+1)
	for i := range many {
		many[i] = ReproductionStep{Proves: "p"}
	}
	cases := map[string]FindingReproduction{
		"没有步骤":       {},
		"步骤太多":       {Steps: many},
		"证明点缺失":      {Steps: []ReproductionStep{{Request: "GET / HTTP/1.1"}}},
		"证明点空白":      {Steps: []ReproductionStep{{Proves: "   "}}},
		"证明点过长":      {Steps: []ReproductionStep{{Proves: strings.Repeat("p", reproductionMaxNote+1)}}},
		"请求过长":       {Steps: []ReproductionStep{{Request: long, Proves: "p"}}},
		"响应过长":       {Steps: []ReproductionStep{{Response: long, Proves: "p"}}},
		"流量编号空白":     {Steps: []ReproductionStep{{TrafficID: "  ", Proves: "p"}}},
		"留档编号非正数":    {Steps: []ReproductionStep{{ReplayID: -1, Proves: "p"}}},
		"入口点过长":      {EntryPoint: strings.Repeat("e", reproductionMaxEntry+1), Steps: []ReproductionStep{{Proves: "p"}}},
		"前置条件过多":     {Prerequisites: repeatString("需要登录", reproductionMaxPrerequisites+1), Steps: []ReproductionStep{{Proves: "p"}}},
		"前置条件过长":     {Prerequisites: []string{strings.Repeat("p", reproductionMaxNote+1)}, Steps: []ReproductionStep{{Proves: "p"}}},
		"步骤全是空的":     {Steps: []ReproductionStep{{}}},
		"入口点不是纯说明也行": {EntryPoint: "登录后访问个人中心", Steps: []ReproductionStep{{Proves: "p"}}},
	}
	for name, repro := range cases {
		t.Run(name, func(t *testing.T) {
			in := repro
			err := NormalizeFindingReproduction(&in)
			if name == "入口点不是纯说明也行" {
				if err != nil || len(in.Steps) != 1 {
					t.Fatalf("合法样本不应报错：err=%v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("应报错：%+v", in)
			}
		})
	}
}

func TestDeleteTaskRemovesReproductions(t *testing.T) {
	d := openReproDB(t)
	ctx := context.Background()
	fx := newReproFixture(t, d)
	if _, err := d.SetFindingReproduction(ctx, fx.findingID, reproSample(fx), ReproductionSourceManual); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM finding_reproductions WHERE finding_id=$1`, fx.findingID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("应有一行：err=%v n=%d", err, n)
	}
	if _, err := d.DeleteTaskCascade(fx.task.ID, true, true); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM finding_reproductions WHERE finding_id=$1`, fx.findingID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("删除任务应连带删除复现：err=%v n=%d", err, n)
	}
}

func TestFindingReproductionSurvivesArchiveRestore(t *testing.T) {
	d := openReproDB(t)
	// llm_records / llm_usage are created at server start, not by schema.sql; the archive
	// snapshot reads both, so a fresh database needs them before this test archives a task.
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	fx := newReproFixture(t, d)
	if _, err := d.SetFindingReproduction(ctx, fx.findingID, reproSample(fx), ReproductionSourceManual); err != nil {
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
	if snapshot.DataCounts["finding_reproductions"] != 1 {
		t.Fatalf("归档应带走复现结构：counts=%v", snapshot.DataCounts)
	}
	if err = d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/repro-test.tar.zst", "fixture", 1, 1); err != nil {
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
	got, err := d.GetFindingReproduction(ctx, fx.findingID)
	if err != nil || got == nil || len(got.Steps) != 1 || got.Steps[0].Proves != "越权读到他人资料" {
		t.Fatalf("恢复后应读回复现：err=%v got=%+v", err, got)
	}
}
