package server

import (
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/engagement"
)

// SRC 作战模式的领取规则（真实库）：同一个 URL 不并发、分诊先行、没绑模式的任务不受影响。

type claimFixture struct {
	*engagementFixture
	task *Task
	slot WorkerSlot
}

// newClaimFixture 建一个任务；mode 为空就是没绑作战模式的普通任务。
func newClaimFixture(t *testing.T, mode string) *claimFixture {
	t.Helper()
	f := &claimFixture{engagementFixture: newEngagementFixture(t)}
	var opts db.TaskCreateOptions
	if mode != "" {
		opts.EngagementMode = mode
	}
	task, err := f.m.CreateTaskWithOptions("https://claim.example.test", "goal", opts)
	if err != nil {
		t.Fatal(err)
	}
	f.ownTask(taskNumber(task))
	f.task, f.slot = task, WorkerSlot{Name: "work#1"}
	return f
}

// intent 加一条意图；payload 为空时只有 summary。
func (f *claimFixture) intent(t *testing.T, summary string, priority int, state string, payload map[string]any) *db.Node {
	t.Helper()
	if payload == nil {
		payload = map[string]any{}
	}
	payload["summary"] = summary
	id, err := f.task.Store.AddIntent(payload, priority, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if state != "open" {
		if err := f.task.Store.SetIntentState(id, state); err != nil {
			t.Fatal(err)
		}
	}
	node, err := f.task.Store.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("GetNode(%d)：err=%v", id, err)
	}
	return node
}

func (f *claimFixture) state(t *testing.T, id int64) string {
	t.Helper()
	node, err := f.task.Store.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("GetNode(%d)：err=%v", id, err)
	}
	return node.State
}

func (f *claimFixture) service(t *testing.T, url string) int64 {
	t.Helper()
	id, err := f.m.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: url, TaskID: taskNumber(f.task)})
	if err != nil || id <= 0 {
		t.Fatalf("建服务资产 %s：id=%d err=%v", url, id, err)
	}
	return id
}

// 同一个地址（写法不同）正在跑时，再来的那条不领；别的地址照常领。
func TestClaimNextSRCSkipsURLAlreadyRunning(t *testing.T) {
	f := newClaimFixture(t, engagement.ModeSRC)
	f.intent(t, "测 https://a.example.test/x?u=1", 5, "running", nil)
	// 重复的那条优先级更高、排在窗口最前面：它没被领，才说明是被去重跳过的
	// （主机大小写、写出来的默认端口、路径末尾的斜杠都不算差别）。
	dup := f.intent(t, "再测 https://A.example.test:443/x/?u=1", 9, "open", nil)
	other := f.intent(t, "测 https://b.example.test/", 5, "open", nil)

	got := f.s.engine.claimNext(f.task, f.slot)
	if got == nil || got.ID != other.ID {
		t.Fatalf("应领另一条地址：got=%v other=%d", got, other.ID)
	}
	if state := f.state(t, dup.ID); state != "open" {
		t.Fatalf("同地址的那条不该被领：%s", state)
	}
	if state := f.state(t, other.ID); state != "running" {
		t.Fatalf("领到的应是 running：%s", state)
	}
}

// 协议算进键里：只差 http / https 的是两个目标，可以并行。
func TestClaimNextSRCKeepsSchemeInKey(t *testing.T) {
	f := newClaimFixture(t, engagement.ModeSRC)
	f.intent(t, "测 https://a.example.test/x", 5, "running", nil)
	http := f.intent(t, "测 http://a.example.test/x", 9, "open", nil)
	if got := f.s.engine.claimNext(f.task, f.slot); got == nil || got.ID != http.ID {
		t.Fatalf("只差协议的两条应算不同地址：got=%v want=%d", got, http.ID)
	}
}

// 分诊在跑时整个任务不领别的；分诊做完后，窗口里的分诊意图排在验证意图前面领。
func TestClaimNextSRCTriageFirst(t *testing.T) {
	f := newClaimFixture(t, engagement.ModeSRC)
	triage := f.intent(t, engagement.TriageMarker+"读取任务描述里附带的 url.txt", 8, "running", nil)
	verify := f.intent(t, "测 https://b.example.test/", 9, "open", nil)
	if got := f.s.engine.claimNext(f.task, f.slot); got != nil {
		t.Fatalf("分诊在跑时不该领别的：got=%d", got.ID)
	}
	// 再来一条分诊意图也不重复领。
	if got := f.s.engine.claimNext(f.task, WorkerSlot{Name: "work#2"}); got != nil {
		t.Fatalf("分诊在跑时不该再领一个分诊：got=%d", got.ID)
	}

	if err := f.task.Store.SetIntentState(triage.ID, "done"); err != nil {
		t.Fatal(err)
	}
	again := f.intent(t, engagement.TriageMarker+"补做剩余的 URL", 3, "open", nil)
	if got := f.s.engine.claimNext(f.task, f.slot); got == nil || got.ID != again.ID {
		t.Fatalf("窗口里的分诊意图应先于优先级更高的验证意图被领：got=%v want=%d", got, again.ID)
	}
	// 分诊做完（这条被别的 worker 领走并跑完）后，验证意图照常领。
	if err := f.task.Store.SetIntentState(again.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if got := f.s.engine.claimNext(f.task, f.slot); got == nil || got.ID != verify.ID {
		t.Fatalf("分诊结束后应领验证意图：got=%v want=%d", got, verify.ID)
	}
}

// summary 里没写地址的意图，用它锚定的资产算键；两边都没有的意图不参与去重。
func TestClaimNextSRCUsesAssetAnchors(t *testing.T) {
	f := newClaimFixture(t, engagement.ModeSRC)
	service := f.service(t, "https://anchor.example.test:8443")
	otherService := f.service(t, "https://other-anchor.example.test")
	f.intent(t, "测这个服务", 5, "running", map[string]any{"asset_ids": []int64{service}})

	dup := f.intent(t, "再测这个服务", 9, "open", map[string]any{"asset_ids": []string{strconv.FormatInt(service, 10)}})
	other := f.intent(t, "测另一个服务", 5, "open", map[string]any{"asset_ids": []any{otherService}})
	if got := f.s.engine.claimNext(f.task, f.slot); got == nil || got.ID != other.ID {
		t.Fatalf("同一个资产的不领、另一个资产的照领：got=%v want=%d", got, other.ID)
	}
	if state := f.state(t, dup.ID); state != "open" {
		t.Fatalf("同一个资产的那条不该被领：%s", state)
	}

	// 没有地址也没有资产的意图：不参与去重。
	if err := f.task.Store.SetIntentState(dup.ID, "done"); err != nil {
		t.Fatal(err)
	}
	f.intent(t, "测 https://c.example.test/", 9, "running", nil)
	vague := f.intent(t, "整理一下目前的结论", 9, "open", nil)
	if got := f.s.engine.claimNext(f.task, f.slot); got == nil || got.ID != vague.ID {
		t.Fatalf("没有地址也没有资产的意图不该被去重挡住：got=%v want=%d", got, vague.ID)
	}
}

// 没绑作战模式的任务走老路：同地址、分诊在跑都不管。
func TestClaimNextUnboundTaskKeepsLegacyBehavior(t *testing.T) {
	f := newClaimFixture(t, "")
	f.intent(t, "测 https://a.example.test/x", 5, "running", nil)
	f.intent(t, engagement.TriageMarker+"读取 url.txt", 8, "running", nil)
	dup := f.intent(t, "再测 https://a.example.test/x", 9, "open", nil)
	if got := f.s.engine.claimNext(f.task, f.slot); got == nil || got.ID != dup.ID {
		t.Fatalf("普通任务应照老路领窗口里的第一条：got=%v want=%d", got, dup.ID)
	}
	if got := f.s.engine.claimNext(f.task, f.slot); got != nil {
		t.Fatalf("没有可领的应返回 nil：got=%d", got.ID)
	}
}

func TestClaimNextSRCEmptyTask(t *testing.T) {
	f := newClaimFixture(t, engagement.ModeSRC)
	if got := f.s.engine.claimNext(f.task, f.slot); got != nil {
		t.Fatalf("没有意图应返回 nil：got=%d", got.ID)
	}
}
