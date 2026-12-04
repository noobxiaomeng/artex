package agent

import (
	"context"
	"encoding/json"
	"iter"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

// idleWrites 是一份可以拨动的写回计数，站在 ToolSet.Writes 的位置上。
type idleWrites struct{ facts atomic.Int64 }

func (w *idleWrites) get() WriteCounts { return WriteCounts{Facts: int(w.facts.Load())} }

// idleFakeInner 站在 guard / 规划者纠偏钩子的位置上：记下自己被调过几次，按设定回复。
type idleFakeInner struct {
	preBlock     bool
	stopPrevent  bool
	stopBlocking []string

	pre  atomic.Int64
	post atomic.Int64
	stop atomic.Int64
}

func (h *idleFakeInner) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	h.pre.Add(1)
	return h.preBlock, "inner blocked", nil
}

func (h *idleFakeInner) PostToolUse(context.Context, string, []byte, []byte, bool) { h.post.Add(1) }

func (h *idleFakeInner) Stop(context.Context, []llm.Message) (bool, []string, string) {
	h.stop.Add(1)
	return h.stopPrevent, h.stopBlocking, ""
}

// idleRunTool 让一次工具调用完整走过钩子：先前置、再后置。返回前置是否拦下。
func idleRunTool(h *idleStopHooks, name string, isErr bool) bool {
	block, _, _ := h.PreToolUse(context.Background(), name, []byte(`{}`))
	if block {
		return true
	}
	h.PostToolUse(context.Background(), name, []byte(`{}`), []byte(`"ok"`), isErr)
	return false
}

// newIdleHooksForTest 是已经过了起跑宽限的钩子，trips 收下每次触发的原因。
func newIdleHooksForTest(inner harness.HookRunner, writes func() WriteCounts, rounds int) (*idleStopHooks, *[]string) {
	trips := &[]string{}
	h := newIdleStopHooks(inner, writes, IdleStopConfig{Rounds: rounds}, func(reason string) {
		*trips = append(*trips, reason)
	})
	h.stop.start = time.Now().Add(-time.Hour)
	return h, trips
}

func TestIdleStopHooksBlockAfterRoundsWithoutWrites(t *testing.T) {
	t.Run("阈值之前每次都放行，inner 照常被调", func(t *testing.T) {
		inner := &idleFakeInner{}
		h, trips := newIdleHooksForTest(inner, (&idleWrites{}).get, 3)
		for i := range 3 {
			if idleRunTool(h, "Bash", false) {
				t.Fatalf("第 %d 次工具调用前就被拦了（阈值 3）", i+1)
			}
		}
		if len(*trips) != 0 {
			t.Fatalf("还没到阈值就触发了：%v", *trips)
		}
		if inner.pre.Load() != 3 || inner.post.Load() != 3 {
			t.Fatalf("inner 应各被调 3 次，实际 pre=%d post=%d", inner.pre.Load(), inner.post.Load())
		}
	})
	t.Run("连续 3 次没写回：第 4 次工具调用被拦，回传里写明原因，只通知一次", func(t *testing.T) {
		h, trips := newIdleHooksForTest(nil, (&idleWrites{}).get, 3)
		for range 3 {
			idleRunTool(h, "Bash", false)
		}
		block, msg, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`))
		if !block {
			t.Fatal("连续 3 次没写回，第 4 次工具调用应被拦")
		}
		if !strings.Contains(msg, "空转止损") || !strings.Contains(msg, "连续 3 次") {
			t.Fatalf("拦截消息应写明空转止损与连续次数，实际 %q", msg)
		}
		for _, tool := range []string{"record_fact", "insert_assets", "report_finding", "record_intelligence"} {
			if !strings.Contains(msg, tool) {
				t.Fatalf("拦截消息应告诉模型可以用 %s 写回，实际 %q", tool, msg)
			}
		}
		if len(*trips) != 1 {
			t.Fatalf("第一次触发应通知一次，实际 %d 次：%v", len(*trips), *trips)
		}
		if again, _, _ := h.PreToolUse(context.Background(), "curl_probe", []byte(`{}`)); !again {
			t.Fatal("提示过之后、写回之前，别的探测类工具也应被拦")
		}
		if len(*trips) != 1 {
			t.Fatalf("同一段空转里不该重复通知，实际 %d 次：%v", len(*trips), *trips)
		}
	})
	t.Run("工具执行失败也算一次没写回", func(t *testing.T) {
		h, _ := newIdleHooksForTest(nil, (&idleWrites{}).get, 2)
		idleRunTool(h, "Bash", true)
		idleRunTool(h, "Bash", true)
		if block, _, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`)); !block {
			t.Fatal("两次失败的调用之后也应拦")
		}
	})
	t.Run("写回工具调用失败（什么都没写下）同样算一次没写回", func(t *testing.T) {
		h, _ := newIdleHooksForTest(nil, (&idleWrites{}).get, 2)
		idleRunTool(h, "record_fact", true)
		idleRunTool(h, "record_fact", true)
		if block, _, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`)); !block {
			t.Fatal("两次没写成的 record_fact 也该让计数走到阈值")
		}
	})
}

func TestIdleStopHooksWriteBackResetsAndUnblocks(t *testing.T) {
	writes := &idleWrites{}
	h, trips := newIdleHooksForTest(nil, writes.get, 2)
	idleRunTool(h, "Bash", false)
	idleRunTool(h, "Bash", false)
	if block, _, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`)); !block {
		t.Fatal("连续 2 次没写回应被拦")
	}
	if block, _, _ := h.PreToolUse(context.Background(), "record_fact", []byte(`{}`)); block {
		t.Fatal("写回类工具永远不该被这一层拦")
	}
	writes.facts.Add(1)
	h.PostToolUse(context.Background(), "record_fact", []byte(`{}`), []byte(`"ok"`), false)
	if block, _, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`)); block {
		t.Fatal("写回之后计数清零，探测类工具应重新放行")
	}
	// 写回之后又是一段空转：重新算第一次触发（再通知一次、仍先是第一条消息）。
	idleRunTool(h, "Bash", false)
	idleRunTool(h, "Bash", false)
	block, msg, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`))
	if !block {
		t.Fatal("写回后又连续 2 次没写回，应再次被拦")
	}
	if !strings.Contains(msg, "本次工具调用没有执行") || strings.Contains(msg, "已经提示过") {
		t.Fatalf("写回之后的再次触发应是第一条消息，实际 %q", msg)
	}
	if len(*trips) != 2 {
		t.Fatalf("两段空转应各通知一次，实际 %d 次：%v", len(*trips), *trips)
	}
}

func TestIdleStopHooksStartGrace(t *testing.T) {
	trips := &[]string{}
	h := newIdleStopHooks(nil, (&idleWrites{}).get, IdleStopConfig{Rounds: 2, StartGrace: time.Hour}, func(reason string) {
		*trips = append(*trips, reason)
	})
	for range 3 {
		idleRunTool(h, "Bash", false)
	}
	if block, _, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`)); block {
		t.Fatal("起跑宽限期内不该拦")
	}
	h.stop.start = time.Now().Add(-2 * time.Hour)
	if block, _, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`)); !block {
		t.Fatal("过了宽限期、计数也到了，应拦")
	}
	if len(*trips) != 1 {
		t.Fatalf("应通知一次，实际 %d 次：%v", len(*trips), *trips)
	}
}

func TestIdleStopHooksRespectInner(t *testing.T) {
	t.Run("inner 要拦就以它为准，不再叠加空转消息", func(t *testing.T) {
		inner := &idleFakeInner{preBlock: true}
		h, trips := newIdleHooksForTest(inner, (&idleWrites{}).get, 1)
		block, msg, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`))
		if !block || msg != "inner blocked" {
			t.Fatalf("应原样返回 inner 的拦截，实际 block=%v msg=%q", block, msg)
		}
		if len(*trips) != 0 {
			t.Fatalf("inner 已经拦了，空转判据不该再触发：%v", *trips)
		}
	})
	t.Run("inner 要硬停就硬停", func(t *testing.T) {
		inner := &idleFakeInner{stopPrevent: true}
		h, _ := newIdleHooksForTest(inner, (&idleWrites{}).get, 1)
		idleRunTool(h, "Bash", false)
		prevent, blocking, _ := h.Stop(context.Background(), nil)
		if !prevent || len(blocking) != 0 {
			t.Fatalf("应原样返回 inner 的硬停，实际 prevent=%v blocking=%v", prevent, blocking)
		}
	})
	t.Run("inner 要注入自己的续跑消息就让它注入", func(t *testing.T) {
		inner := &idleFakeInner{stopBlocking: []string{"inner nudge"}}
		h, trips := newIdleHooksForTest(inner, (&idleWrites{}).get, 1)
		idleRunTool(h, "Bash", false)
		_, blocking, _ := h.Stop(context.Background(), nil)
		if len(blocking) != 1 || blocking[0] != "inner nudge" {
			t.Fatalf("应原样返回 inner 的续跑消息，实际 %v", blocking)
		}
		if len(*trips) != 0 {
			t.Fatalf("inner 已经要续跑，空转判据不该再触发：%v", *trips)
		}
	})
	t.Run("写回类工具虽然不被这一层拦，inner 仍然先过", func(t *testing.T) {
		inner := &idleFakeInner{preBlock: true}
		h, _ := newIdleHooksForTest(inner, (&idleWrites{}).get, 1)
		idleRunTool(h, "Bash", false)
		if block, msg, _ := h.PreToolUse(context.Background(), "record_fact", []byte(`{}`)); !block {
			t.Fatalf("guard 拦写回工具的权力不受影响，实际 block=%v msg=%q", block, msg)
		}
	})
}

func TestIdleStopHooksStop(t *testing.T) {
	t.Run("模型自己停手时：第一次注入「收尾前先写回」，不硬停", func(t *testing.T) {
		h, trips := newIdleHooksForTest(nil, (&idleWrites{}).get, 2)
		idleRunTool(h, "Bash", false)
		idleRunTool(h, "Bash", false)
		prevent, blocking, _ := h.Stop(context.Background(), nil)
		if prevent {
			t.Fatal("第一次不该硬停：模型还没机会写回")
		}
		if len(blocking) != 1 || !strings.Contains(blocking[0], "空转止损") {
			t.Fatalf("应注入一条空转止损的收尾指令，实际 %v", blocking)
		}
		if len(*trips) != 1 {
			t.Fatalf("应通知一次，实际 %d 次", len(*trips))
		}
	})
	t.Run("再停手就放行收场", func(t *testing.T) {
		h, trips := newIdleHooksForTest(nil, (&idleWrites{}).get, 2)
		idleRunTool(h, "Bash", false)
		idleRunTool(h, "Bash", false)
		h.Stop(context.Background(), nil)
		prevent, blocking, _ := h.Stop(context.Background(), nil)
		if prevent || len(blocking) != 0 {
			t.Fatalf("提示过之后应放行，实际 prevent=%v blocking=%v", prevent, blocking)
		}
		if len(*trips) != 1 {
			t.Fatalf("不应重复通知，实际 %d 次", len(*trips))
		}
	})
	t.Run("前置钩子已经提示过：模型随后停手，直接放行", func(t *testing.T) {
		h, trips := newIdleHooksForTest(nil, (&idleWrites{}).get, 2)
		idleRunTool(h, "Bash", false)
		idleRunTool(h, "Bash", false)
		h.PreToolUse(context.Background(), "Bash", []byte(`{}`))
		prevent, blocking, _ := h.Stop(context.Background(), nil)
		if prevent || len(blocking) != 0 {
			t.Fatalf("模型已经收到过提示、现在要收尾，应放行，实际 prevent=%v blocking=%v", prevent, blocking)
		}
		if len(*trips) != 1 {
			t.Fatalf("不应重复通知，实际 %d 次：%v", len(*trips), *trips)
		}
	})
	t.Run("没到阈值：Stop 原样放行", func(t *testing.T) {
		h, trips := newIdleHooksForTest(nil, (&idleWrites{}).get, 3)
		idleRunTool(h, "Bash", false)
		prevent, blocking, _ := h.Stop(context.Background(), nil)
		if prevent || len(blocking) != 0 || len(*trips) != 0 {
			t.Fatalf("没到阈值不该介入，实际 prevent=%v blocking=%v trips=%v", prevent, blocking, *trips)
		}
	})
}

func TestIdleStopHooksDisabled(t *testing.T) {
	t.Run("轮数不是正数：从不拦、从不推，inner 原样被调", func(t *testing.T) {
		for _, rounds := range []int{0, -1} {
			inner := &idleFakeInner{}
			h, trips := newIdleHooksForTest(inner, (&idleWrites{}).get, rounds)
			for range 5 {
				if idleRunTool(h, "Bash", false) {
					t.Fatalf("rounds=%d 不该拦工具", rounds)
				}
			}
			if block, _, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`)); block {
				t.Fatalf("rounds=%d 不该拦工具", rounds)
			}
			if prevent, blocking, _ := h.Stop(context.Background(), nil); prevent || len(blocking) != 0 {
				t.Fatalf("rounds=%d 不该在 Stop 里介入", rounds)
			}
			if len(*trips) != 0 {
				t.Fatalf("rounds=%d 不该触发", rounds)
			}
			if inner.pre.Load() != 6 || inner.post.Load() != 5 || inner.stop.Load() != 1 {
				t.Fatalf("rounds=%d：inner 应原样被调，实际 pre=%d post=%d stop=%d",
					rounds, inner.pre.Load(), inner.post.Load(), inner.stop.Load())
			}
		}
	})
	t.Run("没有 inner、没有写回计数也不慌", func(t *testing.T) {
		h := newIdleStopHooks(nil, nil, IdleStopConfig{Rounds: 1}, nil)
		if block, _, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`)); block {
			t.Fatal("还没执行过工具，不该拦")
		}
		h.PostToolUse(context.Background(), "Bash", []byte(`{}`), []byte(`"ok"`), false)
		block, msg, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`))
		if !block || msg == "" {
			t.Fatalf("没有 inner 也该照常判空转，实际 block=%v msg=%q", block, msg)
		}
		if prevent, _, _ := h.Stop(context.Background(), nil); prevent {
			t.Fatal("Stop 不该硬停")
		}
	})
}

// idleScriptedProvider 是一个只会调探针工具的假模型：前 probeTurns 次每次调一次 IdleProbe，
// 之后只回一句话。它记下每次请求收到的完整对话，供用例核对模型到底看到了什么。
type idleScriptedProvider struct {
	probeTurns int
	requests   []string
	turn       int
}

func (p *idleScriptedProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	raw, _ := json.Marshal(req.Messages)
	turn := p.turn + 1
	p.turn, p.requests = turn, append(p.requests, string(raw))
	return func(yield func(llm.StreamEvent, error) bool) {
		if turn > p.probeTurns {
			endTurn(yield)
			return
		}
		for _, ev := range []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: "probe-" + strconv.Itoa(turn), ToolName: "IdleProbe"},
			{Type: llm.SEToolInputJSON, Text: `{}`},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		} {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *idleScriptedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// idleStopRun 是一次「假模型只会调探针」的 worker run 的可观测结果。
type idleStopRun struct {
	runs     int64    // 探针真的被执行了几次
	requests []string // 模型每次请求收到的对话
	noted    []string // 活动里以【空转止损】开头的说明
}

// runIdleStopWorker 走真实 Worker.Execute：假模型前 4 次请求每次调一次不写回的探针工具，第 5 次只回一句话。
func runIdleStopWorker(t *testing.T, rounds int) idleStopRun {
	t.Helper()
	IdleStopConfigFn = func() IdleStopConfig { return IdleStopConfig{Rounds: rounds} }
	_, ts, expID, intent := profileNetStore(t)
	var runs atomic.Int64
	probe := tool.Build(tool.Spec{Name: "IdleProbe", Description: "不写回的探针", Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			runs.Add(1)
			return tool.Text("probed"), nil
		}})
	provider := &idleScriptedProvider{probeTurns: 4}
	w := NewWorker(provider, "test-model", t.TempDir(), nil, 0, 8, probe)
	w.SetRunTimeout(30 * time.Second)
	var noted []string
	if _, _, err := w.Execute(t.Context(), "worker", expID, nil, ts, intent, nil, func(a db.Activity) {
		if a.Kind == "text" && strings.HasPrefix(a.Summary, "【空转止损】") {
			noted = append(noted, a.Summary)
		}
	}, nil, nil); err != nil {
		t.Fatalf("worker.Execute: %v", err)
	}
	return idleStopRun{runs: runs.Load(), requests: provider.requests, noted: noted}
}

// TestWorkerIdleStopEndsZeroWriteRun 走真实 Worker.Execute：假模型每次都调同一个不写回的探针工具。
// 开着空转止损时探针只真的执行到阈值为止，被拦的回传进了模型上下文，活动里留一条空转止损；
// 关掉时探针每次都执行。
func TestWorkerIdleStopEndsZeroWriteRun(t *testing.T) {
	defer profileNetStubAugment(t)()
	old := IdleStopConfigFn
	t.Cleanup(func() { IdleStopConfigFn = old })

	t.Run("开着：探针执行 3 次后第 4 次被拦，模型看得到拦截回传，活动里留一条", func(t *testing.T) {
		got := runIdleStopWorker(t, 3)
		if got.runs != 3 {
			t.Fatalf("探针应只真的执行 3 次，实际 %d", got.runs)
		}
		if len(got.requests) != 5 {
			t.Fatalf("模型应被请求 5 次（4 次调工具 + 1 次收尾），实际 %d", len(got.requests))
		}
		last := got.requests[len(got.requests)-1]
		if !strings.Contains(last, "Blocked by hook:") || !strings.Contains(last, "空转止损") {
			t.Fatalf("模型最后一次请求里应带着被拦的回传，实际对话末尾：%s", idleTail(last, 300))
		}
		if len(got.noted) != 1 {
			t.Fatalf("活动里应恰好有一条空转止损说明，实际 %d 条：%v", len(got.noted), got.noted)
		}
	})
	t.Run("关掉：探针每次都执行，模型看不到空转止损，没有相关活动", func(t *testing.T) {
		got := runIdleStopWorker(t, 0)
		if got.runs != 4 {
			t.Fatalf("关掉时探针应执行 4 次，实际 %d", got.runs)
		}
		for _, req := range got.requests {
			if strings.Contains(req, "空转止损") {
				t.Fatal("关掉时模型不该看到空转止损")
			}
		}
		if got.noted != nil {
			t.Fatalf("关掉时不该有空转止损活动，实际 %v", got.noted)
		}
	})
}

func idleTail(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[len(r)-n:])
}

// TestWriteBackNotifiesTaskClock：四种写回（事实 / 资产 / 漏洞 / 情报）各自真正写下之后，任务级空转
// 时钟各收到一次通知（带上任务号）——通知次数与写回计数一致；没写成的调用不通知。
func TestWriteBackNotifiesTaskClock(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("write-back clock", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(d.Exploration(task.ExplorationID), "qa")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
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
	defer d.Exec(`DELETE FROM assets WHERE domain='clock-notified.example' OR root_domain='clock-notified.example'`)

	var noted []int64
	oldNoted := WriteBackNoted
	WriteBackNoted = func(taskID int64) { noted = append(noted, taskID) }
	defer func() { WriteBackNoted = oldNoted }()

	// 没写成的调用：计数不动，也不通知。
	res, err := ts.recordFact().Call(t.Context(), json.RawMessage(`{"summary":""}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("空 summary 应被拒绝：err=%v res=%v", err, res.Flatten())
	}
	if len(noted) != 0 || ts.Writes().Total() != 0 {
		t.Fatalf("没写成的调用不该通知：%v，写回 %s", noted, ts.Writes())
	}

	// 事实。
	if res, err = ts.recordFact().Call(t.Context(), json.RawMessage(`{"summary":"fixture fact"}`), nil); err != nil || res.IsError {
		t.Fatalf("写事实：err=%v res=%v", err, res.Flatten())
	}
	// 资产（带认证信息的 service 会顺带记一条凭据情报）与事实里带的线索情报。
	callInsertAssets(t, ts, map[string]any{"assets": []any{map[string]any{
		"type": "service", "url": "https://clock-notified.example",
		"auth": []any{map[string]any{"username": "qa", "password": "fixture"}},
	}}})
	raw := json.RawMessage(`{"summary":"fixture lead","intelligence":[{"kind":"lead","title":"fixture path","content":"/tmp/config","evidence":"read fixture","confidence":"observed"}]}`)
	if res, err = ts.recordFact().Call(t.Context(), raw, nil); err != nil || res.IsError {
		t.Fatalf("写带情报的事实：err=%v res=%v", err, res.Flatten())
	}
	// 漏洞。
	evidence := "GET https://" + evFakePath + " 返回 200，Server: " + evFakeHost + "，匿名可读全部订单"
	if got := reportEvidence(t, t.Context(), ts, evidence, ""); !got.recorded {
		t.Fatalf("漏洞没入库：%s", got.raw)
	}

	writes := ts.Writes()
	if writes.Facts != 2 || writes.Assets != 1 || writes.Findings != 1 || writes.Intelligence != 2 {
		t.Fatalf("写回计数不对：%s", writes)
	}
	if len(noted) != writes.Total() {
		t.Fatalf("通知了 %d 次，写回共 %d 条：%v", len(noted), writes.Total(), noted)
	}
	for _, id := range noted {
		if id != task.ID {
			t.Fatalf("通知里的任务号 = %d，期望 %d", id, task.ID)
		}
	}
}
