package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// captureRunSession 把工具入参和回显实时记进本 run 的台账，同一段里靠后的工具经 ctx 能查到前面
// 工具的 I/O；同一会话再跑一段时，上一段的工具 I/O 也在（续跑的模型上下文里本来就有它们）；
// 别的会话的不会带过来。
func TestCaptureRunLedgersToolIO(t *testing.T) {
	const (
		inMarker  = "marker-in-4d5e6f7a8b9c"
		outMarker = "marker-out-7f3a9c2d5b1e"
	)
	sink := tool.Build(tool.Spec{Name: "LedgerSink", Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			return tool.Text("sink echoed " + outMarker), nil
		}})
	probed := ""
	probe := tool.Build(tool.Spec{Name: "LedgerProbe", Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			l := toolOutputLedgerFrom(ctx)
			if l == nil {
				probed = "no ledger"
			} else {
				probed = fmt.Sprintf("in=%v out=%v absent=%v", l.has(inMarker), l.has(outMarker), l.has("absent-000000000000"))
			}
			return tool.Text("probed"), nil
		}})
	// 模型调用序号 → 这一步调哪个工具（空 = 只回一句话）。三段依次是：
	// 第 1 段（第 1–3 次调用）：发报 → 探针 → 收尾；第 2 段（第 4–5 次）：探针 → 收尾；第 3 段（第 6–7 次）：探针 → 收尾。
	turn := 0
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		turn++
		call := ""
		switch turn {
		case 1:
			call = "LedgerSink"
		case 2, 4, 6:
			call = "LedgerProbe"
		}
		events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
		if call != "" {
			input := `{}`
			if call == "LedgerSink" {
				input = `{"marker":"` + inMarker + `"}`
			}
			events = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("call-%d", turn), ToolName: call},
				{Type: llm.SEToolInputJSON, Text: input},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		}
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}}
	newSession := func() *agentcore.Session {
		return agentcore.NewSession(agentcore.Options{Provider: provider, Tools: []tool.CoreTool{sink, probe},
			PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir(), MaxTurns: 4})
	}
	s := newSession()
	defer s.Close()
	if _, _, err := captureRunSession(t.Context(), s, "first", nil); err != nil {
		t.Fatal(err)
	}
	if probed != "in=true out=true absent=false" {
		t.Fatalf("同一段里靠后的工具应能在台账里查到前面工具的入参与回显，实际 %q", probed)
	}
	probed = ""
	if _, _, err := captureRunSession(t.Context(), s, "second", nil); err != nil {
		t.Fatal(err)
	}
	if probed != "in=true out=true absent=false" {
		t.Fatalf("续跑的一段应能在台账里查到上一段的工具入参与回显，实际 %q", probed)
	}
	probed = ""
	fresh := newSession()
	defer fresh.Close()
	if _, _, err := captureRunSession(t.Context(), fresh, "another run", nil); err != nil {
		t.Fatal(err)
	}
	if probed != "in=false out=false absent=false" {
		t.Fatalf("新会话不该看到别的 run 的工具 I/O，实际 %q", probed)
	}
}

const (
	evRealHost = "real-node-01.example.test"
	evFakeHost = "fake-node-99.example.test"
	evPath     = "shop.example.test/api/orders"
	evFakePath = "invent.example.test/api/v2/users"
)

// evidenceVerifyFixture 造一个接了档位与闸门遥测的 report_finding 工具集。recorder 为 nil 时用
// 没有流量存储的证据仓。
func evidenceVerifyFixture(t *testing.T, mode EvidenceVerifyMode, recorder FindingRecorder) (*ToolSet, *[]db.FindingGateEvent) {
	t.Helper()
	old := EvidenceVerifyModeFn
	EvidenceVerifyModeFn = func() EvidenceVerifyMode { return mode }
	t.Cleanup(func() { EvidenceVerifyModeFn = old })
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("evidence verify "+t.Name(), "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.worker = "fixture"
	if recorder == nil {
		recorder = evidence.New(d, nil, t.TempDir())
	}
	ts.SetFindingRecorder(recorder)
	gates := &[]db.FindingGateEvent{}
	ts.SetGateEventWriter(func(ev db.FindingGateEvent) { *gates = append(*gates, ev) })
	return ts, gates
}

type evidenceCheckJSON struct {
	Verdict string   `json:"verdict"`
	Anchors int      `json:"anchors"`
	Matched int      `json:"matched"`
	Missing []string `json:"missing"`
	Note    string   `json:"note"`
}

type reportOutcome struct {
	recorded bool
	raw      string
	check    *evidenceCheckJSON
}

func evJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// reportEvidence 调一次 report_finding（IDOR / high），extra 是拼在入参末尾的额外字段。
func reportEvidence(t *testing.T, ctx context.Context, ts *ToolSet, evidenceText, extra string) reportOutcome {
	t.Helper()
	body := fmt.Sprintf(`{"vulnclass":"IDOR","severity":"high","summary":"订单接口未授权可读","evidence":%s%s}`, evJSON(t, evidenceText), extra)
	res, err := ts.addFinding().Call(ctx, json.RawMessage(body), nil)
	if err != nil {
		t.Fatalf("工具把错误当 error 返回了：%v", err)
	}
	raw := res.Flatten()
	out := reportOutcome{raw: raw}
	if !strings.HasPrefix(raw, "finding recorded: ") {
		if !res.IsError {
			t.Fatalf("没入库却不是给模型看的错误结果：%q", raw)
		}
		return out
	}
	out.recorded = true
	var payload struct {
		Check *evidenceCheckJSON `json:"evidence_check"`
	}
	if err := json.Unmarshal([]byte(strings.SplitN(raw, "\n", 2)[1]), &payload); err != nil {
		t.Fatal(err)
	}
	out.check = payload.Check
	return out
}

func evidenceGates(gates *[]db.FindingGateEvent) []db.FindingGateEvent {
	return slices.DeleteFunc(slices.Clone(*gates), func(ev db.FindingGateEvent) bool { return ev.Gate != evidenceVerifyGate })
}

func metaInt(t *testing.T, m map[string]any, key string) int {
	t.Helper()
	v, ok := m[key].(int)
	if !ok {
		t.Fatalf("meta[%q] = %#v, want int", key, m[key])
	}
	return v
}

func TestReportFindingEvidenceVerify(t *testing.T) {
	evReal := "GET https://" + evPath + "?userId=1001 返回 200，Server: " + evRealHost + "，匿名可读全部订单"
	evPartial := "GET https://" + evPath + "?userId=1001 返回 200，Server: " + evFakeHost + "，匿名可读全部订单"
	evFake := "GET https://" + evFakePath + " 返回 200，Server: " + evFakeHost + "，匿名可读全部订单"
	ledgerWith := func(texts ...string) context.Context {
		ctx, l := withToolOutputLedger(t.Context())
		for _, text := range texts {
			l.Add(text)
		}
		return ctx
	}
	for _, tc := range []struct {
		name         string
		mode         EvidenceVerifyMode
		ctx          context.Context
		evidence     string
		wantRecorded bool
		wantVerdict  string // 附注的 verdict；空 = 不附注
		wantMatched  int
		wantMissing  []string
		wantGate     string // 遥测 action；空 = 不记
	}{
		{"warn：一个都没找到——照常入库，附注 none，遥测 warned", EvidenceVerifyWarn, ledgerWith("GET " + evPath + " 200\nServer: " + evRealHost), evFake, true, "none", 0, []string{evFakePath, evFakeHost}, "warned"},
		{"warn：一部分找到——附注里只列没找到的", EvidenceVerifyWarn, ledgerWith("GET " + evPath + " 200"), evPartial, true, "partial", 1, []string{evFakeHost}, "warned"},
		{"warn：全部找到——不附注，遥测 accepted", EvidenceVerifyWarn, ledgerWith("GET " + evPath + " 200\nServer: " + evRealHost), evReal, true, "", 2, nil, "accepted"},
		{"block：一个都没找到——入库前打回", EvidenceVerifyBlock, ledgerWith("GET " + evPath + " 200\nServer: " + evRealHost), evFake, false, "", 0, nil, "rejected"},
		{"block：一部分找到——照常入库并附注", EvidenceVerifyBlock, ledgerWith("GET " + evPath + " 200"), evPartial, true, "partial", 1, []string{evFakeHost}, "warned"},
		{"off：不核对", EvidenceVerifyOff, t.Context(), evFake, true, "", 0, nil, ""},
		{"block：台账是空的也没绑定流量——没有出处可核对，fail-closed 打回", EvidenceVerifyBlock, t.Context(), evFake, false, "", 0, nil, "rejected"},
		{"没有锚点：不核对", EvidenceVerifyBlock, ledgerWith("anything"), "请求该接口两次，带权限与不带权限的返回相同，属于越权读取。", true, "", 0, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, gates := evidenceVerifyFixture(t, tc.mode, nil)
			got := reportEvidence(t, tc.ctx, ts, tc.evidence, "")
			if got.recorded != tc.wantRecorded {
				t.Fatalf("recorded = %v, want %v\n%s", got.recorded, tc.wantRecorded, got.raw)
			}
			switch {
			case tc.wantVerdict == "" && got.check != nil:
				t.Fatalf("不该有 evidence_check，实际 %+v", *got.check)
			case tc.wantVerdict != "" && got.check == nil:
				t.Fatalf("缺 evidence_check（verdict %s）\n%s", tc.wantVerdict, got.raw)
			case got.check != nil && (got.check.Verdict != tc.wantVerdict || got.check.Anchors != 2 || got.check.Matched != tc.wantMatched || !slices.Equal(got.check.Missing, tc.wantMissing) || strings.TrimSpace(got.check.Note) == ""):
				t.Fatalf("evidence_check = %+v\nwant verdict=%s anchors=2 matched=%d missing=%q 且带 note", *got.check, tc.wantVerdict, tc.wantMatched, tc.wantMissing)
			}
			ev := evidenceGates(gates)
			if tc.wantGate == "" {
				if len(ev) != 0 {
					t.Fatalf("不该记证据回验遥测，实际 %+v", ev)
				}
				return
			}
			if len(ev) != 1 || ev[0].Action != tc.wantGate {
				t.Fatalf("遥测 = %+v, want action %s", ev, tc.wantGate)
			}
			wantVerdict := tc.wantVerdict // 遥测里的 verdict：打回的是 none，全找到的是 all
			switch ev[0].Action {
			case "rejected":
				wantVerdict = "none"
			case "accepted":
				wantVerdict = "all"
			}
			if ev[0].Meta["verdict"] != wantVerdict || metaInt(t, ev[0].Meta, "anchors") != 2 || metaInt(t, ev[0].Meta, "matched") != tc.wantMatched || ev[0].Meta["mode"] != tc.mode.String() {
				t.Fatalf("遥测 meta = %+v, want verdict=%s anchors=2 matched=%d mode=%s", ev[0].Meta, wantVerdict, tc.wantMatched, tc.mode)
			}
			if ev[0].Severity != "high" || ev[0].VulnClass != "IDOR" {
				t.Fatalf("遥测应带上级别与类别，实际 %+v", ev[0])
			}
		})
	}
}

func TestReportFindingEvidenceVerifyBlockLeavesNothingBehind(t *testing.T) {
	ts, _ := evidenceVerifyFixture(t, EvidenceVerifyBlock, nil)
	ctx, l := withToolOutputLedger(t.Context())
	l.Add("Server: " + evRealHost)
	got := reportEvidence(t, ctx, ts, "GET https://"+evFakePath+" 返回 200，Server: "+evFakeHost, "")
	if got.recorded {
		t.Fatal("block 档一个锚点都没找到出处时不该入库")
	}
	for _, needle := range []string{"证据逐字回验未通过", evFakePath, "record_fact"} {
		if !strings.Contains(got.raw, needle) {
			t.Errorf("打回的话里应有 %q，实际：%s", needle, got.raw)
		}
	}
	nodes, err := ts.ts.ListByKind(db.KindFinding, 10)
	if err != nil || len(nodes) != 0 {
		t.Fatalf("打回后不该留下漏洞节点：nodes=%d err=%v", len(nodes), err)
	}
	if ts.writes.Findings != 0 {
		t.Fatalf("打回不该计入写回：Findings=%d", ts.writes.Findings)
	}
}

// TestCaptureRunSessionBlocksFabricatedEvidence 走真实路径（captureRunSession）：report_finding 自己的
// 入参里就是 evidence 原文，不能进本 run 的工具 I/O 台账——否则每个锚点必然在台账里找到「出处」
// （锚点就是 evidence 的子串），verdict 恒为 all，block 档永远打不回，编造的证据还会被时间线与遥测
// 记成「证据回验 n/n / accepted」。这里模型什么工具都没调，直接上报一条编造的 evidence：
// block 档应当在入库前打回。
func TestCaptureRunSessionBlocksFabricatedEvidence(t *testing.T) {
	ts, gates := evidenceVerifyFixture(t, EvidenceVerifyBlock, nil)
	fabricated := "GET https://" + evFakePath + " 返回 200，Server: " + evFakeHost + "，匿名可读全部订单"
	const callID = "call-report-fabricated"
	turn := 0
	provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		turn++
		events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
		if turn == 1 {
			events = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: callID, ToolName: "report_finding"},
				{Type: llm.SEToolInputJSON, Text: fmt.Sprintf(`{"vulnclass":"IDOR","severity":"high","summary":"订单接口未授权可读","evidence":%q}`, fabricated)},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		}
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}}
	s := agentcore.NewSession(agentcore.Options{Provider: provider, Tools: []tool.CoreTool{ts.addFinding()},
		PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir(), MaxTurns: 4})
	defer s.Close()
	var activities []db.Activity
	if _, _, err := captureRunSession(t.Context(), s, "report the finding", func(a db.Activity) {
		activities = append(activities, a)
	}); err != nil {
		t.Fatal(err)
	}
	var result *db.Activity
	for i := range activities {
		if activities[i].Kind == "tool_result" && activities[i].ToolUseID == callID {
			result = &activities[i]
		}
	}
	if result == nil {
		t.Fatalf("没看到 report_finding 的结果：%+v", activities)
	}
	if !result.IsError || !strings.Contains(result.Detail, "证据逐字回验未通过") {
		t.Fatalf("编造的 evidence 在 block 档应当被打回（自证不算出处），实际：is_error=%v %q", result.IsError, result.Detail)
	}
	if ts.writes.Findings != 0 {
		t.Fatalf("打回不该计入写回：Findings=%d", ts.writes.Findings)
	}
	if nodes, err := ts.ts.ListByKind(db.KindFinding, 10); err != nil || len(nodes) != 0 {
		t.Fatalf("打回后不该留下漏洞节点：nodes=%d err=%v", len(nodes), err)
	}
	ev := evidenceGates(gates)
	if len(ev) != 1 || ev[0].Action != "rejected" || ev[0].Meta["verdict"] != "none" {
		t.Fatalf("遥测 = %+v, want rejected / none", ev)
	}
}

func seedBoundExchange(t *testing.T, tr *traffic.Traffic, id, body string) {
	t.Helper()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'shop.example.test','GET','/api/orders','https://shop.example.test/api/orders',200,'application/json',2,?,'')`,
		id, time.Now().Unix(), len(body)); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body,resp_blob) VALUES(?,?,?,'HTTP 200\nContent-Type: application/json\n',?,NULL)`,
		id, "GET /api/orders HTTP/1.1\nHost: shop.example.test\n", []byte("{}"), []byte(body)); err != nil {
		t.Fatal(err)
	}
}

// 工具回显里没有的锚点，在绑定流量的原文里找到就算有出处。
func TestReportFindingEvidenceVerifyUsesBoundTraffic(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })
	d := testDB(t)
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	seedBoundExchange(t, tr, "fx-1001", `{"url":"https://`+evPath+`","node":"`+evRealHost+`"}`)
	ts, gates := evidenceVerifyFixture(t, EvidenceVerifyWarn, evidence.New(d, tr, filepath.Join(dir, "evidence")))
	got := reportEvidence(t, t.Context(), ts, "GET https://"+evPath+" 返回 200，Server: "+evRealHost, `,"traffic_refs":[{"traffic_id":"fx-1001","role":"proof"}]`)
	if !got.recorded || got.check != nil {
		t.Fatalf("锚点都在绑定流量里，不该附注：recorded=%v check=%+v\n%s", got.recorded, got.check, got.raw)
	}
	ev := evidenceGates(gates)
	if len(ev) != 1 || ev[0].Action != "accepted" || metaInt(t, ev[0].Meta, "matched") != 2 {
		t.Fatalf("遥测 = %+v, want accepted 且 matched=2", ev)
	}
}

// trafficUnreadableRecorder 入库正常（忽略流量引用），但读不出绑定流量的原文。
type trafficUnreadableRecorder struct{ FindingRecorder }

func (r trafficUnreadableRecorder) Record(ctx context.Context, in db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
	return r.FindingRecorder.Record(ctx, in, nil)
}

func (trafficUnreadableRecorder) EvidenceText(context.Context, []db.TrafficRef, func(string) error) error {
	return errors.New("fixture traffic unreadable")
}

// 绑定流量没读出来：只拿台账核对，这时即使一个锚点都没找到也不打回（无从排除锚点在流量里）。
func TestReportFindingEvidenceVerifyDoesNotBlockOnUnreadableTraffic(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ts, gates := evidenceVerifyFixture(t, EvidenceVerifyBlock, trafficUnreadableRecorder{evidence.New(d, nil, t.TempDir())})
	ctx, l := withToolOutputLedger(t.Context())
	l.Add("GET " + evPath + " 200")
	got := reportEvidence(t, ctx, ts, "GET https://"+evFakePath+" 返回 200，Server: "+evFakeHost, `,"traffic_refs":[{"traffic_id":"fx-missing","role":"proof"}]`)
	if !got.recorded || got.check == nil || got.check.Verdict != "none" || !strings.Contains(got.check.Note, "绑定流量没读出来") {
		t.Fatalf("流量读不出来时不该打回，附注里要说明：recorded=%v check=%+v\n%s", got.recorded, got.check, got.raw)
	}
	ev := evidenceGates(gates)
	if len(ev) != 1 || ev[0].Action != "warned" {
		t.Fatalf("遥测 = %+v, want warned", ev)
	}
}

// inputRecorder 记下 report_finding 交来的登记入参。
type inputRecorder struct{ input *db.RecordFindingInput }

func (r *inputRecorder) Record(_ context.Context, in db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
	r.input = &in
	return &db.RecordedFinding{FindingID: 1, NodeID: 1, Traffic: &db.FindingTraffic{}}, nil
}

// TestReportFindingHandsEvidenceCheckToTheRecorder 核对过就把证据回验的结果随登记入参交出去（时间线上
// 「证据回验」那一笔靠它）；没核对过——档位关、evidence 里没有锚点、手头没有出处——就不带。
func TestReportFindingHandsEvidenceCheckToTheRecorder(t *testing.T) {
	evReal := "GET https://" + evPath + "?userId=1001 返回 200，Server: " + evRealHost + "，匿名可读全部订单"
	evPartial := "GET https://" + evPath + "?userId=1001 返回 200，Server: " + evFakeHost + "，匿名可读全部订单"
	ledgerWith := func(texts ...string) context.Context {
		ctx, l := withToolOutputLedger(t.Context())
		for _, text := range texts {
			l.Add(text)
		}
		return ctx
	}
	for _, tc := range []struct {
		name     string
		mode     EvidenceVerifyMode
		ctx      context.Context
		evidence string
		want     *db.FindingEvidenceCheck // nil = 不带
	}{
		{"warn：一部分找到", EvidenceVerifyWarn, ledgerWith("GET " + evPath + " 200"), evPartial,
			&db.FindingEvidenceCheck{Verdict: "partial", Anchors: 2, Matched: 1, Mode: "warn", Missing: []string{evFakeHost}}},
		{"warn：全部找到", EvidenceVerifyWarn, ledgerWith("GET " + evPath + " 200\nServer: " + evRealHost), evReal,
			&db.FindingEvidenceCheck{Verdict: "all", Anchors: 2, Matched: 2, Mode: "warn", Missing: []string{}}},
		{"off：不核对", EvidenceVerifyOff, t.Context(), evPartial, nil},
		{"手头没有出处：不核对", EvidenceVerifyWarn, t.Context(), evPartial, nil},
		{"evidence 里没有锚点：不核对", EvidenceVerifyWarn, ledgerWith("anything"),
			"curl -s https://x.io/ 请求该接口两次，带权限与不带权限的返回相同，属于越权读取。", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &inputRecorder{}
			ts, _ := evidenceVerifyFixture(t, tc.mode, rec)
			if got := reportEvidence(t, tc.ctx, ts, tc.evidence, ""); !got.recorded {
				t.Fatalf("应照常入库：%s", got.raw)
			}
			if !reflect.DeepEqual(rec.input.EvidenceCheck, tc.want) {
				t.Fatalf("登记入参里的证据回验 = %+v，想要 %+v", rec.input.EvidenceCheck, tc.want)
			}
		})
	}
}
