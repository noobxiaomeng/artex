package agent

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

var allShellToolNames = []string{"Bash", "shell_open", "shell_send", "shell_read", "shell_close", "shell_list"}

func wrapupTextTurn(s string) []llm.StreamEvent {
	return []llm.StreamEvent{{Type: llm.SETextDelta, Text: s}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}, {Type: llm.SEMessageStop}}
}

func wrapupToolTurn(id, name, input string) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SEToolUseStart, ToolID: id, ToolName: name},
		{Type: llm.SEToolInputJSON, Text: input},
		{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		{Type: llm.SEMessageStop},
	}
}

func wrapupContains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// 收尾阶段禁用表必须覆盖 Bash 与全部 5 个交互式 shell 工具：interactive_shell
// 默认对 planner/worker/mainagent/auto 开着，shell_open/shell_send 等会留在收尾
// turn 的 schema 里且能被执行，「不要再运行任何命令/探测」的收尾纪律就漏了。
func TestSettlementDisabledShellToolsCoverAllShellTools(t *testing.T) {
	have := map[string]bool{}
	for _, n := range settlementDisabledShellTools {
		have[n] = true
	}
	for _, n := range allShellToolNames {
		if !have[n] {
			t.Errorf("settlementDisabledShellTools 缺 %q：%v", n, settlementDisabledShellTools)
		}
	}
}

// 收尾 turn 的 schema 里不能残留任何 shell_*（也不该有 Bash）。直接跑 harness
// settlement 流程，截每一次模型调用看到的工具名。
func TestWrapupSettlementHidesShellToolsInWrapUpTurn(t *testing.T) {
	var toolsSeen [][]string
	turns := [][]llm.StreamEvent{
		wrapupToolTurn("a", "Bash", `{"command":"echo 1"}`), // 主阶段：命中 MaxTurns=1
		wrapupTextTurn("已写回并总结"),                            // 收尾阶段：自然结束
	}
	call := func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		names := make([]string, 0, len(req.Tools))
		for _, ts := range req.Tools {
			names = append(names, ts.Name)
		}
		toolsSeen = append(toolsSeen, names)
		evs := turns[len(toolsSeen)-1]
		return func(yield func(llm.StreamEvent, error) bool) {
			for _, ev := range evs {
				if !yield(ev, nil) {
					return
				}
			}
		}
	}
	registry := tool.NewRegistry(tool.NewBash(), tool.NewShellOpen(), tool.NewShellSend(),
		tool.NewShellRead(), tool.NewShellClose(), tool.NewShellList())
	in := harness.QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          registry,
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
		MaxTurns:       1,
		Settlement:     wrapupSettlement("worker", settlementDisabledShellTools),
	}
	for ev, err := range harness.Query(context.Background(), in, harness.QueryDeps{CallModel: call}) {
		if err != nil {
			t.Fatalf("event err: %v", err)
		}
		_ = ev
	}
	if len(toolsSeen) < 2 {
		t.Fatalf("应至少 2 次模型调用(主+收尾)，得 %d", len(toolsSeen))
	}
	if !wrapupContains(toolsSeen[0], "shell_open") {
		t.Fatalf("主阶段应能看到 shell_open：%v", toolsSeen[0])
	}
	for _, n := range allShellToolNames {
		if wrapupContains(toolsSeen[1], n) {
			t.Fatalf("收尾阶段不应再看到 %q：%v", n, toolsSeen[1])
		}
	}
}

// settlementListArg 判 wrapupSettlement* 的第二个实参是不是「以 settlementDisabledShellTools 为底的名单」：
// 直接传这个标识，或者传 workerSettlementDisabledTools(…)（它以这份常量为底再追加，见下一条用例）。
func settlementListArg(expr ast.Expr) bool {
	switch a := expr.(type) {
	case *ast.Ident:
		return a.Name == "settlementDisabledShellTools"
	case *ast.CallExpr:
		id, ok := a.Fun.(*ast.Ident)
		return ok && id.Name == "workerSettlementDisabledTools"
	}
	return false
}

// worker 收尾阶段的名单以 settlementDisabledShellTools 为底（Bash 与全部 shell_* 都在里面），
// 再加上 Monitor；deferred 工具原样追加。两条包各自修了收尾名单（B18 的常量、B09 的追加），
// 这条用例钉住合起来的结果仍然是「一切能发起探测的工具都关掉」。
func TestWorkerSettlementDisabledToolsCoverShellTools(t *testing.T) {
	got := workerSettlementDisabledTools([]string{"mcp_scan_a", "mcp_scan_b"})
	for _, want := range append([]string{"Monitor"}, settlementDisabledShellTools...) {
		if !wrapupContains(got, want) {
			t.Fatalf("worker 收尾名单缺 %q：%v", want, got)
		}
	}
	for _, want := range []string{"mcp_scan_a", "mcp_scan_b"} {
		if !wrapupContains(got, want) {
			t.Fatalf("worker 收尾名单应追加本次装配可见的 deferred 工具 %q：%v", want, got)
		}
	}
	// 不改传入的切片（常量被追加时不能被写坏）。
	if len(settlementDisabledShellTools) != 6 {
		t.Fatalf("settlementDisabledShellTools 被改动了：%v", settlementDisabledShellTools)
	}
}

// 四个 run 路径（worker / planner / chat / mainagent）的收尾表都必须用这份统一
// 常量，而不是各自传 nil 或只写 ["Bash"]。用 go/ast 守卫（不是整份源码正则）：
//   - 注释不参与 AST，把调用形状写进注释不算过；
//   - 按调用点逐个判，worker.go / planner.go 各有普通与 ForTask 两处调用，任何一处
//     退回 ["Bash"] / nil 都会红（此前正则只要求文件里任意一处匹配，ForTask 那条
//     任务 deadline 夹逼路径改回去闸门看不见）。
func TestAgentRunPathsUseSettlementDisabledShellTools(t *testing.T) {
	// 每个文件必须出现的调用点：函数名 → 至少几处，以及「每处第二个实参都必须是
	// settlementDisabledShellTools 这个标识」。
	want := map[string]map[string]int{
		"worker.go":    {"wrapupSettlement": 1, "wrapupSettlementForTask": 1},
		"planner.go":   {"wrapupSettlement": 1, "wrapupSettlementForTask": 1},
		"chat.go":      {"wrapupSettlement": 1},
		"mainagent.go": {"wrapupSettlement": 1},
	}
	for file, fns := range want {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, file, nil, 0) // 注释不解析进 AST
		if err != nil {
			t.Fatalf("解析 %s：%v", file, err)
		}
		seen := map[string]int{}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if !ok {
				return true
			}
			if _, tracked := fns[id.Name]; !tracked {
				return true
			}
			seen[id.Name]++
			// 实参签名：wrapupSettlement(key, disabledTools) /
			// wrapupSettlementForTask(key, disabledTools, clamped) —— 第二个实参必须
			// 是 settlementDisabledShellTools（不是 []string{"Bash"}、不是 nil）。
			// worker 的两处可以传 workerSettlementDisabledTools(def.Deferred)：它以这份常量
			// 为底、再加上 Monitor 与本次装配可见的 deferred 工具（B09：模型换一个工具名就是
			// 同一套执行底层），是这份常量的超集——是否真的以它为底由
			// TestWorkerSettlementDisabledToolsCoverShellTools 从行为上钉住。
			pos := fset.Position(call.Pos())
			if len(call.Args) < 2 {
				t.Errorf("%s:%d %s 实参不足，第二个应当是 settlementDisabledShellTools", file, pos.Line, id.Name)
				return true
			}
			if ok := settlementListArg(call.Args[1]); !ok {
				t.Errorf("%s:%d %s 的 disabledTools 不是 settlementDisabledShellTools（收尾阶段仍会暴露 shell_* 工具）", file, pos.Line, id.Name)
			}
			return true
		})
		for fn, min := range fns {
			if seen[fn] < min {
				t.Errorf("%s 里 %s 只出现 %d 次（至少要 %d 处：普通路径 + 任务 deadline 夹逼路径都要用这份常量）",
					file, fn, seen[fn], min)
			}
		}
	}
}

// 任务 deadline 夹逼的收尾路径（wrapupSettlementForTask，clamped=true）也必须禁掉
// 全部 shell_*。上面的 AST 守卫盯的是调用点传参，这条从行为上钉住 ForTask 生成的
// Settlement：即便传参对了，函数内部若把 DisabledTools 丢掉/覆盖也会红。
func TestWrapupSettlementForTaskDisablesShellTools(t *testing.T) {
	for _, clamped := range []bool{true, false} {
		st := wrapupSettlementForTask("worker", settlementDisabledShellTools, clamped)
		if st == nil {
			t.Fatalf("clamped=%v 返回 nil", clamped)
		}
		have := map[string]bool{}
		for _, n := range st.DisabledTools {
			have[n] = true
		}
		for _, n := range allShellToolNames {
			if !have[n] {
				t.Fatalf("clamped=%v 的收尾表缺 %q：%v（任务到点收尾仍能跑 shell_*）", clamped, n, st.DisabledTools)
			}
		}
	}
}

// ForTask 路径的收尾 turn 同样要在 schema 里看不到 shell_*：跑一次真实的 harness
// 收尾流程（Settlement 取 ForTask 版本），截收尾阶段那次模型调用看到的工具名。
func TestWrapupSettlementForTaskHidesShellToolsInWrapUpTurn(t *testing.T) {
	var toolsSeen [][]string
	turns := [][]llm.StreamEvent{
		wrapupToolTurn("a", "Bash", `{"command":"echo 1"}`), // 主阶段：命中 MaxTurns=1
		wrapupTextTurn("已写回并总结"),                            // 收尾阶段：自然结束
	}
	call := func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		names := make([]string, 0, len(req.Tools))
		for _, ts := range req.Tools {
			names = append(names, ts.Name)
		}
		toolsSeen = append(toolsSeen, names)
		evs := turns[len(toolsSeen)-1]
		return func(yield func(llm.StreamEvent, error) bool) {
			for _, ev := range evs {
				if !yield(ev, nil) {
					return
				}
			}
		}
	}
	registry := tool.NewRegistry(tool.NewBash(), tool.NewShellOpen(), tool.NewShellSend(),
		tool.NewShellRead(), tool.NewShellClose(), tool.NewShellList())
	in := harness.QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          registry,
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
		MaxTurns:       1,
		Settlement:     wrapupSettlementForTask("worker", settlementDisabledShellTools, true),
	}
	for ev, err := range harness.Query(context.Background(), in, harness.QueryDeps{CallModel: call}) {
		if err != nil {
			t.Fatalf("event err: %v", err)
		}
		_ = ev
	}
	if len(toolsSeen) < 2 {
		t.Fatalf("应至少 2 次模型调用(主+收尾)，得 %d", len(toolsSeen))
	}
	if !wrapupContains(toolsSeen[0], "shell_open") {
		t.Fatalf("主阶段应能看到 shell_open：%v", toolsSeen[0])
	}
	for _, n := range allShellToolNames {
		if wrapupContains(toolsSeen[1], n) {
			t.Fatalf("ForTask 收尾阶段不应再看到 %q：%v", n, toolsSeen[1])
		}
	}
}
