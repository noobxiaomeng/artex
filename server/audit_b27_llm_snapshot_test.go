package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"testing"
)

// 装配 worker/planner/专职 worker 时（agentsForTask / dedicatedWorkerForTask）只持
// s.taskAgentMu，而 setLLMState 在 t.llmMu 下改写 ActiveLLMProfileID——两把锁互不相交，
// 直接解引用 *Task 的这个字段就是跨锁读写同一字段（项目从不跑 -race，所以没暴露；最坏
// 后果是 findings.llm_profile 记旧值/空串）。
//
// 修法是统一走 t.llmStateSnapshot()（与 taskRuntimeAvailable / dto / finding_intake 等
// 读点同一口径）。本机没有 C 工具链、跑不了 -race，所以锁纪律在源码层钉住：task_llm.go
// 里不许再出现 `t.ActiveLLMProfileID` 形式的直接读。
func TestTaskLLMReadsActiveProfileViaSnapshot(t *testing.T) {
	src, err := os.ReadFile("task_llm.go")
	if err != nil {
		t.Fatalf("read task_llm.go: %v", err)
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "task_llm.go", src, 0)
	if err != nil {
		t.Fatalf("parse task_llm.go: %v", err)
	}
	sawSnapshot := false
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil {
			return true
		}
		switch sel.Sel.Name {
		case "llmStateSnapshot":
			sawSnapshot = true
		case "ActiveLLMProfileID":
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "t" {
				t.Errorf("task_llm.go:%d: 直接读 t.ActiveLLMProfileID（只持 taskAgentMu，与 llmMu 写入构成数据竞争）；应改用 t.llmStateSnapshot().ActiveID",
					fset.Position(sel.Pos()).Line)
			}
		}
		return true
	})
	// 扫描必须真的看到快照调用，否则解析空转会把用例做成永远绿。
	if !sawSnapshot {
		t.Fatal("task_llm.go 里没有找到 llmStateSnapshot 读点，扫描可能没生效")
	}
}
