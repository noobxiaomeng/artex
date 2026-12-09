package server

import (
	"os"
	"strings"
	"testing"
)

// TestDedicatedWorkerFastPathReadsUnderLock 钉住 dedicatedWorkerForTask 的快速路径：
// bundle.dedicatedWorkers 的写在同一把锁（taskAgentMu）里，锁外读它就是一个未同步的
// map 读写——Go 运行时对并发 map 读写是 fatal 错误，不是「读到旧值」那么轻。
//
// 数据竞争用 -race 才测得出来，而本机 CGO 关着（没有 gcc），所以这里钉结构：
// 函数体里第一次出现 dedicatedWorkers[agentKey] 必须在第一次 taskAgentMu.Lock() 之后。
// 新增第二个专职 agent key 时窗口会从「几纳秒」放大到「整次插入」，这条钉子防的就是那天。
func TestDedicatedWorkerFastPathReadsUnderLock(t *testing.T) {
	src, err := os.ReadFile("task_llm.go")
	if err != nil {
		t.Fatalf("读 task_llm.go：%v", err)
	}
	body := funcBody(t, string(src), "func (s *Server) dedicatedWorkerForTask(")

	firstRead := strings.Index(body, "dedicatedWorkers[agentKey]")
	if firstRead < 0 {
		t.Fatalf("dedicatedWorkerForTask 里找不到 dedicatedWorkers[agentKey]（用例与实现脱节）")
	}
	firstLock := strings.Index(body, "s.taskAgentMu.Lock()")
	if firstLock < 0 {
		t.Fatalf("dedicatedWorkerForTask 里找不到 taskAgentMu.Lock()（用例与实现脱节）")
	}
	if firstRead < firstLock {
		t.Fatalf("dedicatedWorkers[agentKey] 在 taskAgentMu.Lock() 之前就被读了：这是与锁内写并发的 map 读写\n%s", body[:firstRead+40])
	}
	if !strings.Contains(body, "s.lockedDedicatedWorker(t.ID, agentKey)") {
		t.Fatalf("快速路径必须走 lockedDedicatedWorker（锁内读），当前函数体里没有它")
	}
}

// funcBody 截出 src 里以 signature 开头、到下一个顶格 "}" 为止的函数体。
func funcBody(t *testing.T, src, signature string) string {
	t.Helper()
	start := strings.Index(src, signature)
	if start < 0 {
		t.Fatalf("源码里找不到 %q", signature)
	}
	rest := src[start:]
	if end := strings.Index(rest, "\n}\n"); end >= 0 {
		return rest[:end]
	}
	return rest
}
