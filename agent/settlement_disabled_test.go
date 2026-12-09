package agent

import (
	"slices"
	"testing"
)

// worker 收尾阶段的禁止名单必须覆盖一切探测入口，不能只写 Bash：Monitor 与 Bash 是
// 同一个后台 Spawn 底层，交互 shell 的 shell_* 与 MCP 扫描工具（deferred 名单）同样是
// 探测本体。SDK 执行层（harness execOne）按这份名单拦，只钉 Bash 挡不住换名绕过。
func TestWorkerSettlementDisabledToolsCoverProbeEntries(t *testing.T) {
	deferred := []string{"mcp__browser__navigate", "mcp__snoweyes__scan"}
	got := workerSettlementDisabledTools(deferred)
	for _, want := range []string{
		"Bash", "Monitor",
		"shell_open", "shell_send", "shell_read", "shell_close", "shell_list",
		"mcp__browser__navigate", "mcp__snoweyes__scan",
	} {
		if !slices.Contains(got, want) {
			t.Fatalf("收尾禁止名单缺 %q：%v", want, got)
		}
	}
	// 收尾仍要能写回：写回类工具与 ExecuteExtraTool 本体不能被禁（内层名字由 execOne 核对）。
	for _, mustNot := range []string{"record_fact", "insert_assets", "report_finding", "ExecuteExtraTool"} {
		if slices.Contains(got, mustNot) {
			t.Fatalf("收尾禁止名单不该含 %q：%v", mustNot, got)
		}
	}
	// 没有延迟工具时也照样覆盖本机探测入口。
	if got := workerSettlementDisabledTools(nil); !slices.Contains(got, "Bash") || !slices.Contains(got, "Monitor") {
		t.Fatalf("无 deferred 时名单也不完整：%v", got)
	}
}
