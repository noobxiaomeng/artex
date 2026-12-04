package agent

import (
	"fmt"
	"strings"
	"testing"
)

// 覆盖缺口提醒（server/coverage_nudge.go 排进触发列表）要带出正文并说明是系统提醒；不能掉进
// 「意图结束」那条默认分支（那会写成「意图 #0 的 worker 结束」），同批的其它触发照常渲染。
func TestRenderTriggersCoverageGap(t *testing.T) {
	_, ts, _, intent := profileNetStore(t)
	detail := "覆盖缺口提醒：endpoint 类资产有 4 个还没测过【越权】。本轮请优先对它派 1 条意图。"
	out := renderTriggers(ts, []TriggerEvent{
		{Kind: "coverage_gap", Detail: detail},
		{Kind: "done", IntentID: intent.ID},
	})
	for _, want := range []string{"系统提醒", detail, fmt.Sprintf("意图 #%d（", intent.ID)} {
		if !strings.Contains(out, want) {
			t.Errorf("触发列表应包含 %q，实际：%s", want, out)
		}
	}
	if strings.Contains(out, "意图 #0") {
		t.Errorf("覆盖缺口提醒不该被当成一条「意图结束」，实际：%s", out)
	}
}

// 漏洞情报提醒（server/vulnintel_hints.go 排进触发列表）同样要带出正文、说明是系统提醒、点明是离线漏洞库
// 新同步进来的 CVE；不能掉进默认分支，同批的其它触发照常渲染。
func TestRenderTriggersVulnIntel(t *testing.T) {
	_, ts, _, intent := profileNetStore(t)
	detail := "离线漏洞库刚同步进来 2 条与本任务资产上的产品相关的 CVE（tomcat）。\n- CVE-2099-7001（CVSS 9.8；在野利用）"
	out := renderTriggers(ts, []TriggerEvent{
		{Kind: TriggerVulnIntel, Detail: detail},
		{Kind: "done", IntentID: intent.ID},
	})
	for _, want := range []string{"系统提醒", "漏洞库", detail, fmt.Sprintf("意图 #%d（", intent.ID)} {
		if !strings.Contains(out, want) {
			t.Errorf("触发列表应包含 %q，实际：%s", want, out)
		}
	}
	if strings.Contains(out, "意图 #0") {
		t.Errorf("漏洞情报提醒不该被当成一条「意图结束」，实际：%s", out)
	}
}
