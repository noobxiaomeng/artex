package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
)

// TestDeferredIllegalWrapperCorrelatesCall 钉住「非法包装的拒绝要能对上模型那一次调用」：
// 只落一条 denied 不够，audit 里的 correlation 必须不是 unavailable、tool_use_id 与
// run_id 要填上——拦截历史页的「定位来源」靠它跳到具体调用。对照的是同包里
// TestDeferredIllegalWrapperLeavesDeniedRecord（只查落账，不查 correlation）。
//
// 包装调用在 guard.preToolUse 的解包分支里就被拒了，走不到 applyIntercept 的
// WithCall；修复前这里的 audit 恒为 correlation=unavailable。decision_source 仍是
// unknown（rule_id=0 且 reason 不以「[模型]」开头），那是 db.interceptSource 的口径，
// 与认领调用无关，所以这里只断言 correlation 那一组字段。
func TestDeferredIllegalWrapperCorrelatesCall(t *testing.T) {
	fx := deferredFixtureWithRules(t, []string{"Bash"}) // 不需要规则：拒绝发生在规则之前
	g := guard.NewWithInterceptor(fx.ic)
	taskID := "deferred-illegal-correlation"
	t.Cleanup(func() {
		if _, err := fx.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, taskID); err != nil {
			t.Errorf("清理 intercept_pending: %v", err)
		}
	})

	// 带上捕获层的 trace：与 agent/capture.go 的接线一致（Trace.Start 用的是原始
	// ev.ToolUse.Input），guard 侧要用同一份原始入参算摘要才认领得到这次调用。
	ctx := intercept.WithTaskContext(context.Background(), taskID, "test-agent", nil)
	ctx, trace := intercept.WithTrace(ctx, "", nil)

	const toolUseID = "toolu_illegal_1"
	// 非 JSON 的包装：既是最常见的畸形形态，也验证摘要按原始字节算（而不是
	// historySafeInput 包成 JSON 字符串之后的字节）。
	raw := []byte(`not json`)
	trace.Start(toolUseID, deferredWrapperName, raw)

	blocked, msg, _ := g.Hooks().PreToolUse(ctx, deferredWrapperName, raw)
	if !blocked {
		t.Fatalf("非法包装应被 block，实际放行（msg=%q）", msg)
	}

	var correlation, gotToolUseID, gotRunID string
	err := fx.pg.QueryRow(`SELECT audit->>'correlation', COALESCE(audit->>'tool_use_id',''), COALESCE(audit->>'run_id','')
FROM intercept_pending WHERE task_id=$1 AND status='denied' ORDER BY id DESC LIMIT 1`, taskID).
		Scan(&correlation, &gotToolUseID, &gotRunID)
	if err != nil {
		t.Fatalf("读被拒包装的 audit: %v", err)
	}
	if correlation != "exact" {
		t.Errorf("被拒包装没对上调用：correlation = %q（期望 exact，unavailable 说明 Log 前没 WithCall）", correlation)
	}
	if gotToolUseID != toolUseID {
		t.Errorf("tool_use_id = %q，期望 %q", gotToolUseID, toolUseID)
	}
	if gotRunID == "" {
		t.Error("run_id 为空：没有带上捕获层的 trace 上下文")
	}
}
