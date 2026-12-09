package server

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// 装配侧的情报写入器在「开关已关」时要返回可原样回显的业务错误：agent 侧的
// intelligenceStoreErrorText 只放行业务错误，普通 error 会被降级成「请稍后重试」，
// 模型就看不到「功能已关闭」这句可执行的话，会反复重试。
//
// wireTools 一次改写 8 个包级钩子（assembly.go:311-319、363），其中大部分闭包捕获
// 的是本用例 newTestManager 的 *db.DB，而它的池在用例结束时关闭。只还原其中两个会
// 把指向已关闭池的闭包漏给同包后面的用例——这里整组存旧值、逆序还原。settings 用
// captureSettings：task_intelligence_enabled 是跨包共享键，按存在性还原（原值写回 /
// 原本不存在则删掉），不直接 DELETE。
func TestIntelligenceRecordWiringReturnsBusinessErrorWhenDisabled(t *testing.T) {
	m := newTestManager(t, t.TempDir())

	// 整组还原：wireTools 改写的每个包级钩子都要存旧值（先登记 → 最后执行）。
	oldTraffic := agent.FindingTrafficBindingEnabled
	oldEvidence := agent.EvidenceVerifyModeFn
	oldIdle := agent.IdleStopConfigFn
	oldWriteBack := agent.WriteBackNoted
	oldEnabled := agent.IntelligenceEnabled
	oldQuery := agent.IntelligenceQuery
	oldRecord := agent.IntelligenceRecord
	oldResolve := agent.ToolResolve
	t.Cleanup(func() {
		agent.FindingTrafficBindingEnabled = oldTraffic
		agent.EvidenceVerifyModeFn = oldEvidence
		agent.IdleStopConfigFn = oldIdle
		agent.WriteBackNoted = oldWriteBack
		agent.IntelligenceEnabled = oldEnabled
		agent.IntelligenceQuery = oldQuery
		agent.IntelligenceRecord = oldRecord
		agent.ToolResolve = oldResolve
	})

	// 开关按存在性还原，且必须在 wireTools 之前快照（它不读这个键，但别的包会改）。
	snap := captureSettings(t, m.pg, db.SettingTaskIntelligence)
	t.Cleanup(func() { snap.restore(t) })
	if err := m.pg.SetSetting(db.SettingTaskIntelligence, "false"); err != nil {
		t.Fatal(err)
	}

	wireTools(m.pg, nil)
	if agent.IntelligenceRecord == nil {
		t.Fatal("wireTools 没有接上情报写入器")
	}
	_, err := agent.IntelligenceRecord(context.Background(), 1, 1, "qa", db.IntelligenceInput{Kind: "lead", Title: "t", Content: "c", Evidence: "e", Confidence: "observed"})
	if err == nil {
		t.Fatal("开关关闭时写入应当失败")
	}
	var business agent.IntelligenceBusinessError
	if !errors.As(err, &business) {
		t.Fatalf("应当是 IntelligenceBusinessError（agent 侧才会原样回显），实际 %T: %v", err, err)
	}
}
