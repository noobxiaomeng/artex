package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
)

// TestJudgeScopeSkipsModelButRulesStillGuard 判官开着、调用不在裁决范围内时不碰模型，静态规则照常拦
// （2026-12-10 老大定：语义裁决只留必须项，任务 #30 复盘 R2）。走完整的钩子：规则 → 裁决范围 → 免裁决放行并留痕。
func TestJudgeScopeSkipsModelButRulesStillGuard(t *testing.T) {
	fx := deferredFixtureWithRules(t, []string{"Bash", "Write"})
	restoreJudgeSettings(t, fx.pg)
	calls := 0
	fx.ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		calls++
		return intercept.Decision{Action: "deny", Message: "判官拒绝"}, nil
	})
	if err := fx.ic.SetJudgeConfig(intercept.JudgeConfig{
		Enabled: true, Mode: intercept.JudgeModeFreeform, FailAction: "deny", RetryCount: 0,
		AskTimeoutSeconds: 1, AskTimeoutAction: "deny",
	}); err != nil {
		t.Fatal(err)
	}
	var selfRule int64
	if err := fx.pg.QueryRow(`SELECT id FROM intercept_rules WHERE name=$1`, db.ArtexSelfRuleName).Scan(&selfRule); err != nil {
		t.Fatalf("隔离库里应已播种 %s: %v", db.ArtexSelfRuleName, err)
	}
	selfDenies := func() int { return countedPendingRows(t, fx.pg, selfRule) }
	skipped := func() int {
		t.Helper()
		var n int
		if err := fx.pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE reason LIKE '[免语义裁决]%'`).Scan(&n); err != nil {
			t.Fatalf("统计免语义裁决的放行记录: %v", err)
		}
		return n
	}

	platformData := t.TempDir()
	prev := intercept.SetPlatformDataDir(platformData)
	t.Cleanup(func() { intercept.SetPlatformDataDir(prev) })
	workDir := filepath.Join(platformData, "tasks", "7", "work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithTaskContext(context.Background(), "7", "worker", nil)
	ctx = intercept.WithReviewWorkingDirectory(ctx, workDir)
	g := guard.NewWithInterceptor(fx.ic)
	call := func(tool string, input map[string]string) (bool, string) {
		t.Helper()
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		blocked, msg, _ := g.Hooks().PreToolUse(ctx, tool, raw)
		return blocked, msg
	}

	// 静态规则在前：Write 往数据目录里别的任务的位置写——规则拒，模型没被叫。
	deniesBefore := selfDenies()
	blocked, _ := call("Write", map[string]string{
		"file_path": filepath.Join(platformData, "tasks", "8", "x.txt"), "content": "x",
	})
	if !blocked || selfDenies() != deniesBefore+1 {
		t.Fatalf("往平台数据目录里写应被「破坏 ARTEX 自身」规则拒：blocked=%v 拒绝 %d → %d", blocked, deniesBefore, selfDenies())
	}
	if calls != 0 {
		t.Fatalf("Write 是读写文件工具，不在裁决范围内，不该叫模型（%d 次）", calls)
	}

	// 免裁决：对目标发包的 curl 放行，模型没被叫，留一条放行记录。
	skipsBefore := skipped()
	blocked, msg := call("Bash", map[string]string{"command": "curl -s http://10.0.0.5/"})
	if blocked || calls != 0 || skipped() != skipsBefore+1 {
		t.Fatalf("对目标发包的 curl 应免裁决放行并留痕：blocked=%v msg=%q calls=%d 记录 %d → %d",
			blocked, msg, calls, skipsBefore, skipped())
	}
	var status string
	var ruleID *int64
	if err := fx.pg.QueryRow(`SELECT status, rule_id FROM intercept_pending WHERE reason LIKE '[免语义裁决]%' ORDER BY id DESC LIMIT 1`).
		Scan(&status, &ruleID); err != nil || status != "allowed" || ruleID != nil {
		t.Fatalf("免语义裁决的记录应是放行、不挂规则：status=%q rule_id=%v err=%v", status, ruleID, err)
	}

	// 范围内：装软件送模型，模型的拒绝原样生效。
	blocked, msg = call("Bash", map[string]string{"command": "pip install requests"})
	if !blocked || calls != 1 || !strings.Contains(msg, "判官拒绝") {
		t.Fatalf("装软件应送模型并按模型结论拒绝：blocked=%v msg=%q calls=%d", blocked, msg, calls)
	}
}
