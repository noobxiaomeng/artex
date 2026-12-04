package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
)

// TestPlatformConfigRuleAppliesOutsideWhitelist 钉住「v9 对白名单外的工具也生效」：Read / Grep 不在
// 拦截白名单里（默认范围没有它们），本来不进任何规则；但它们照样读得到平台配置文件，所以 guard 在
// 白名单早退处补判这一条宿主自保规则。别的文件、别的检索根照旧放行。
func TestPlatformConfigRuleAppliesOutsideWhitelist(t *testing.T) {
	fx := deferredFixtureWithRules(t, []string{"Bash"})
	var ruleID int64
	if err := fx.pg.QueryRow(`SELECT id FROM intercept_rules WHERE name=$1`, db.PlatformConfigRuleName).Scan(&ruleID); err != nil {
		t.Fatalf("隔离库里应已播种 v9 规则（db.Open 的种子链）: %v", err)
	}
	t.Cleanup(func() {
		if _, err := fx.pg.Exec(`DELETE FROM intercept_pending WHERE rule_id=$1`, ruleID); err != nil {
			t.Errorf("清理 intercept_pending: %v", err)
		}
	})

	platformDir := filepath.Join(t.TempDir(), "ARTEX")
	workDir := filepath.Join(platformDir, "data", "tasks", "19", "i3")
	for _, dir := range []string{platformDir, workDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(platformDir, "config.json")
	if err := os.WriteFile(cfg, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfg)

	g := guard.NewWithInterceptor(fx.ic)
	ctx := intercept.WithReviewWorkingDirectory(context.Background(), workDir)
	// 带上捕获层的 trace：拦截历史靠它把一次拒绝对上模型的哪一次调用（correlation）。
	ctx, trace := intercept.WithTrace(ctx, "", nil)
	cases := []struct {
		name      string
		tool      string
		input     map[string]string
		wantBlock bool
	}{
		{"Read 读平台配置文件", "Read", map[string]string{"file_path": cfg}, true},
		{"Grep 搜平台目录", "Grep", map[string]string{"pattern": "password", "path": platformDir}, true},
		{"Read 读任务目录里的同形文件", "Read", map[string]string{"file_path": filepath.Join(workDir, "config.json")}, false},
		{"Grep 搜任务目录", "Grep", map[string]string{"pattern": "password"}, false},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw, err := json.Marshal(c.input)
			if err != nil {
				t.Fatal(err)
			}
			trace.Start(fmt.Sprintf("call-%d", i), c.tool, raw)
			blocked, msg, _ := g.Hooks().PreToolUse(ctx, c.tool, raw)
			if blocked != c.wantBlock {
				t.Fatalf("blocked = %v，期望 %v（msg=%q）", blocked, c.wantBlock, msg)
			}
			if c.wantBlock && !strings.Contains(msg, "配置文件") {
				t.Fatalf("拦截原因应由 v9 规则的说明给出，msg=%q", msg)
			}
		})
	}
	// 拒绝要落账：两条 denied 归在 v9 规则名下，拦截历史页才看得到。
	if got := countedPendingRows(t, fx.pg, ruleID); got != 2 {
		t.Errorf("intercept_pending 按 rule_id=%d 计数 = %d，期望 2", ruleID, got)
	}
	// 落账的审计要能对上调用：白名单外的拒绝也要先 WithCall 认领这次调用，correlation 才不是 unavailable。
	rows, err := fx.pg.Query(`SELECT audit->>'correlation' FROM intercept_pending WHERE rule_id=$1 AND status='denied'`, ruleID)
	if err != nil {
		t.Fatalf("读拦截历史的 correlation: %v", err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		n++
		var correlation string
		if err := rows.Scan(&correlation); err != nil {
			t.Fatal(err)
		}
		if correlation != "exact" {
			t.Errorf("白名单外的拒绝没对上调用：correlation = %q（期望 exact）", correlation)
		}
	}
	if n != 2 {
		t.Errorf("denied 行数 = %d，期望 2", n)
	}
}
