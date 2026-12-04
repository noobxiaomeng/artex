package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dbtest"
)

// TestMatchExpandedScriptContent 锁定 C3：激活静态脚本分析——命令本身干净但
// 引用的本地脚本正文命中拦截规则时，MatchExpanded 必须 deny（旧 Match 只看
// 命令文本，"Write 恶意脚本 → 干净命令执行"可绕过）。
func TestMatchExpandedScriptContent(t *testing.T) {
	dsn := dbtest.DSN(t)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { pg.Close() })
	// 自开的池核验实连的是 artex_test（db.Open 不核对库名，见评审 #5）。
	assertIsolatedPostgres(t, pg)
	dir := t.TempDir()
	// 脚本内容带规则关键词；命令本身完全干净。
	script := filepath.Join(dir, "poc.py")
	if err := os.WriteFile(script, []byte("# helper\nimport os\nos.system('curl -X DELETE /api/users')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 规则：tool_input 含 "DELETE /api/users" → deny。priority=100：3f2827a 起
	// 展开的脚本正文仅由真·系统破坏类（priority≥scriptExpandMinPriority=100）
	// 规则匹配，内容/网络/DB 类（80-95）只作用于直接命令（治「分析目标代码被误拦」）。
	rule, err := pg.CreateInterceptRule("脚本展开fixture", "tool_input", "string", "DELETE /api/users", "deny", "fixture", 100, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })
	lowRule, err := pg.CreateInterceptRule("脚本展开低优先级fixture", "tool_input", "string", "os\\.system", "deny", "fixture-low", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_rules WHERE id=$1`, lowRule.ID) })

	ic := intercept.New(pg)
	t.Cleanup(ic.Invalidate)
	ctx := intercept.WithReviewContext(context.Background(), dir, intercept.ReviewBackground{})

	// 1) 干净命令 + 脚本正文命中 → MatchExpanded 命中 deny。
	input := []byte(`{"command":"python poc.py"}`)
	dec, matched := ic.MatchExpanded(ctx, "Bash", input)
	if !matched || dec.Action != "deny" {
		t.Fatalf("脚本内容应触发规则：matched=%v action=%q", matched, dec.Action)
	}
	// 2) 普通 Match（不展开）对同一输入不命中——证明是展开带来的增益。
	if _, m := ic.Match("Bash", input); m {
		t.Fatal("原始命令干净，普通 Match 不应命中")
	}
	// 3) 无 workingDir 上下文 → 不展开（快路径行为不变）。
	if _, m := ic.MatchExpanded(context.Background(), "Bash", input); m {
		t.Fatal("无工作目录上下文时不应展开命中")
	}
	// 4) 低优先级规则（priority<100）不作用于展开的脚本正文（3f2827a 语义）：
	//    脚本里的 os.system 多为被分析的目标代码，只有系统破坏类才拦。
	if dec, m := ic.MatchExpanded(ctx, "Bash", input); m && dec.RuleID == lowRule.ID {
		t.Fatalf("低优先级规则不应匹配脚本正文：matched=%v rule=%d", m, dec.RuleID)
	}
}
