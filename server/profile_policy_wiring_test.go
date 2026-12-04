package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/artex/taskprofile"
)

// TestProfilePolicyResolverWiring 的唯一目的：让 server/manager.go 里的
// wireProfilePolicy 与 taskprofile import 被 ./server/ 的门禁编译并断言到。
// 接线断了（比如 NewManager 里忘了调 wireProfilePolicy，或拦截器解析器没读 ctx 上的
// Runtime）本用例就会红；它不重造策略逻辑，只验证「manager.go 的那一行真的接上」。
func TestProfilePolicyResolverWiring(t *testing.T) {
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { pg.Close() })
	assertIsolatedPostgres(t, pg)

	ic := intercept.New(pg)
	t.Cleanup(ic.Invalidate)
	wireProfilePolicy(ic)

	// 自建一条目标侧破坏类规则（priority 90，仿 v1 DROP），t.Cleanup 删除。
	rule, err := pg.CreateInterceptRule(
		"[测试] 档位接线 DROP fixture",
		"tool_input", "regex",
		`(?i)\bDROP\s+TABLE\b`,
		"deny", "fixture",
		90, true, false, 60, "deny",
		db.ClassTargetDestructive,
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })
	ic.Invalidate()

	// 红队 Runtime 从内嵌 yaml 取（测试用；生产路径读快照）。
	def, err := taskprofile.Load("redteam")
	if err != nil {
		t.Fatalf("加载 redteam 档: %v", err)
	}
	rt := taskprofile.RuntimeFromDefinition(def)
	input := []byte(`{"command":"DROP TABLE users"}`)

	dec, matched := ic.MatchExpanded(taskprofile.WithRuntime(context.Background(), rt), "Bash", input)
	if !matched {
		t.Fatal("规则应命中")
	}
	if dec.Action != "ask" || !dec.TimeoutEnabled || dec.TimeoutSeconds != 600 || dec.TimeoutAction != "deny" {
		t.Fatalf("红队档应为 ask/600s/deny，实际 action=%q enabled=%v secs=%d timeoutAction=%q",
			dec.Action, dec.TimeoutEnabled, dec.TimeoutSeconds, dec.TimeoutAction)
	}

	dec, matched = ic.MatchExpanded(context.Background(), "Bash", input)
	if !matched {
		t.Fatal("规则应命中")
	}
	if dec.Action != "deny" || dec.TimeoutEnabled {
		t.Fatalf("无档位时应为 deny 且不启用超时，实际 action=%q enabled=%v", dec.Action, dec.TimeoutEnabled)
	}
}
