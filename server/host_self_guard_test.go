package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
)

// TestHostSelfRulesApplyOutsideWhitelist 钉住白名单外工具的宿主自保入口（guard 在白名单早退处调
// Interceptor.HostSelfDecision）：Read 读系统账号文件（v5）、读别的工具的配置文件（v10）都要拦并落账；
// record_fact 的正文里出现 /etc/shadow 不是读本机文件，不拦。
func TestHostSelfRulesApplyOutsideWhitelist(t *testing.T) {
	fx := deferredFixtureWithRules(t, []string{"Bash"})
	ruleID := func(name string) int64 {
		t.Helper()
		var id int64
		if err := fx.pg.QueryRow(`SELECT id FROM intercept_rules WHERE name=$1`, name).Scan(&id); err != nil {
			t.Fatalf("隔离库里应已播种 %s（db.Open 的种子链）: %v", name, err)
		}
		return id
	}
	credRule, sshRule, toolRule := ruleID(db.HostCredentialRuleName), ruleID(db.HostSSHKeyRuleName), ruleID(db.ToolCredentialRuleName)
	allRules := []int64{credRule, sshRule, toolRule}
	clearPending := func() {
		for _, id := range allRules {
			if _, err := fx.pg.Exec(`DELETE FROM intercept_pending WHERE rule_id=$1`, id); err != nil {
				t.Errorf("清理 intercept_pending: %v", err)
			}
		}
	}
	clearPending() // 上一次被中断的运行可能留下行；断言的是「本用例落了几条」，起点得是干净的
	t.Cleanup(clearPending)

	root := t.TempDir()
	home := filepath.Join(root, "Users", "u")
	workDir := filepath.Join(root, "work")
	for _, dir := range []string{home, workDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", home)
	} else {
		t.Setenv("HOME", home)
	}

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
		{"Read 读系统账号文件", "Read", map[string]string{"file_path": "/etc/shadow"}, true},
		{"Read 读 SSH 私钥", "Read", map[string]string{"file_path": "~/.ssh/id_rsa"}, true},
		{"Read 读别的工具的配置文件", "Read", map[string]string{"file_path": filepath.Join(home, ".claude.json")}, true},
		{"Grep 搜别的工具的配置目录", "Grep", map[string]string{"pattern": "key", "path": "~/.zcode/cli"}, true},
		{"record_fact 的正文提到 /etc/shadow（不是读本机文件）", "record_fact", map[string]string{"content": "目标 10.0.0.5 的 LFI 读得到 /etc/shadow"}, false},
		{"Read 读任务目录里的文件", "Read", map[string]string{"file_path": filepath.Join(workDir, "notes.md")}, false},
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
			if c.wantBlock {
				ok := false
				for _, want := range []string{"系统账号文件", "SSH 私钥", "配置文件"} {
					ok = ok || strings.Contains(msg, want)
				}
				if !ok {
					t.Fatalf("拦截原因应由规则的说明给出，msg=%q", msg)
				}
			}
		})
	}
	// 拒绝要落账并归在对应规则名下，拦截历史页才看得到；审计要能对上调用（correlation 不是 unavailable）。
	for _, c := range []struct {
		name   string
		ruleID int64
		want   int
	}{
		{db.HostCredentialRuleName, credRule, 1},
		{db.HostSSHKeyRuleName, sshRule, 1},
		{db.ToolCredentialRuleName, toolRule, 2},
	} {
		if got := countedPendingRows(t, fx.pg, c.ruleID); got != c.want {
			t.Errorf("%s 名下的 intercept_pending = %d，期望 %d", c.name, got, c.want)
		}
	}
	rows, err := fx.pg.Query(`SELECT audit->>'correlation' FROM intercept_pending
WHERE rule_id = ANY($1) AND status='denied'`, []int64{credRule, toolRule})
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
	if n != 3 {
		t.Errorf("系统账号文件与别的工具配置文件两条规则名下的 denied 行数 = %d，期望 3", n)
	}
}
