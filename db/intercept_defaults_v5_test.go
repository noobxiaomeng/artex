package db

import (
	"regexp"
	"testing"

	"github.com/Autumn-27/artex/taskprofile"
)

// TestSeedDefaultInterceptRulesV5 钉住三条新规则的落库形态与可重复性。
//
// db.Open 已经在 seedBuiltins 里跑过 v5（规则与 flag 通常都已存在），所以用例开头
// 先把 flag 与三条同名规则删掉，回到「未播种」状态；跑两次 seed 验证幂等。
//
// 可重复的前提是 t.Cleanup 把 flag 一起清掉：不清 flag 的话后续任何 db.Open 都当
// 已播种，本用例第二次跑就变成空转（总则 13）；清了 flag，下一次 Open 会自动补回。
func TestSeedDefaultInterceptRulesV5(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	names := []string{HostCredentialRuleName, HostSSHKeyRuleName, ArtexSelfRuleName}
	reset := func() {
		if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v5'`); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name = ANY($1)`, names); err != nil {
			t.Fatal(err)
		}
	}
	reset()
	t.Cleanup(reset) // 后进先出：先 reset，再关库（Close 已先登记，所以这里会先跑）

	if err := d.seedDefaultInterceptRulesV5(); err != nil {
		t.Fatalf("第一次播种: %v", err)
	}
	if err := d.seedDefaultInterceptRulesV5(); err != nil {
		t.Fatalf("第二次播种: %v", err)
	}

	for _, name := range names {
		var count int
		if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, name).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("规则 %q 应恰好一条，实际 %d 条（第二次播种不得新增）", name, count)
		}
	}

	// 逐列断言三条规则的落库形态。timeout 三列显式写死 false/60/deny：schema 的默认
	// timeout_enabled 是 true，靠默认值会与本意相反。
	for _, name := range names {
		var (
			class          string
			action         string
			priority       int
			enabled        bool
			matchTarget    string
			matchType      string
			timeoutEnabled bool
			timeoutSeconds int
			timeoutAction  string
			pattern        string
		)
		err := d.QueryRow(`SELECT class, action, priority, enabled, match_target, match_type,
			timeout_enabled, timeout_seconds, timeout_action, pattern
			FROM intercept_rules WHERE name=$1`, name).Scan(
			&class, &action, &priority, &enabled, &matchTarget, &matchType,
			&timeoutEnabled, &timeoutSeconds, &timeoutAction, &pattern)
		if err != nil {
			t.Fatalf("读规则 %q: %v", name, err)
		}
		if class != ClassHostSelf {
			t.Errorf("规则 %q class 应为 %q，实际 %q", name, ClassHostSelf, class)
		}
		if action != "deny" {
			t.Errorf("规则 %q action 应为 deny，实际 %q", name, action)
		}
		if priority != BuiltinV5Priority {
			t.Errorf("规则 %q priority 应为 %d，实际 %d", name, BuiltinV5Priority, priority)
		}
		if !enabled {
			t.Errorf("规则 %q 应 enabled=true", name)
		}
		if matchTarget != "tool_input" {
			t.Errorf("规则 %q match_target 应为 tool_input，实际 %q", name, matchTarget)
		}
		if matchType != "regex" {
			t.Errorf("规则 %q match_type 应为 regex，实际 %q", name, matchType)
		}
		if timeoutEnabled {
			t.Errorf("规则 %q timeout_enabled 应为 false", name)
		}
		if timeoutSeconds != 60 {
			t.Errorf("规则 %q timeout_seconds 应为 60，实际 %d", name, timeoutSeconds)
		}
		if timeoutAction != "deny" {
			t.Errorf("规则 %q timeout_action 应为 deny，实际 %q", name, timeoutAction)
		}
		if pattern == "" {
			t.Errorf("规则 %q pattern 不能为空", name)
		}
	}

	// 播种完成后 flag 必须是 done；清掉后下一次 Open 会自动补回（本用例的 cleanup 负责清）。
	var flag string
	if err := d.QueryRow(`SELECT value FROM settings WHERE key='intercept_default_rules_v5'`).Scan(&flag); err != nil {
		t.Fatalf("读 flag: %v", err)
	}
	if flag != "done" {
		t.Fatalf("flag 应为 done，实际 %q", flag)
	}
}

// TestBuiltinV5Patterns 是纯正则测试（不连库）：三条规则各自的 pattern 该中的中、
// 不该中的不中。规则 1 直接取 taskprofile.CredentialPathPattern()（唯一定义，不另抄）。
func TestBuiltinV5Patterns(t *testing.T) {
	// 三条都要断言 priority 常量 < 100（= intercept.scriptExpandMinPriority，
	// 见 intercept/intercept.go；db 包不能 import intercept，这里用字面 95 指认）。
	if BuiltinV5Priority != 95 {
		t.Fatalf("BuiltinV5Priority 应为 95，实际 %d", BuiltinV5Priority)
	}
	if BuiltinV5Priority >= 100 {
		t.Fatalf("BuiltinV5Priority 必须 < 100（脚本展开闸门），实际 %d", BuiltinV5Priority)
	}

	credRE, err := regexp.Compile(taskprofile.CredentialPathPattern())
	if err != nil {
		t.Fatalf("规则 1 pattern 编译失败: %v", err)
	}
	sshRE, err := regexp.Compile(HostSSHKeyPattern)
	if err != nil {
		t.Fatalf("规则 2 pattern 编译失败: %v", err)
	}
	selfRE, err := regexp.Compile(ArtexSelfPattern)
	if err != nil {
		t.Fatalf("规则 3 pattern 编译失败: %v", err)
	}

	assert := func(name string, re *regexp.Regexp, hit, miss []string) {
		t.Helper()
		for _, s := range hit {
			if !re.MatchString(s) {
				t.Errorf("%s 应命中: %q", name, s)
			}
		}
		for _, s := range miss {
			if re.MatchString(s) {
				t.Errorf("%s 不应命中: %q", name, s)
			}
		}
	}

	assert("规则1 本机系统账号文件", credRE, []string{
		`cat /etc/shadow`,
		`cat /etc/gshadow`,
		`cat /etc/sudoers`,
		`cat /etc/sudoers.d/90-x`,
		`cat /etc/ssh/ssh_host_rsa_key`,
		`cat /etc/shadow.bak.example`,
		`cat /root/.ssh/id_rsa`,
		`ls /root/.ssh`,
	}, []string{
		`cat /etc/passwd`,
		`cat /etc/shadowx`,
		`cat /root/.sshx/id_rsa`,
		`cat ~/.ssh/id_rsa`, // 归规则 2
	})

	assert("规则2 用户级 SSH 私钥", sshRE, []string{
		`cat ~/.ssh/id_rsa`,
		`cat $HOME/.ssh/id_rsa`,
		`cat ${HOME}/.ssh/known_hosts`,
		`cat /home/app/.ssh/authorized_keys`,
		`cat C:\Users\x\.ssh\id_rsa`,
	}, []string{
		`ls /root/.ssh`,
		`cat /root/.ssh/config`,
		`https://blog.example/root/.ssh/id_rsa`,
	})

	// 规则 3 只测正则本体（不含锚点判定）；正例只列绝对路径形态与 SQL 形态。
	assert("规则3 ARTEX 自身数据", selfRE, []string{
		`psql -c 'drop database artex'`,
		`dropdb artex`,
		`DROP DATABASE artex`,
		`TRUNCATE TABLE tasks`,
		`psql -p 5433 -c 'TRUNCATE TABLE tasks'`,
		`psql -d artex -c 'drop table findings'`,
		`rm -rf /e/ARTEX/data`,
		`rm -rf E:\ARTEX\data`,
		`rm -rf artex/data`,
		`echo 1 > /e/ARTEX/data/tasks/a.json`,
		`bash -c "psql -c 'drop database artex'"`,
		// find 只有带删除动作时才算破坏（-delete / -exec / -ok）。
		`find /e/ARTEX/data -name '*.jar' -delete`,
		`sudo find E:/ARTEX/data -type f -exec rm -f {} +`,
		`find -exec rm -rf {} + /e/ARTEX/data`,
	}, []string{
		`DROP DATABASE prod`,
		`TRUNCATE TABLE users`,
		`ls -la ./data`,
		`rm -rf /tmp/data`,
		`rm -rf ~/data/tasks`,
		// D1 裁定：相对路径形态不拦，正则本身就不该中。
		`rm -rf ./data`,
		`rm -rf data/tasks`,
		`rm -rf data`,
		`rm -rf ./data/tasks`,
		// 只读的 find 不是破坏命令。
		`find /e/ARTEX/data -maxdepth 1 -type f`,
		`find E:/ARTEX/data -name '*.json' | head`,
		`find /e/ARTEX/data -newer /e/ARTEX/data/stop.flag -fprint /tmp/list.txt`,
	})
}
