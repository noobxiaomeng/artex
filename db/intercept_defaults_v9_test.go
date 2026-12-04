package db

import (
	"regexp"
	"testing"
)

// TestSeedDefaultInterceptRulesV9 钉住「本机凭据裸读（平台配置文件）」这条规则的落库形态、可重复性，
// 以及管理员停用 / 改说明 / 删除之后不被播种覆盖（仿 v5 / v6）。
//
// db.Open 已经在 seedBuiltins 里跑过 v9（规则与 flag 通常都已存在），所以用例开头先把 flag 与规则
// 删掉，回到「未播种」状态；Cleanup 再清一次（下次 Open 会自动补回）。
func TestSeedDefaultInterceptRulesV9(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	reset := func() {
		if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v9'`); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, PlatformConfigRuleName); err != nil {
			t.Fatal(err)
		}
	}
	reset()
	t.Cleanup(reset) // 后进先出：先 reset，再关库
	seed := func(t *testing.T) {
		t.Helper()
		if err := d.seedDefaultInterceptRulesV9(); err != nil {
			t.Fatalf("播种: %v", err)
		}
	}

	t.Run("规则的落库形态，播种两次只有一条", func(t *testing.T) {
		reset()
		seed(t)
		seed(t)
		var count int
		if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, PlatformConfigRuleName).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("规则应恰好一条，实际 %d 条（第二次播种不得新增）", count)
		}
		var (
			class, action, matchTarget, matchType, pattern, message, timeoutAction string
			priority                                                               int
			enabled, timeoutEnabled                                                bool
			timeoutSeconds                                                         int
		)
		err := d.QueryRow(`SELECT class, action, priority, enabled, match_target, match_type, pattern,
			timeout_enabled, timeout_seconds, timeout_action, message
			FROM intercept_rules WHERE name=$1`, PlatformConfigRuleName).Scan(
			&class, &action, &priority, &enabled, &matchTarget, &matchType, &pattern,
			&timeoutEnabled, &timeoutSeconds, &timeoutAction, &message)
		if err != nil {
			t.Fatalf("读规则: %v", err)
		}
		// 宿主自保：任何档都 deny（档位不改它的动作），优先级与 v5 三条同档。
		if class != ClassHostSelf || action != "deny" || priority != BuiltinV5Priority || !enabled {
			t.Errorf("class=%q action=%q priority=%d enabled=%v", class, action, priority, enabled)
		}
		if matchTarget != "tool_input" || matchType != "regex" || pattern != PlatformConfigPattern {
			t.Errorf("匹配面 = %s / %s / %q", matchTarget, matchType, pattern)
		}
		// 超时关着：deny 不需要人批。
		if timeoutEnabled || timeoutSeconds != 60 || timeoutAction != "deny" {
			t.Errorf("超时 = (%v, %d, %q)，期望 (false, 60, deny)", timeoutEnabled, timeoutSeconds, timeoutAction)
		}
		if !regexp.MustCompile(`config\.json`).MatchString(message) || !regexp.MustCompile(`数据库密码`).MatchString(message) {
			t.Errorf("说明应告诉模型这是平台配置文件、里面有数据库密码：%q", message)
		}
		var flag string
		if err := d.QueryRow(`SELECT value FROM settings WHERE key='intercept_default_rules_v9'`).Scan(&flag); err != nil {
			t.Fatalf("读 flag: %v", err)
		}
		if flag != "done" {
			t.Fatalf("flag 应为 done，实际 %q", flag)
		}
	})

	t.Run("人工改动不被覆盖、被停用的不复活", func(t *testing.T) {
		reset()
		seed(t)
		const disable = `UPDATE intercept_rules SET enabled=false, message='管理员改过的说明' WHERE name=$1`
		if _, err := d.Exec(disable, PlatformConfigRuleName); err != nil {
			t.Fatal(err)
		}
		// 只清标记（模拟还没写过标记的库），规则留着；再播一次不得覆盖、不得复活。
		if _, err := d.Exec(`DELETE FROM settings WHERE key = 'intercept_default_rules_v9'`); err != nil {
			t.Fatal(err)
		}
		seed(t)
		var enabled bool
		var message string
		const read = `SELECT enabled, message FROM intercept_rules WHERE name=$1`
		if err := d.QueryRow(read, PlatformConfigRuleName).Scan(&enabled, &message); err != nil {
			t.Fatal(err)
		}
		if enabled || message != "管理员改过的说明" {
			t.Errorf("再次播种覆盖了人工改动：enabled=%v message=%q", enabled, message)
		}
	})

	t.Run("标记已写：管理员删掉的规则不复活", func(t *testing.T) {
		reset()
		seed(t)
		if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, PlatformConfigRuleName); err != nil {
			t.Fatal(err)
		}
		seed(t)
		var count int
		if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, PlatformConfigRuleName).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("管理员删掉的规则被播种复活了（%d 条）", count)
		}
	})
}

// TestBuiltinV9Pattern 是纯正则测试（不连库）：库里那条 pattern 只是绝对路径形态的静态预筛，
// 判不判由 intercept 按解析出的路径定（intercept/platform_config.go）；这里钉住预筛该中的中、
// 目标站点上常见的同形文件名不该中。
func TestBuiltinV9Pattern(t *testing.T) {
	if BuiltinV5Priority >= 100 {
		t.Fatalf("v9 与 v5 共用的优先级必须 < 100（脚本展开闸门），实际 %d", BuiltinV5Priority)
	}
	re, err := regexp.Compile(PlatformConfigPattern)
	if err != nil {
		t.Fatalf("pattern 编译失败: %v", err)
	}
	for _, s := range []string{
		`cat E:\ARTEX\config.json`,
		`cat E:\\ARTEX\\config.json`, // JSON / Python 字面量里的双反斜杠
		`{"command":"cat E:\\ARTEX\\config.json"}`,
		`cat E:/ARTEX/config.json`,
		`type E:\ARTEX\CONFIG.JSON`,
		`cat /e/ARTEX/config.json`,
		`cat /mnt/e/ARTEX/config.json`,
		`type D:\tools\artex-work\config.json`,
		`cat E:\artex-lab\config-lab.json`,
		`python -c "print(open('E:\\ARTEX\\config.json').read())"`,
	} {
		if !re.MatchString(s) {
			t.Errorf("应命中: %q", s)
		}
	}
	for _, s := range []string{
		`cat config.json`,
		`cat ../config.json`,
		`cat c2_config.json`,
		`cat appconfig.json`,
		`curl https://target.example/config.json`,
		`curl https://target.example/e/ARTEX/config.json`,
		`cat /etc/artex.d/config.jsonx`,
	} {
		if re.MatchString(s) {
			t.Errorf("不应命中: %q", s)
		}
	}
}
