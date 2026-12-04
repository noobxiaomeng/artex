package db

import (
	"testing"
)

// resetInterceptClassFlag 清掉迁移标记。迁移被 flag 控制，而 Open→seedBuiltins
// 已经跑过一次并置 done；任何要验证迁移本身的用例必须先清 flag，否则 Migrate 是 no-op。
func resetInterceptClassFlag(t *testing.T, d *DB) {
	t.Helper()
	if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_rule_classes_v1'`); err != nil {
		t.Fatal(err)
	}
}

// readRuleClass 按名字读某条规则的 class（不存在则 Fatal）。
func readRuleClass(t *testing.T, d *DB, name string) string {
	t.Helper()
	var class string
	if err := d.QueryRow(`SELECT class FROM intercept_rules WHERE name=$1`, name).Scan(&class); err != nil {
		t.Fatalf("read class for %q: %v", name, err)
	}
	return class
}

func TestInterceptRuleClassMigration(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	const (
		rmName     = "[内置] 递归强制删除 rm -rf"
		sqlName    = "[内置] SQL DROP DATABASE / TABLE / SCHEMA"
		exfilName  = "[内置] 数据外泄管道" // V2 seed，enabled=false —— 迁移不过滤 enabled，照样归类
		customName = "自定义DROPTABLE规则"
	)

	// 记下四行原值并把要断言的几行 class 复位成 ''；Cleanup 恢复原值。
	// 这是可重复跑的关键：迁移只处理 class='' 的行，第二次跑用例时必须先把它们清空。
	originals := map[string]string{}
	for _, name := range []string{rmName, sqlName, exfilName} {
		originals[name] = readRuleClass(t, d, name)
	}
	t.Cleanup(func() {
		for name, class := range originals {
			if _, err := d.Exec(`UPDATE intercept_rules SET class=$2 WHERE name=$1`, name, class); err != nil {
				t.Errorf("restore class for %q: %v", name, err)
			}
		}
	})

	// 自建自定义规则：create 缺省落 custom（修订 E），这里显式传 "" 建，落 ''
	// 破坏性 pattern 用来验证「自定义不按 pattern 推断」。
	custom, err := d.CreateInterceptRule(customName, "tool_input", "regex", `(?i)\bDROP\s+TABLE\b`, "deny", "自定义规则", 50, true, false, 0, "deny", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, custom.ID) })

	if _, err := d.Exec(`UPDATE intercept_rules SET class='' WHERE name = ANY($1)`,
		[]string{rmName, sqlName, exfilName}); err != nil {
		t.Fatal(err)
	}

	resetInterceptClassFlag(t, d)

	// 迁移前快照：这些行都应是 class=''。
	rows, err := d.Query(`SELECT id FROM intercept_rules WHERE class=''`)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	pre := map[int64]bool{}
	for _, id := range ids {
		pre[id] = true
	}
	for _, name := range []string{rmName, sqlName, exfilName, customName} {
		var id int64
		if err := d.QueryRow(`SELECT id FROM intercept_rules WHERE name=$1`, name).Scan(&id); err != nil {
			t.Fatalf("lookup %q: %v", name, err)
		}
		if !pre[id] {
			t.Fatalf("前置没做好：%q (id=%d) 不在迁移前的空串集合里", name, id)
		}
	}

	if err := d.MigrateInterceptRuleClassesV1(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	want := map[string]string{
		rmName:     ClassHostSelf,
		sqlName:    ClassTargetDestructive,
		exfilName:  ClassDataExfil,
		customName: ClassCustom,
	}
	for name, wantClass := range want {
		if got := readRuleClass(t, d, name); got != wantClass {
			t.Fatalf("%q class=%q want=%q", name, got, wantClass)
		}
	}

	// flag 落库
	var flag string
	if err := d.QueryRow(`SELECT value FROM settings WHERE key='intercept_rule_classes_v1'`).Scan(&flag); err != nil {
		t.Fatalf("read flag: %v", err)
	}
	if flag != "done" {
		t.Fatalf("flag=%q want=done", flag)
	}

	// 全覆盖：迁移前未归类的行，迁移后都归了类（不写全表 count=0，避免误红）。
	for _, id := range ids {
		var class string
		if err := d.QueryRow(`SELECT class FROM intercept_rules WHERE id=$1`, id).Scan(&class); err != nil {
			t.Fatal(err)
		}
		if class == "" {
			t.Fatalf("id=%d 迁移后仍为空串", id)
		}
	}

	// 幂等 A：flag 已 done 的第二次启动。
	if err := d.MigrateInterceptRuleClassesV1(); err != nil {
		t.Fatalf("idempotent A: %v", err)
	}
	for name, wantClass := range want {
		if got := readRuleClass(t, d, name); got != wantClass {
			t.Fatalf("幂等A改变了 %q: %q", name, got)
		}
	}
	// 幂等 B：flag 被重跑 → 不覆盖已有值（UPDATE 带 AND class=''）。
	resetInterceptClassFlag(t, d)
	if err := d.MigrateInterceptRuleClassesV1(); err != nil {
		t.Fatalf("idempotent B: %v", err)
	}
	for name, wantClass := range want {
		if got := readRuleClass(t, d, name); got != wantClass {
			t.Fatalf("幂等B改变了 %q: %q", name, got)
		}
	}
}

func TestInterceptRuleClassMigrationIgnoresFlagWhenDone(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	if err := d.SetSetting("intercept_rule_classes_v1", "done"); err != nil {
		t.Fatal(err)
	}

	const fixture = "flag-gate-fixture"
	rule, err := d.CreateInterceptRule(fixture, "tool_input", "regex", `\bmkfs\b`, "deny", "flag gate", 50, true, false, 0, "deny", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })

	// flag=done，迁移应是 no-op，不报错、不动这行。
	if err := d.MigrateInterceptRuleClassesV1(); err != nil {
		t.Fatalf("migrate with flag done: %v", err)
	}
	if got := readRuleClass(t, d, fixture); got != "" {
		t.Fatalf("flag=done 时不应迁移，class=%q want=\"\"", got)
	}
	t.Cleanup(func() { _ = d.SetSetting("intercept_rule_classes_v1", "done") })
}

func TestRuleClassForNameBuiltinTable(t *testing.T) {
	if len(builtinRuleClasses) != 20 {
		t.Fatalf("builtinRuleClasses 条数=%d want=20", len(builtinRuleClasses))
	}
	for name, class := range builtinRuleClasses {
		if len(name) < len("[内置] ") || name[:len("[内置] ")] != "[内置] " {
			t.Fatalf("key %q 不以 \"[内置] \" 开头", name)
		}
		switch class {
		case ClassHostSelf, ClassTargetDestructive, ClassDataExfil:
		default:
			t.Fatalf("key %q 的 class=%q 不合法", name, class)
		}
		if got := RuleClassForName(name, ""); got != class {
			t.Fatalf("RuleClassForName(%q,\"\")=%q want=%q", name, got, class)
		}
	}
	// 名字表压过 pattern：给破坏性 pattern 也不改判定。
	for name, class := range builtinRuleClasses {
		probe := "rm -rf /"
		if class == ClassHostSelf {
			probe = "DROP TABLE users"
		}
		if got := RuleClassForName(name, probe); got != class {
			t.Fatalf("RuleClassForName(%q,破坏性pattern)=%q want=%q（pattern 不应参与判定）", name, got, class)
		}
	}

	// 覆盖度：builtinRuleClasses 与 v1+v2+v3 三组 seed 名字并集双向相等。
	// 只比这三组；任务 11 的 v5 三条显式写 class、不进表、也不进本测试。
	seeded := map[string]bool{}
	for _, s := range interceptRuleSeedsV1 {
		seeded[s.name] = true
	}
	for _, s := range interceptRuleSeedsV2 {
		seeded[s.name] = true
	}
	seeded[deleteEndpointRuleName] = true

	for name := range builtinRuleClasses {
		if !seeded[name] {
			t.Fatalf("builtinRuleClasses 含 %q，但它不在 v1+v2+v3 seed 里", name)
		}
	}
	for name := range seeded {
		if _, ok := builtinRuleClasses[name]; !ok {
			t.Fatalf("seed %q 不在 builtinRuleClasses 里（改名或新增未同步）", name)
		}
	}
}

func TestBuiltinSeededRowsHaveClass(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	// 顺序无关：先清 flag + 迁移，把别家用例中途留下的空串归一。
	resetInterceptClassFlag(t, d)
	if err := d.MigrateInterceptRuleClassesV1(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	var empty int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE class='' AND name LIKE '[内置] %'`).Scan(&empty); err != nil {
		t.Fatal(err)
	}
	if empty != 0 {
		t.Fatalf("有 %d 条内置规则 class 为空串", empty)
	}
	if got := readRuleClass(t, d, "[内置] SQL DROP DATABASE / TABLE / SCHEMA"); got != ClassTargetDestructive {
		t.Fatalf("SQL DROP class=%q want=%q", got, ClassTargetDestructive)
	}
	if got := readRuleClass(t, d, "[内置] 数据外泄管道"); got != ClassDataExfil {
		t.Fatalf("数据外泄管道 class=%q want=%q", got, ClassDataExfil)
	}

	// 锁 R1 的另一半：seed 直接带 class、不靠迁移。
	// 把迁移 flag 置 done，再模拟「部署后第一次插入 v3 那条」。
	if err := d.SetSetting("intercept_rule_classes_v1", "done"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.SetSetting("intercept_default_rules_v3", "done") })
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, deleteEndpointRuleName); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v3'`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV3(); err != nil {
		t.Fatalf("reseed v3: %v", err)
	}
	if got := readRuleClass(t, d, deleteEndpointRuleName); got != ClassTargetDestructive {
		t.Fatalf("v3 seed 直接写 class 失败：class=%q want=%q（迁移 flag 已 done，只能由 seed INSERT 写入）", got, ClassTargetDestructive)
	}
}

func TestRuleClassForNameNonBuiltinIsCustom(t *testing.T) {
	cases := []struct{ name, pattern string }{
		{"我的 rm 规则", `\brm\b.{0,80}-rf`},
		{"my drop rule", `(?i)\bDROP\s+DATABASE\b`},
		{"delete endpoint", `(?i)/(?:delete|remove)[-\w]*`},
		{"外泄", `(?i)(curl|wget|nc)\b[^|]*\|\s*(curl|wget|nc)`},
		{"", `\bmkfs\b`},
		{"[内置]但没空格", `\bmkfs\b`},
		{"[内置]x", `\bmkfs\b`},
	}
	for _, tc := range cases {
		if got := RuleClassForName(tc.name, tc.pattern); got != ClassCustom {
			t.Fatalf("RuleClassForName(%q,%q)=%q want=%q", tc.name, tc.pattern, got, ClassCustom)
		}
	}
}

func TestRuleClassForNameUnknownBuiltinIsHostSelf(t *testing.T) {
	cases := []struct{ name, pattern string }{
		{"[内置] 未知A", `(?i)\bDROP\s+TABLE\b`},
		{"[内置] 未知B", `(?i)/(?:clear|wipe|flush|purge)(?:[/?#"'\s]|$)`},
		{"[内置] 未知C", `(?i)\bFLUSHALL\b`},
		{"[内置] 未知D", `(?i)/(?:delete|remove|unlink|erase)[-\w]*`},
		{"[内置] 未知E", `(?i)(curl|wget|nc)\b[^|]*\|\s*(curl|wget|nc)`},
		{"[内置] 未知F", `\bmkfs\b`},
		{"[内置] 未知G", `password=`},
		{"[内置] 未知H", ""},
	}
	for _, tc := range cases {
		got := RuleClassForName(tc.name, tc.pattern)
		if got != ClassHostSelf {
			t.Fatalf("RuleClassForName(%q,%q)=%q want=%q", tc.name, tc.pattern, got, ClassHostSelf)
		}
		if got == ClassTargetDestructive || got == ClassDataExfil || got == ClassCustom {
			t.Fatalf("认不出的内置规则不应落到 %q（禁止自动推断）", got)
		}
	}
}

func TestRuleClassForNameExplicitlyNamedDestructive(t *testing.T) {
	cases := []struct{ name, pattern string }{
		{"[内置] 批量清空 / 清除接口路径", `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`},
		{"[内置] 删除类接口路径", `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`},
	}
	for _, tc := range cases {
		if got := RuleClassForName(tc.name, tc.pattern); got != ClassTargetDestructive {
			t.Fatalf("RuleClassForName(%q)=%q want=%q（名字表应胜出）", tc.name, got, ClassTargetDestructive)
		}
	}
	// 对照：同样 pattern 配不在表里的 [内置] 名字 → host_self（兜底偏严）。
	if got := RuleClassForName("[内置] 未知批量清空", cases[0].pattern); got != ClassHostSelf {
		t.Fatalf("未知内置名字 class=%q want=%q", got, ClassHostSelf)
	}
	if got := RuleClassForName("[内置] 未知删除类", cases[1].pattern); got != ClassHostSelf {
		t.Fatalf("未知内置名字 class=%q want=%q", got, ClassHostSelf)
	}
}

func TestInterceptRuleClassCRUD(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	del := func(id int64) { t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, id) }) }

	// 1) Create 传 class=target_destructive
	r1, err := d.CreateInterceptRule("crud-target", "tool_input", "regex", `\bfoo\b`, "deny", "", 10, true, false, 0, "deny", ClassTargetDestructive)
	if err != nil {
		t.Fatal(err)
	}
	del(r1.ID)
	if r1.Class != ClassTargetDestructive {
		t.Fatalf("create 显式 class=%q", r1.Class)
	}
	var listed string
	all, err := d.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range all {
		if r.ID == r1.ID {
			listed = r.Class
		}
	}
	if listed != ClassTargetDestructive {
		t.Fatalf("ListInterceptRules 里 class=%q", listed)
	}

	// 2) Create 不传 class → custom
	r2, err := d.CreateInterceptRule("crud-default", "tool_input", "regex", `\bbar\b`, "deny", "", 10, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	del(r2.ID)
	if r2.Class != ClassCustom {
		t.Fatalf("create 缺省 class=%q want=%q", r2.Class, ClassCustom)
	}

	// 3) Create 显式 class="" → ""
	r3, err := d.CreateInterceptRule("crud-empty", "tool_input", "regex", `\bbaz\b`, "deny", "", 10, true, false, 0, "deny", "")
	if err != nil {
		t.Fatal(err)
	}
	del(r3.ID)
	if r3.Class != "" {
		t.Fatalf("create 显式空串 class=%q", r3.Class)
	}

	// 4) Update 不传 class → 原值保留
	updated, err := d.UpdateInterceptRule(r1.ID, r1.Name, r1.MatchTarget, r1.MatchType, r1.Pattern, r1.Action, r1.Message, r1.Priority, r1.Enabled, r1.TimeoutEnabled, r1.TimeoutSeconds, r1.TimeoutAction)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Class != ClassTargetDestructive {
		t.Fatalf("update 不传 class 后 class=%q want=%q（不得清空/改 custom）", updated.Class, ClassTargetDestructive)
	}

	// 5) Update 传 class=host_self → 写入
	updated, err = d.UpdateInterceptRule(r1.ID, r1.Name, r1.MatchTarget, r1.MatchType, r1.Pattern, r1.Action, r1.Message, r1.Priority, r1.Enabled, r1.TimeoutEnabled, r1.TimeoutSeconds, r1.TimeoutAction, ClassHostSelf)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Class != ClassHostSelf {
		t.Fatalf("update class=host_self 后 class=%q", updated.Class)
	}

	// 6) Update 传 class="" → 显式清空
	updated, err = d.UpdateInterceptRule(r1.ID, r1.Name, r1.MatchTarget, r1.MatchType, r1.Pattern, r1.Action, r1.Message, r1.Priority, r1.Enabled, r1.TimeoutEnabled, r1.TimeoutSeconds, r1.TimeoutAction, "")
	if err != nil {
		t.Fatal(err)
	}
	if updated.Class != "" {
		t.Fatalf("update 显式空串后 class=%q want=\"\"", updated.Class)
	}
}

func TestValidRuleClass(t *testing.T) {
	for _, ok := range []string{"", "host_self", "target_destructive", "data_exfil", "custom", "evidence_only"} {
		if !ValidRuleClass(ok) {
			t.Fatalf("ValidRuleClass(%q)=false want=true", ok)
		}
	}
	for _, bad := range []string{"HOST_SELF", "host", "custom ", "unknown", "target-destructive"} {
		if ValidRuleClass(bad) {
			t.Fatalf("ValidRuleClass(%q)=true want=false", bad)
		}
	}
}
