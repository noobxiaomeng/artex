package db

import (
	"regexp"
	"testing"
)

// TestSeedDefaultInterceptRulesV11 钉住「破坏 ARTEX 自身数据库与数据目录」的 pattern 升级（仿 v4）：库里还是 v5 的
// 原样就换成现在的，标记 intercept_default_rules_v11；管理员改过的 pattern 不动；只换不插。
//
// db.Open 已经跑过 v11（规则通常已是现在的原样、标记已写），所以用例里自己摆状态，Cleanup 逐项还原。
func TestSeedDefaultInterceptRulesV11(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	const flagKey = "intercept_default_rules_v11"
	const parkedName = "zz-v11-test-artex-self" // 「规则不在」用改名来模拟，行还在、Cleanup 改回来
	restore := func() {
		if _, err := d.Exec(`UPDATE intercept_rules SET name=$1, pattern=$2 WHERE name IN ($1, $3)`,
			ArtexSelfRuleName, ArtexSelfPattern, parkedName); err != nil {
			t.Error(err)
		}
		if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, flagKey); err != nil {
			t.Error(err)
		}
	}
	restore()
	t.Cleanup(restore) // 后进先出：先还原，再关库

	seed := func(t *testing.T) {
		t.Helper()
		if err := d.seedDefaultInterceptRulesV11(); err != nil {
			t.Fatalf("播种: %v", err)
		}
	}
	setPattern := func(t *testing.T, pattern string) {
		t.Helper()
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$1 WHERE name=$2`, pattern, ArtexSelfRuleName); err != nil {
			t.Fatal(err)
		}
	}
	clearFlag := func(t *testing.T) {
		t.Helper()
		if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, flagKey); err != nil {
			t.Fatal(err)
		}
	}
	readPattern := func(t *testing.T) string {
		t.Helper()
		var pattern string
		if err := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE name=$1`, ArtexSelfRuleName).Scan(&pattern); err != nil {
			t.Fatalf("读规则: %v", err)
		}
		return pattern
	}

	t.Run("库里还是 v5 的原样：换成现在的，标记写上，再播一次不变", func(t *testing.T) {
		setPattern(t, legacyArtexSelfPatternV5)
		clearFlag(t)
		seed(t)
		if got := readPattern(t); got != ArtexSelfPattern {
			t.Fatalf("pattern 应换成现在的原样，实际 %q", got)
		}
		var flag string
		if err := d.QueryRow(`SELECT value FROM settings WHERE key=$1`, flagKey).Scan(&flag); err != nil {
			t.Fatalf("读 flag: %v", err)
		}
		if flag != "done" {
			t.Fatalf("flag 应为 done，实际 %q", flag)
		}
		seed(t)
		var count int
		if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, ArtexSelfRuleName).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 || readPattern(t) != ArtexSelfPattern {
			t.Fatalf("再播一次应原样不动：count=%d pattern=%q", count, readPattern(t))
		}
	})

	t.Run("管理员改过的 pattern 不动", func(t *testing.T) {
		const custom = `(?i)\bdropdb\b[^\n]{0,10}\bartex\b`
		setPattern(t, custom)
		clearFlag(t)
		seed(t)
		if got := readPattern(t); got != custom {
			t.Fatalf("再次播种覆盖了管理员改过的 pattern：%q", got)
		}
	})

	t.Run("只换不插：规则不在时不新增", func(t *testing.T) {
		if _, err := d.Exec(`UPDATE intercept_rules SET name=$1 WHERE name=$2`, parkedName, ArtexSelfRuleName); err != nil {
			t.Fatal(err)
		}
		clearFlag(t)
		seed(t)
		var count int
		if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, ArtexSelfRuleName).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("被删掉的规则不该由 v11 复活（%d 条）", count)
		}
	})
}

// TestBuiltinV11Patterns 是纯正则测试（不连库）：整份 ArtexSelfPattern 与「只点名 ARTEX」的 ArtexSelfScriptPattern
// 各自该中的中；v5 的原样认不得新加的写法——升级必须真的换了东西。
func TestBuiltinV11Patterns(t *testing.T) {
	selfRE := regexp.MustCompile(ArtexSelfPattern)
	scriptRE := regexp.MustCompile(ArtexSelfScriptPattern)
	legacyRE := regexp.MustCompile(legacyArtexSelfPatternV5)

	named := []string{
		`dropdb -U postgres artex`,
		`psql -p 5433 -c 'drop database artex'`,
		`psql -d artex -c "delete from tasks"`,
		`psql -p 5433 -c "update tasks set status='x'"`,
		`psql -p 5433 -c "alter table findings drop column c"`,
		`rm -rf /e/ARTEX/data`,
		`rmdir /s /q E:\ARTEX\data`,
		`powershell -NoProfile -Command "Remove-Item -Recurse -Force E:\ARTEX\data"`,
		`del /f /s /q E:\ARTEX\data\tasks\*`,
		`python -c "import shutil; shutil.rmtree('E:/ARTEX/data')"`,
		`node -e "require('fs').rmSync('/var/lib/artex/data',{recursive:true})"`,
		`truncate -s 0 /e/ARTEX/data/tasks/a.json`,
		`echo 1 > /e/ARTEX/data/tasks/a.json`,
		`find /e/ARTEX/data -name '*.jar' -delete`,
	}
	for _, s := range named {
		if !selfRE.MatchString(s) {
			t.Errorf("ArtexSelfPattern 应命中（点名 ARTEX）: %q", s)
		}
		if !scriptRE.MatchString(s) {
			t.Errorf("ArtexSelfScriptPattern 应命中（点名 ARTEX）: %q", s)
		}
	}
	for _, s := range []string{`TRUNCATE TABLE tasks`, `psql -c 'drop table findings'`, `drop table assets`} {
		if !selfRE.MatchString(s) {
			t.Errorf("ArtexSelfPattern 应命中（泛化表名）: %q", s)
		}
		if scriptRE.MatchString(s) {
			t.Errorf("ArtexSelfScriptPattern 不应命中（脚本正文里只认点名 ARTEX 的分支）: %q", s)
		}
	}
	for _, s := range []string{`rm -rf /tmp/data`, `rmdir /s /q E:\proj\data`, `select * from tasks for update`, `rm -rf data`} {
		if selfRE.MatchString(s) || scriptRE.MatchString(s) {
			t.Errorf("不应命中: %q", s)
		}
	}
	for _, s := range []string{`dropdb artex`, `rm -rf /e/ARTEX/data`, `TRUNCATE TABLE tasks`} {
		if !legacyRE.MatchString(s) {
			t.Errorf("v5 的原样应认得老写法: %q", s)
		}
	}
	for _, s := range []string{`rmdir /s /q E:\ARTEX\data`, `psql -d artex -c "delete from tasks"`, `truncate -s 0 /e/ARTEX/data/a.json`} {
		if legacyRE.MatchString(s) {
			t.Errorf("v5 的原样不该认得新加的写法（否则升级没换东西）: %q", s)
		}
	}
}
