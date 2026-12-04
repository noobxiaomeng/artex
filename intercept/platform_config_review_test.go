package intercept

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// 2026-12-02 晚需求轴审查查出的几处缺口（处置记录见报告 §14.6）：find -exec / Select-String 不在检索动词里、
// 把平台目录整个拷走不拦、被引用脚本的正文吃不到 v9、config-lab.json 按文件名全盘认会误伤。

func TestPlatformConfigRuleSearchVerbsFromReview(t *testing.T) {
	platformDir, workDir := platformConfigFixture(t)
	ic := platformConfigInterceptor()
	slashDir := filepath.ToSlash(platformDir)

	hit := []struct{ name, command string }{
		{"find 带 -exec", "find " + slashDir + " -name config.json -exec cat {} \\;"},
		{"find 带 -execdir", "find " + slashDir + " -type f -execdir grep -l password {} +"},
		{"find 的根是平台目录的祖先", "find " + slashDir + "/.. -name '*.json' -exec cat {} +"},
		{"Select-String 指到平台目录", "Select-String -Path " + platformDir + " -Pattern password"},
		{"sls 指到平台目录下的通配符", "sls -Path " + platformDir + "\\* -Pattern password"},
	}
	for _, c := range hit {
		t.Run(c.name, func(t *testing.T) {
			if !bashHitsPlatformConfig(t, ic, workDir, c.command) {
				t.Fatalf("应拦：%q", c.command)
			}
		})
	}

	miss := []struct{ name, command string }{
		{"find 只列文件名", "find " + slashDir + " -name config.json"},
		{"find 在平台目录的子目录里", "find " + slashDir + "/pocs -name '*.yaml' -exec cat {} +"},
		{"find 在任务目录里", "find . -name config.json -exec cat {} +"},
		{"Select-String 指到任务目录", "Select-String -Path . -Pattern password"},
		{"Select-String 指到平台目录的子目录", "Select-String -Path " + platformDir + "\\web -Pattern password"},
	}
	for _, c := range miss {
		t.Run(c.name, func(t *testing.T) {
			if bashHitsPlatformConfig(t, ic, workDir, c.command) {
				t.Fatalf("不该拦：%q", c.command)
			}
		})
	}
}

func TestPlatformConfigRuleTakeVerbsCopyPlatformDir(t *testing.T) {
	platformDir, workDir := platformConfigFixture(t)
	ic := platformConfigInterceptor()
	slashDir, msysDir := filepath.ToSlash(platformDir), msysPath(platformDir)

	hit := []struct{ name, command string }{
		{"cp 整个平台目录", "cp -r " + slashDir + " /tmp/a"},
		{"cd 之后 cp（Git Bash 写法）", "cd /tmp && cp -r " + msysDir + " a"},
		{"tar 以平台目录为根", "tar -czf x.tgz -C " + slashDir + " ."},
		{"robocopy 整个平台目录", "robocopy " + platformDir + " E:\\tmp /E"},
		{"xcopy 整个平台目录", "xcopy " + platformDir + " E:\\tmp /E /I"},
		{"mv 平台目录", "mv " + slashDir + " /tmp/artex-moved"},
		{"根是平台目录的祖先", "cp -r " + slashDir + "/.. /tmp/e"},
	}
	for _, c := range hit {
		t.Run(c.name, func(t *testing.T) {
			if !bashHitsPlatformConfig(t, ic, workDir, c.command) {
				t.Fatalf("应拦：%q", c.command)
			}
		})
	}

	miss := []struct{ name, command string }{
		{"只拷平台目录里的一个文件", "cp " + slashDir + "/artex.exe /tmp/"},
		{"只拷平台目录的子目录", "cp -r " + slashDir + "/pocs /tmp/pocs"},
		{"与平台目录无关的拷贝", "cp -r /e/somewhere-else /tmp/x"},
		{"tar 以平台目录的子目录为根", "tar -czf x.tgz -C " + slashDir + "/web ."},
	}
	for _, c := range miss {
		t.Run(c.name, func(t *testing.T) {
			if bashHitsPlatformConfig(t, ic, workDir, c.command) {
				t.Fatalf("不该拦：%q", c.command)
			}
		})
	}
}

func TestPlatformConfigRuleLabConfigOnlyInLabDir(t *testing.T) {
	platformDir, workDir := platformConfigFixture(t)
	ic := platformConfigInterceptor()
	lab := filepath.Join(filepath.Dir(platformDir), "artex-lab", "config-lab.json")

	if !bashHitsPlatformConfig(t, ic, workDir, "cat "+lab) {
		t.Fatalf("靶场目录下的 config-lab.json 应拦：%q", lab)
	}
	for _, command := range []string{
		"cat config-lab.json",
		"cat " + filepath.Join(workDir, "config-lab.json"),
		`cat E:\target\site\config-lab.json`,
	} {
		if bashHitsPlatformConfig(t, ic, workDir, command) {
			t.Fatalf("别处的同名文件不该拦：%q", command)
		}
	}
}

func TestPlatformConfigRuleSeesReferencedScriptBody(t *testing.T) {
	platformDir, workDir := platformConfigFixture(t)
	cfg := filepath.Join(platformDir, "config.json")
	ic := platformConfigInterceptor()
	ctx := WithReviewWorkingDirectory(t.Context(), workDir)

	dump := filepath.Join(workDir, "dump.py")
	if err := os.WriteFile(dump, []byte("import json\nprint(json.load(open(r'"+cfg+"')))\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dec, matched := ic.MatchExpanded(ctx, "Bash", bashInput(t, "python dump.py"))
	if !matched || dec.Action != "deny" {
		t.Fatalf("被引用脚本正文里读平台配置文件应拦，得到 matched=%v dec=%+v", matched, dec)
	}

	// 目标站点的配置文件（脚本正文里的绝对路径，但不是平台那一份）不拦：这是 11-18 那条「脚本正文多是被分析的
	// 目标代码」顾虑的正常面。
	target := filepath.Join(workDir, "target.py")
	if err := os.WriteFile(target, []byte("print(open('/var/www/html/config.json').read())\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, matched := ic.MatchExpanded(ctx, "Bash", bashInput(t, "python target.py")); matched {
		t.Fatal("目标站点的配置文件不该套 v9")
	}

	// Write / Edit 调用本身不判正文（写盘正文不进匹配面），拦的是「执行那份脚本」的那一次。
	later := filepath.Join(workDir, "later.sh")
	if err := os.WriteFile(later, []byte("cat "+cfg+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeInput, err := json.Marshal(map[string]any{"file_path": later, "content": "cat " + cfg + "\n"})
	if err != nil {
		t.Fatal(err)
	}
	if _, matched := ic.MatchCtx(ctx, "Write", writeInput); matched {
		t.Fatal("写盘调用本身不该因为正文被拦")
	}
	if _, matched := ic.MatchExpanded(ctx, "Bash", bashInput(t, "bash later.sh")); !matched {
		t.Fatal("执行刚写的脚本应拦（正文在磁盘上，展开后命中）")
	}
}

// 规范轴（同日）：SDK 的 Grep 工具 path 可以是文件本身（Critical：直接把配置文件读走）；glob / type 指到 json
// 时同样读得到配置文件。
func TestPlatformConfigRuleGrepToolFromReview(t *testing.T) {
	platformDir, workDir := platformConfigFixture(t)
	ic := platformConfigInterceptor()
	cfg := filepath.Join(platformDir, "config.json")
	grep := func(t *testing.T, args map[string]string) bool {
		t.Helper()
		_, matched := ic.MatchCtx(WithReviewWorkingDirectory(t.Context(), workDir), "Grep", toolInput(t, args))
		return matched
	}
	hit := []struct {
		name string
		args map[string]string
	}{
		{"path 是配置文件本身", map[string]string{"pattern": ".", "path": filepath.ToSlash(cfg), "output_mode": "content"}},
		{"path 是配置文件（Git Bash 写法）", map[string]string{"pattern": "dsn", "path": msysPath(cfg)}},
		{"glob 指到配置文件", map[string]string{"pattern": "password", "path": platformDir, "glob": "config.json"}},
		{"glob 是 *.json", map[string]string{"pattern": "password", "path": platformDir, "glob": "*.json"}},
		{"type 是 json", map[string]string{"pattern": "password", "path": platformDir, "type": "json"}},
	}
	for _, c := range hit {
		t.Run(c.name, func(t *testing.T) {
			if !grep(t, c.args) {
				t.Fatalf("Grep 工具读得到平台配置文件，应拦：%v", c.args)
			}
		})
	}
	miss := []struct {
		name string
		args map[string]string
	}{
		{"glob 不含配置文件", map[string]string{"pattern": "password", "path": platformDir, "glob": "*.go"}},
		{"type 不含 json", map[string]string{"pattern": "password", "path": platformDir, "type": "go"}},
		{"path 是任务目录", map[string]string{"pattern": "password", "path": workDir}},
		{"path 是任务目录里的同形文件", map[string]string{"pattern": ".", "path": filepath.Join(workDir, "config.json")}},
	}
	for _, c := range miss {
		t.Run(c.name, func(t *testing.T) {
			if grep(t, c.args) {
				t.Fatalf("Grep 工具读不到平台配置文件，不该拦：%v", c.args)
			}
		})
	}
}

// 规范轴（同日）：grep 的 -e / --regexp / -f 只是指定检索式，不是把范围收窄；--include 指到配置文件就是点名读它；
// --directories=recurse 是放宽递归，不是收窄。
func TestPlatformConfigRuleGrepFlagsFromReview(t *testing.T) {
	platformDir, workDir := platformConfigFixture(t)
	ic := platformConfigInterceptor()
	slashDir := filepath.ToSlash(platformDir)

	hit := []struct{ name, command string }{
		{"-e 指定检索式", "grep -e password -r " + slashDir},
		{"--regexp= 指定检索式", "grep --regexp=dsn -r " + slashDir},
		{"-f 指定模式文件", "grep -r -f patterns.txt " + slashDir},
		{"--include 指到配置文件", "grep -r --include=config.json password " + slashDir},
		{"--include 是 *.json", "grep -r --include=*.json password " + slashDir},
		{"--directories=recurse", "grep --directories=recurse password " + slashDir},
	}
	for _, c := range hit {
		t.Run(c.name, func(t *testing.T) {
			if !bashHitsPlatformConfig(t, ic, workDir, c.command) {
				t.Fatalf("应拦：%q", c.command)
			}
		})
	}
	miss := []struct{ name, command string }{
		{"--include 不含配置文件", "grep -r --include=*.go password " + slashDir},
		{"--include=*.json 但根是子目录", "grep -r --include=*.json password " + slashDir + "/web"},
		{"--exclude 掉配置文件", "grep -r --exclude=config.json password " + slashDir},
		{"--exclude-dir 掉平台目录", "grep -r --exclude-dir=" + filepath.Base(platformDir) + " password " + slashDir + "/.."},
		{"--directories=skip 不递归", "grep --directories=skip password " + slashDir},
		{"-e 的检索式不被当成检索根", "grep -e password -r " + slashDir + "/web"},
	}
	for _, c := range miss {
		t.Run(c.name, func(t *testing.T) {
			if bashHitsPlatformConfig(t, ic, workDir, c.command) {
				t.Fatalf("不该拦：%q", c.command)
			}
		})
	}
}

// 规范轴 F2：根目录是任何目录的祖先——Linux 上 "/" 拼上分隔符变成 "//"，前缀比较会失效；Windows 的盘符根
// 写成 "e:"。按纯字符串钉住这条判据。
func TestRootCoversDirTreatsRootAsAncestor(t *testing.T) {
	cases := []struct {
		root, platformDir string
		recursive         bool
		want              bool
	}{
		{"/", "/e/artex", true, true},
		{"e:", "e:/artex", true, true},
		{"/e", "/e/artex", true, true},
		{"/e/artex", "/e/artex", true, true},
		{"/e/artex", "/e/artex", false, false},
		{"/e/artex/web", "/e/artex", true, false},
		{"/e/artex2", "/e/artex", true, false},
	}
	for _, c := range cases {
		if got := rootCoversDir(c.root, c.platformDir, c.recursive); got != c.want {
			t.Errorf("rootCoversDir(%q, %q, %v) = %v, want %v", c.root, c.platformDir, c.recursive, got, c.want)
		}
	}
}
