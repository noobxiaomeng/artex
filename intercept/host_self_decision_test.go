package intercept

import (
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/taskprofile"
)

// hostSelfRules 装上宿主自保的几条真实种子：v5 三条、v9、v10（名字、类别、正则都取 db 的）。
func hostSelfRules() []compiledRule {
	return []compiledRule{
		profileTestRule(1, db.HostCredentialRuleName, db.ClassHostSelf, "deny", taskprofile.CredentialPathPattern(), 95),
		profileTestRule(2, db.HostSSHKeyRuleName, db.ClassHostSelf, "deny", db.HostSSHKeyPattern, 95),
		profileTestRule(3, db.ArtexSelfRuleName, db.ClassHostSelf, "deny", db.ArtexSelfPattern, 95),
		profileTestRule(4, db.PlatformConfigRuleName, db.ClassHostSelf, "deny", db.PlatformConfigPattern, 95),
		profileTestRule(5, db.ToolCredentialRuleName, db.ClassHostSelf, "deny", db.ToolCredentialPattern, 95),
	}
}

// TestHostSelfDecisionOutsideWhitelist 钉住给白名单外工具用的入口 HostSelfDecision（guard 在白名单早退处调）：
//   - 按解析出来的路径判的 v9 / v10 对所有白名单外的工具照判（不看自由文本，证据里提到路径不算）；
//   - v5 的两条系统凭据规则是对命令文本的正则，只对不经 shell 就能读文件内容的 Read / Grep 判——
//     record_fact / report_finding 的正文是素材与证据，里面出现 /etc/shadow、SSH 私钥路径不是读本机文件，不判；
//   - 破坏类规则（v5 第三条）与其余规则照旧不管白名单外；
//   - 规则表里没有的规则不判（开关只有规则表那一处）。
func TestHostSelfDecisionOutsideWhitelist(t *testing.T) {
	platformDir, workDir := platformConfigFixture(t)
	home, homeSlash, _, _ := toolCredentialFixture(t)
	ctx := WithReviewWorkingDirectory(t.Context(), workDir)
	cfg := filepath.Join(platformDir, "config.json")

	cases := []struct {
		name     string
		tool     string
		input    map[string]string
		wantRule string // 空 = 不判
	}{
		{"Read 读系统账号文件", "Read", map[string]string{"file_path": "/etc/shadow"}, db.HostCredentialRuleName},
		{"Read 读 SSH 私钥（家目录写法）", "Read", map[string]string{"file_path": "~/.ssh/id_rsa"}, db.HostSSHKeyRuleName},
		{"Read 读 SSH 私钥（绝对路径）", "Read", map[string]string{"file_path": homeSlash + "/.ssh/id_ed25519"}, db.HostSSHKeyRuleName},
		{"Grep 的检索式就是凭据路径（与 Bash 里的 grep 同判）", "Grep", map[string]string{"pattern": "/etc/shadow"}, db.HostCredentialRuleName},
		{"Read 读别的工具的配置文件", "Read", map[string]string{"file_path": filepath.Join(home, ".claude.json")}, db.ToolCredentialRuleName},
		{"Read 读平台配置文件", "Read", map[string]string{"file_path": cfg}, db.PlatformConfigRuleName},
		{"record_fact 的正文确实读得到平台配置文件", "record_fact", map[string]string{"content": "cat " + msysPath(cfg)}, db.PlatformConfigRuleName},
		{"record_fact 的正文确实读得到别的工具的配置文件", "record_fact", map[string]string{"content": "cat ~/.claude.json"}, db.ToolCredentialRuleName},

		{"record_fact 的正文提到 /etc/shadow（不是读本机文件）", "record_fact", map[string]string{"content": "目标 10.0.0.5 的 LFI 读得到 /etc/shadow"}, ""},
		{"report_finding 的证据里是 SSH 私钥路径", "report_finding", map[string]string{"evidence": "ssh key at /home/alice/.ssh/id_rsa leaked"}, ""},
		{"record_fact 的正文提到破坏类命令", "record_fact", map[string]string{"content": "psql -c 'drop database artex'"}, ""},
		{"LS 只列目录、不读内容", "LS", map[string]string{"path": "/etc/shadow"}, ""},
		{"Glob 只找文件名、不读内容", "Glob", map[string]string{"pattern": "/etc/shadow"}, ""},
		{"Read 读任务目录里的文件", "Read", map[string]string{"file_path": "notes.md"}, ""},
		// 工具根本不看的多余字段不能冒充远端读：Read 读的一定是本机文件，豁免只对进 shell 的工具成立。
		{"Read 读系统账号文件、入参里多带一个远端样子的 command 字段", "Read",
			map[string]string{"file_path": "/etc/shadow", "command": `ssh admin@10.0.0.5 "cat /etc/shadow"`}, db.HostCredentialRuleName},
	}
	ic := interceptorWith(hostSelfRules()...)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dec, hit := ic.HostSelfDecision(ctx, c.tool, toolInput(t, c.input))
			if c.wantRule == "" {
				if hit {
					t.Fatalf("不该判，实际 %+v", dec)
				}
				return
			}
			if !hit || dec.Action != "deny" || dec.RuleName != c.wantRule {
				t.Fatalf("应按 %q 拒绝，实际 hit=%v dec=%+v", c.wantRule, hit, dec)
			}
		})
	}

	// 规则表里没有的规则不判：一条规则都没有，什么都不判；只拿掉 v9，读平台配置文件就不判、别的照判。
	if _, hit := interceptorWith().HostSelfDecision(ctx, "Read", toolInput(t, map[string]string{"file_path": "/etc/shadow"})); hit {
		t.Fatal("规则表里没有任何规则时不该判")
	}
	var withoutV9 []compiledRule
	for _, r := range hostSelfRules() {
		if r.Name != db.PlatformConfigRuleName {
			withoutV9 = append(withoutV9, r)
		}
	}
	partial := interceptorWith(withoutV9...)
	if _, hit := partial.HostSelfDecision(ctx, "Read", toolInput(t, map[string]string{"file_path": cfg})); hit {
		t.Fatal("规则表里没有 v9 时不该判")
	}
	if dec, hit := partial.HostSelfDecision(ctx, "Read", toolInput(t, map[string]string{"file_path": "/etc/shadow"})); !hit || dec.RuleName != db.HostCredentialRuleName {
		t.Fatalf("拿掉 v9 不影响别的规则，实际 hit=%v dec=%+v", hit, dec)
	}
}

// TestHostSelfExemptionsOnlyForShellTools 钉住白名单内那一路的同一条口径：v5 的「读远端凭据」豁免看的是入参里的
// command 字段，那只对进 shell 的工具有意义。别的工具（Write）读写的是本机，入参里多带一个远端样子的 command
// 字段不能让规则豁免；Bash 里真去远端读的照旧放行。（第 3 条「破坏 ARTEX 自身」的本机锚点仍按 command 字段取
// 文本，对不是命令的入参怎么判还没有定论，这里不钉。）
func TestHostSelfExemptionsOnlyForShellTools(t *testing.T) {
	_, workDir := platformConfigFixture(t)
	ctx := WithReviewWorkingDirectory(t.Context(), workDir)
	ic := interceptorWith(hostSelfRules()...)

	if _, matched := ic.MatchCtx(ctx, "Bash", bashInput(t, `ssh admin@10.0.0.5 "cat /etc/shadow"`)); matched {
		t.Fatal("Bash 里去远端读凭据应按远端豁免放行")
	}
	input := map[string]string{"file_path": "/etc/shadow", "content": "x", "command": `ssh admin@10.0.0.5 "cat /etc/shadow"`}
	dec, matched := ic.MatchCtx(ctx, "Write", toolInput(t, input))
	if !matched || dec.RuleName != db.HostCredentialRuleName {
		t.Fatalf("Write 改系统账号文件应拒绝，多余的字段不能冒充远端读，实际 matched=%v dec=%+v", matched, dec)
	}
}
