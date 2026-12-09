package db

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"testing"
)

// 随版本带的 skill 必须登记在种子表里——agent_skill_visibility 里没有行的 skill 对 agent 是不可见的；
// 登记的名字要和磁盘上的目录名、frontmatter 的 name 三处一致（scopesentry 当年就差在这一点上）。
//
// 2026-12-04 起随版本带的 skill 收缩为：原版 api-recon / playwright-cli，加被代码硬依赖的
// fofa-src / web-fingerprint-fofa。后者由 fofa_scout 的种子逻辑管，不在 builtinSkillVisibility 里。
func TestBuiltinSkillVisibilityNamesShippedSkills(t *testing.T) {
	want := map[string][]string{
		"attack-playbooks":  {"pentest", "worker"},
		"pentest-toolchain": {"pentest", "worker"},
		"api-recon":         {"auto", "pentest", "worker"},
	}
	for skill, agents := range want {
		if !reflect.DeepEqual(builtinSkillVisibility[skill], agents) {
			t.Fatalf("%s 的默认可见 agent 不对：得到 %v，期望 %v", skill, builtinSkillVisibility[skill], agents)
		}
		raw, err := os.ReadFile(filepath.Join("..", "skills", skill, "SKILL.md"))
		if err != nil {
			t.Fatalf("读 %s/SKILL.md：%v", skill, err)
		}
		if !regexp.MustCompile(`(?m)^name: ` + regexp.QuoteMeta(skill) + `\s*$`).Match(raw) {
			t.Fatalf("%s/SKILL.md 的 frontmatter name 与目录名不一致", skill)
		}
	}
	// 种子表里的每个 skill 都得真的随版本带出去
	for skill := range builtinSkillVisibility {
		if _, err := os.Stat(filepath.Join("..", "skills", skill, "SKILL.md")); err != nil {
			t.Fatalf("种子表里的 %s 在磁盘上没有 SKILL.md：%v", skill, err)
		}
	}
	// 反过来：随版本带的每个 skill 目录，要么在本表登记，要么在 fofa_scout 的专属种子里。
	// 少登记 = 对 agent 不可见（静默失效），所以这里钉死目录全集，删/加 skill 必须同步改这里。
	shipped := map[string]bool{
		"attack-playbooks":      true,
		"pentest-toolchain":     true,
		"attack-surface-matrix": true,
		"hypothesis-driven":     true,
		"whitebox-audit":        true,
		"ddddocr":               true,
		"clown-src":             true,
		"api-recon":             true,
		"playwright-cli":        true,
		"fofa-src":              true, // fofa_scout 专属种子（server/fofa_scout.go）
		"web-fingerprint-fofa":  true, // 同上
	}
	entries, err := os.ReadDir(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatalf("读 skills 目录：%v", err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if !shipped[e.Name()] {
			t.Fatalf("skills/ 下多出未登记的 skill 目录 %q：要么在 builtinSkillVisibility 里登记，要么加进本用例的 shipped 集合", e.Name())
		}
		delete(shipped, e.Name())
	}
	for missing := range shipped {
		t.Fatalf("本用例期望随版本带的 skill %q 在磁盘上不存在", missing)
	}
}
