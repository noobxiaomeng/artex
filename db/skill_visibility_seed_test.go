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
func TestBuiltinSkillVisibilityNamesShippedSkills(t *testing.T) {
	want := map[string][]string{
		"attack-playbooks":  {"pentest", "worker", "planner", "retester", "mainagent"},
		"pentest-toolchain": {"pentest", "worker", "planner", "retester", "mainagent"},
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
}
