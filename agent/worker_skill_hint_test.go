package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// round17 回归：planner「skill 传递」在 summary 写「按〈skill 名〉的打法」，
// 此前 skillHintFor 只匹配 frontmatter 关键词（8/9 skill 的 triggers 不含自身名），
// 传递链从未生效——修复后 skill 名直配也应点名。
func TestSkillHintMatchesSkillNamePassthrough(t *testing.T) {
	w := &Worker{}
	called := false
	w.skillTriggersFn = func() []SkillTrigger {
		called = true
		return []SkillTrigger{
			{Skill: "web-fingerprint-fofa", Keywords: []string{"指纹", "FOFA"}},
			{Skill: "fofa-src", Keywords: []string{"Web SRC"}},
		}
	}
	visible := []string{"web-fingerprint-fofa", "fofa-src"}
	// 意图 summary 只含 skill 名（planner 传递标记形态），不含任何关键词。
	intent := &db.Node{Kind: db.KindIntent, Payload: []byte(`{"summary":"按 web-fingerprint-fofa 的打法对 x.com 做覆盖排查"}`)}

	hint := w.skillHintFor(intent, visible)
	if !called {
		t.Fatal("skillTriggersFn 未被调用")
	}
	if !strings.Contains(hint, "web-fingerprint-fofa") {
		t.Fatalf("skill 名传递未点名，hint=%q", hint)
	}
	if !strings.Contains(hint, "意图文本点名了它") {
		t.Fatalf("期望带点名来源说明，hint=%q", hint)
	}
}

// 关键词路径保持原行为：意图含触发词但不含 skill 名。
func TestSkillHintKeywordPathStillWorks(t *testing.T) {
	w := &Worker{}
	w.skillTriggersFn = func() []SkillTrigger {
		return []SkillTrigger{{Skill: "fofa-src", Keywords: []string{"资产测绘"}}}
	}
	intent := &db.Node{Kind: db.KindIntent, Payload: []byte(`{"summary":"先做一轮资产测绘再决定入口"}`)}
	hint := w.skillHintFor(intent, []string{"fofa-src"})
	if !strings.Contains(hint, "fofa-src") {
		t.Fatalf("关键词路径失效，hint=%q", hint)
	}
}

// 不可见 skill 不点名；无匹配返回空。
func TestSkillHintInvisibleAndNoMatch(t *testing.T) {
	w := &Worker{}
	w.skillTriggersFn = func() []SkillTrigger {
		return []SkillTrigger{{Skill: "fofa-src", Keywords: []string{"资产测绘"}}}
	}
	intent := &db.Node{Kind: db.KindIntent, Payload: []byte(`{"summary":"做一轮资产测绘"}`)}
	if hint := w.skillHintFor(intent, []string{"web-fingerprint-fofa"}); hint != "" {
		t.Fatalf("不可见 skill 不应点名，hint=%q", hint)
	}
	intent2 := &db.Node{Kind: db.KindIntent, Payload: []byte(`{"summary":"查看 robots.txt"}`)}
	if hint := w.skillHintFor(intent2, []string{"fofa-src"}); hint != "" {
		t.Fatalf("无匹配不应点名，hint=%q", hint)
	}
}
