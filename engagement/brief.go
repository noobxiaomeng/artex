package engagement

import (
	"fmt"
	"strings"
)

var boxShorts = map[string]string{"black": "黑盒", "grey": "灰盒", "white": "白盒", "hybrid": "白+黑"}

// Brief 生成写进任务描述的作战简报。profile 是这个任务用的档位：只对某些档位出现的执行说明按它取舍。
// 模式的全部规则都在这一段文字里——planner 每轮读的是描述与目标，不用再改引擎。
func (s *Set) Brief(mode *Mode, profile string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s%s（%s → %s，暴露强度：%s）\n\n", BriefMarker, mode.Name,
		BoxLabel(mode.EntryBox), BoxLabel(mode.TargetBox), ExposureLabel(mode.Exposure))
	b.WriteString("【阶段路线】\n")
	for i, st := range mode.Stages {
		fmt.Fprintf(&b, "%d. %s（%s）— %s\n", i+1, st.Name, BoxLabel(st.Box), st.Intent)
	}
	b.WriteString("\n【阶段闸门】未满足闸门不得进入下一阶段：\n")
	for _, st := range mode.Stages {
		items := make([]string, 0, len(st.Gates))
		for _, g := range st.Gates {
			items = append(items, g.Label+"："+g.Criterion)
		}
		fmt.Fprintf(&b, "- %s：%s\n", st.Name, strings.Join(items, "；"))
	}
	b.WriteString("\n【硬约束】\n")
	for _, c := range mode.Constraints {
		fmt.Fprintf(&b, "- %s\n", c.Text)
	}
	fmt.Fprintf(&b, "\n【交付物】%s\n", strings.Join(mode.Deliverables, "、"))
	if notes := mode.NotesFor(profile); len(notes) > 0 {
		b.WriteString("\n【执行纪律】\n")
		for _, note := range notes {
			fmt.Fprintf(&b, "- %s\n", note)
		}
	}
	if len(mode.Evolutions) > 0 {
		b.WriteString("\n【演进规则】\n")
		for _, e := range mode.Evolutions {
			var target string
			switch {
			case e.ToMode != "":
				if to, ok := s.Get(e.ToMode); ok {
					target = "转入「" + to.Name + "」模式"
				} else {
					target = "转入「" + e.ToMode + "」模式"
				}
			default:
				name := e.ToStage
				if st, ok := mode.Stage(e.ToStage); ok {
					name = st.Name
				}
				target = "转入阶段「" + name + "」"
			}
			if e.ToBox != "" {
				target += "，盒型切换为" + BoxLabel(e.ToBox)
			}
			fmt.Fprintf(&b, "- 当「%s」时，%s（%s）\n", e.Trigger, target, e.Rationale)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// NotesFor 返回某个档位下要写进简报的执行说明。
func (m *Mode) NotesFor(profile string) []string {
	out := []string{}
	for _, note := range m.ExecutionNotes {
		if len(note.Profiles) == 0 {
			out = append(out, note.Text)
			continue
		}
		for _, p := range note.Profiles {
			if p == profile {
				out = append(out, note.Text)
				break
			}
		}
	}
	return out
}

// Route 是新建任务表单里显示的阶段路线，如「清单(黑盒) → 分诊(黑盒) → …」。
func (m *Mode) Route() string {
	parts := make([]string, 0, len(m.Stages))
	for _, st := range m.Stages {
		short := boxShorts[st.Box]
		if short == "" {
			short = st.Box
		}
		parts = append(parts, st.Short+"("+short+")")
	}
	return strings.Join(parts, " → ")
}

// DenyConstraints 是要进任务约束（task_constraints）的硬约束：只有整条就是一个禁令的。
func (m *Mode) DenyConstraints() []string {
	out := []string{}
	for _, c := range m.Constraints {
		if c.Kind == "deny" {
			out = append(out, c.Text)
		}
	}
	return out
}

// SeedIntent 是开启种子意图时下发的「第一阶段第一步」；为空表示这个模式用默认的种子意图。
func (m *Mode) SeedIntent() string {
	return m.FirstIntent
}
