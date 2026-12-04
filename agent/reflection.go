package agent

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// 终态反思的文案与挑选（纯函数，不碰库）。教训本身写在意图节点的 payload 里
// （db.IntentReflection）；这里负责把它拼成一句人话，以及挑出该给谁看。

const (
	reflectionSummaryRunes = 120 // 教训里「原方向」最多带多少字
	recentReflectionsLimit = 8   // 规划者每轮最多看几条
	lessonsBlockLimit      = 3   // 执行者开工前最多看几条同方向经验
	lessonsHeader          = "\n\n【同方向历史经验（引擎在意图结束时自动沉淀；先看再动手，别重复失败过的打法）】"
)

// WriteBack is the same counts in the shape the db package stores them.
func (w WriteCounts) WriteBack() db.WriteBackCounts {
	return db.WriteBackCounts{Intelligence: w.Intelligence, Facts: w.Facts, Assets: w.Assets, Findings: w.Findings}
}

// ReflectionInput is everything a lesson is built from — all of it data the
// engine already holds when the intent settles, so no model is called.
type ReflectionInput struct {
	Summary    string
	Dimension  string // normalized; "" reads as 未分类
	State      string
	Reason     string
	Wrote      db.WriteBackCounts
	Yield      int
	ToolCalls  int
	ToolErrors int
}

// reflectionReasons labels the short reason codes the engine records. Anything
// not listed is shown as-is rather than hidden.
var reflectionReasons = map[string]string{
	"completed":           "模型正常收尾",
	"max_turns":           "步数到上限",
	"timeout":             "运行超时",
	"budget":              "预算用尽",
	"task_settling":       "任务收尾",
	"task_done":           "任务已结束",
	"killed":              "被规划者终止",
	"refused":             "模型连续拒答",
	"llm_quota_exhausted": "模型额度耗尽",
	"model_error":         "模型调用失败",
}

func reflectionReasonLabel(code string) string {
	if label, ok := reflectionReasons[code]; ok {
		return label
	}
	return sanitizeReflectionText(code)
}

// sanitizeReflectionText makes a string safe for PostgreSQL jsonb, which
// rejects invalid UTF-8 (SQLSTATE 22021); U+FFFD is the least surprising fix.
func sanitizeReflectionText(s string) string {
	return strings.ToValidUTF8(s, "\uFFFD")
}

func reflectionSummaryLine(summary string) string {
	line := firstLine(sanitizeReflectionText(summary), reflectionSummaryRunes)
	if line == "" {
		return ""
	}
	return "原方向：" + line + "。"
}

// BuildReflectionLesson is pure. The wording carries one meaning per
// (terminal state × produced anything × why it stopped), because that is what
// the planner needs to tell "this direction is dead" from "this run was cut
// off" from "the model failed, the direction says nothing".
func BuildReflectionLesson(in ReflectionInput) string {
	var b strings.Builder
	produced := in.Wrote.Total() > 0 || in.Yield > 0
	switch in.State {
	case "done":
		if produced {
			fmt.Fprintf(&b, "完成且有产出（事实 %d / 资产 %d / 漏洞 %d；工具 %d 次、出错 %d 次）。",
				in.Wrote.Facts, in.Wrote.Assets, in.Wrote.Findings, in.ToolCalls, in.ToolErrors)
		} else {
			fmt.Fprintf(&b, "跑完但什么都没留下（工具 %d 次、出错 %d 次）：是否真的验证过存疑，下一轮补事实或换证据形态。",
				in.ToolCalls, in.ToolErrors)
		}
	case "exhausted":
		switch {
		case in.Reason == "task_settling":
			// 任务级的收尾不是这条意图自己的问题，别写成「打法无效」。
			fmt.Fprintf(&b, "任务收尾时被掐断（已写回 %d）：不是打法本身的问题，任务再跑时可以从这里接续。", in.Wrote.Total())
		case produced:
			fmt.Fprintf(&b, "做到一半被掐断（原因 %s；已写回 %d）：方向有产出，可以从这里接续。",
				reflectionReasonLabel(in.Reason), in.Wrote.Total())
		default:
			fmt.Fprintf(&b, "用到上限仍无产出（原因 %s）：这个方向可能已到边界或打法无效，下一轮换入口 / 换手法，不要原样重试。",
				reflectionReasonLabel(in.Reason))
		}
	case "blocked":
		fmt.Fprintf(&b, "被外部故障中断（原因 %s）：方向本身没有结论，排除模型 / 额度问题后可以接续。",
			reflectionReasonLabel(in.Reason))
	case "stopped":
		fmt.Fprintf(&b, "被终止（原因 %s）：按需复盘是否值得换角度继续。", reflectionReasonLabel(in.Reason))
	default:
		fmt.Fprintf(&b, "终态 %s（工具 %d 次、出错 %d 次）。", sanitizeReflectionText(in.State), in.ToolCalls, in.ToolErrors)
	}
	if summary := reflectionSummaryLine(in.Summary); summary != "" {
		b.WriteString(summary)
	}
	return b.String()
}

// ReflectionEntry is one intent's reflection together with the intent's id
// (the id lives on the node, not in the reflection itself).
type ReflectionEntry struct {
	IntentID   int64
	Reflection db.IntentReflection
}

// RecentReflections picks the lessons out of a node list, newest first (ties:
// higher intent id). Only terminal intents count — a lesson left over from an
// earlier run of a reopened intent says nothing about its current state.
func RecentReflections(nodes []*db.Node, limit int) []ReflectionEntry {
	out := []ReflectionEntry{}
	for _, n := range nodes {
		if r, ok := db.ReflectionOf(n); ok {
			out = append(out, ReflectionEntry{IntentID: n.ID, Reflection: r})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Reflection.RecordedAt, out[j].Reflection.RecordedAt
		if !a.Equal(b) {
			return a.After(b)
		}
		return out[i].IntentID > out[j].IntentID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// CompactReflections renders lessons the way the planner's situation needs
// them: the counts and the sentence, nothing else.
func CompactReflections(entries []ReflectionEntry) []map[string]any {
	out := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		r := e.Reflection
		out = append(out, map[string]any{
			"intent_id":   e.IntentID,
			"dimension":   r.Dimension,
			"label":       DimensionLabel(r.Dimension),
			"state":       r.State,
			"reason":      r.Reason,
			"wrote":       r.Wrote,
			"tool_calls":  r.ToolCalls,
			"tool_errors": r.ToolErrors,
			"yield":       r.Yield,
			"lesson":      r.Lesson,
			"recorded_at": r.RecordedAt,
		})
	}
	return out
}

// LessonsBlock renders the lessons relevant to one intent about to run: those
// of the same dimension first, then those touching the same assets, newest
// first within a score. Entries are expected newest-first. "" when nothing
// is relevant.
func LessonsBlock(entries []ReflectionEntry, dimension string, anchors []int64, limit int) string {
	if limit <= 0 || len(entries) == 0 {
		return ""
	}
	anchorSet := make(map[int64]bool, len(anchors))
	for _, id := range anchors {
		anchorSet[id] = true
	}
	type scored struct {
		entry ReflectionEntry
		score int
	}
	picked := []scored{}
	for _, e := range entries {
		score := 0
		if dimension != "" && e.Reflection.Dimension == dimension {
			score += 3
		}
		for _, id := range e.Reflection.Anchors {
			if anchorSet[id] {
				score += 2
				break
			}
		}
		if score > 0 {
			picked = append(picked, scored{entry: e, score: score})
		}
	}
	if len(picked) == 0 {
		return ""
	}
	sort.SliceStable(picked, func(i, j int) bool { return picked[i].score > picked[j].score })
	if len(picked) > limit {
		picked = picked[:limit]
	}
	var b strings.Builder
	b.WriteString(lessonsHeader)
	for _, p := range picked {
		r := p.entry.Reflection
		fmt.Fprintf(&b, "\n- #%d [%s %s/%s] 写回 %d，工具 %d 次 / 出错 %d 次：%s",
			p.entry.IntentID, DimensionLabel(r.Dimension), r.State, reflectionReasonLabel(r.Reason),
			r.Wrote.Total(), r.ToolCalls, r.ToolErrors, r.Lesson)
	}
	return b.String()
}
