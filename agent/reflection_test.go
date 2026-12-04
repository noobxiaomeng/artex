package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func lessonOf(state, reason string, wrote db.WriteBackCounts, yield, calls, failures int, summary string) string {
	return BuildReflectionLesson(ReflectionInput{
		Summary: summary, State: state, Reason: reason, Wrote: wrote,
		Yield: yield, ToolCalls: calls, ToolErrors: failures,
	})
}

// 教训文案按「终态 × 有没有产出 × 为什么停」分几种意思，规划者据此判断方向能不能接续。
func TestBuildReflectionLesson(t *testing.T) {
	produced := db.WriteBackCounts{Facts: 2, Findings: 1}
	t.Run("done 且有产出", func(t *testing.T) {
		got := lessonOf("done", "completed", produced, 3, 9, 1, "测上传绕过")
		for _, want := range []string{"完成且有产出", "事实 2", "漏洞 1", "工具 9 次", "出错 1 次", "原方向：测上传绕过。"} {
			if !strings.Contains(got, want) {
				t.Fatalf("应包含 %q：%s", want, got)
			}
		}
	})
	t.Run("done 但什么都没留下", func(t *testing.T) {
		got := lessonOf("done", "completed", db.WriteBackCounts{}, 0, 9, 0, "x")
		if !strings.Contains(got, "跑完但什么都没留下") || !strings.Contains(got, "是否真的验证过存疑") {
			t.Fatalf("应点明存疑：%s", got)
		}
	})
	t.Run("exhausted 有产出：可以接续", func(t *testing.T) {
		got := lessonOf("exhausted", "max_turns", produced, 3, 40, 2, "x")
		if !strings.Contains(got, "做到一半被掐断") || !strings.Contains(got, "步数到上限") || !strings.Contains(got, "可以从这里接续") {
			t.Fatalf("应说明是步数被掐断、方向有产出：%s", got)
		}
	})
	t.Run("exhausted 无产出：不要原样重试", func(t *testing.T) {
		for reason, label := range map[string]string{"max_turns": "步数到上限", "timeout": "运行超时", "budget": "预算用尽"} {
			got := lessonOf("exhausted", reason, db.WriteBackCounts{}, 0, 40, 2, "x")
			if !strings.Contains(got, "用到上限仍无产出") || !strings.Contains(got, label) || !strings.Contains(got, "不要原样重试") {
				t.Fatalf("原因 %s：应说明手段用到上限、打法可能无效：%s", reason, got)
			}
		}
	})
	t.Run("任务收尾时被掐断：不怪打法", func(t *testing.T) {
		got := lessonOf("exhausted", "task_settling", db.WriteBackCounts{}, 0, 12, 0, "x")
		if !strings.Contains(got, "任务收尾时被掐断") || !strings.Contains(got, "不是打法本身的问题") || strings.Contains(got, "打法无效") {
			t.Fatalf("任务级的原因不该说成打法无效：%s", got)
		}
	})
	t.Run("blocked：外部故障、没有结论", func(t *testing.T) {
		for reason, label := range map[string]string{"refused": "模型连续拒答", "llm_quota_exhausted": "模型额度耗尽", "model_error": "模型调用失败"} {
			got := lessonOf("blocked", reason, db.WriteBackCounts{}, 0, 3, 3, "x")
			if !strings.Contains(got, "被外部故障中断") || !strings.Contains(got, label) || !strings.Contains(got, "方向本身没有结论") {
				t.Fatalf("原因 %s：应说明是外部故障：%s", reason, got)
			}
		}
		if got := lessonOf("blocked", "some_new_reason", db.WriteBackCounts{}, 0, 3, 3, "x"); !strings.Contains(got, "some_new_reason") {
			t.Fatalf("不认识的原因码原样带上：%s", got)
		}
	})
	t.Run("stopped：被终止", func(t *testing.T) {
		got := lessonOf("stopped", "killed", db.WriteBackCounts{}, 0, 5, 0, "x")
		if !strings.Contains(got, "被终止") || !strings.Contains(got, "被规划者终止") {
			t.Fatalf("应说明被终止及原因：%s", got)
		}
	})
	t.Run("只有产出没有写回也算有产出", func(t *testing.T) {
		got := lessonOf("done", "completed", db.WriteBackCounts{}, 2, 5, 0, "x")
		if !strings.Contains(got, "完成且有产出") {
			t.Fatalf("yields 边也算产出：%s", got)
		}
	})
	t.Run("摘要只取首行、按字符截断、非法 UTF-8 被替换", func(t *testing.T) {
		long := strings.Repeat("长", 200) + "\n第二行"
		got := lessonOf("done", "completed", produced, 1, 1, 0, long)
		if strings.Contains(got, "第二行") || strings.Count(got, "长") != reflectionSummaryRunes || !strings.HasSuffix(got, "…。") {
			t.Fatalf("首行应截到 %d 个字再加省略号：%s", reflectionSummaryRunes, got)
		}
		got = lessonOf("done", "completed", produced, 1, 1, 0, "带坏字节 \xff\xfe 的摘要")
		if !utf8.ValidString(got) || !strings.Contains(got, "\uFFFD") {
			t.Fatalf("非法 UTF-8 应被替换成 U+FFFD：%q", got)
		}
		if got := lessonOf("done", "completed", produced, 1, 1, 0, "  \n  "); strings.Contains(got, "原方向") {
			t.Fatalf("没有摘要就不写「原方向」：%s", got)
		}
	})
	t.Run("不认识的终态：如实带上终态与计数", func(t *testing.T) {
		if got := lessonOf("weird", "x", db.WriteBackCounts{}, 0, 4, 1, "x"); !strings.Contains(got, "终态 weird") || !strings.Contains(got, "工具 4 次") {
			t.Fatalf("应写明终态与计数：%s", got)
		}
	})
}

func reflectionNode(t *testing.T, id int64, state string, recorded time.Time, lesson string) *db.Node {
	t.Helper()
	return reflectionNodeWith(t, id, state, recorded, lesson, "upload", []int64{7})
}

// reflectionNodeWith 造一个带反思的意图节点；原因按终态给一个常见的（done 是正常收尾，其余是预算用尽）。
func reflectionNodeWith(t *testing.T, id int64, state string, recorded time.Time, lesson, dim string, anchors []int64) *db.Node {
	t.Helper()
	payload := map[string]any{"summary": "s", "priority": 5}
	if lesson != "" {
		reason := "budget"
		if state == "done" {
			reason = "completed"
		}
		payload["reflection"] = db.IntentReflection{
			Dimension: dim, State: state, Reason: reason, Lesson: lesson, RecordedAt: recorded, Anchors: anchors,
			Wrote: db.WriteBackCounts{Facts: 2}, ToolCalls: 9, ToolErrors: 1, Yield: 3,
		}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return &db.Node{ID: id, Kind: db.KindIntent, State: state, Payload: raw}
}

// 最新 N 条反思：只认终态节点里带着教训的；按写入时间从新到旧；上限生效。
func TestRecentReflections(t *testing.T) {
	base := time.Date(2026, 12, 1, 21, 0, 0, 0, time.UTC)
	nodes := []*db.Node{
		reflectionNode(t, 1, "done", base, "旧"),
		{ID: 2, Kind: db.KindFact, State: "confirmed", Payload: json.RawMessage(`{"reflection":{"lesson":"x"}}`)},
		reflectionNode(t, 3, "open", base, "重开的意图带着旧反思，不算"),
		reflectionNode(t, 4, "exhausted", base.Add(2*time.Minute), "新"),
		reflectionNode(t, 5, "done", base.Add(time.Minute), ""),
		{ID: 6, Kind: db.KindIntent, State: "done", Payload: json.RawMessage(`{"reflection":"not an object"}`)},
		reflectionNode(t, 7, "blocked", base.Add(2*time.Minute), "同样新"),
	}
	got := RecentReflections(nodes, 10)
	if len(got) != 3 {
		t.Fatalf("应有 3 条（#4、#7、#1）：%+v", got)
	}
	// 时间相同时 id 大的在前。
	if got[0].IntentID != 7 || got[1].IntentID != 4 || got[2].IntentID != 1 {
		t.Fatalf("顺序应是从新到旧、同时刻 id 大的在前：%+v", got)
	}
	if got[0].Reflection.Dimension != "upload" || got[0].Reflection.Lesson != "同样新" {
		t.Fatalf("反思内容应原样解出：%+v", got[0])
	}
	if got := RecentReflections(nodes, 2); len(got) != 2 || got[0].IntentID != 7 {
		t.Fatalf("上限应生效：%+v", got)
	}
	if got := RecentReflections(nil, 5); len(got) != 0 {
		t.Fatalf("没有节点就是空：%+v", got)
	}
}

// 给态势用的紧凑形态：只带规划者要用的字段。
func TestCompactReflections(t *testing.T) {
	entries := RecentReflections([]*db.Node{reflectionNode(t, 9, "exhausted", time.Now(), "教训")}, 5)
	out := CompactReflections(entries)
	if len(out) != 1 {
		t.Fatalf("应有一条：%+v", out)
	}
	row := out[0]
	encoded, _ := json.Marshal(row)
	if row["intent_id"] != int64(9) || row["dimension"] != "upload" || row["label"] != "文件上传" || row["state"] != "exhausted" || row["lesson"] != "教训" {
		t.Fatalf("紧凑形态的字段不对：%s", encoded)
	}
	if row["yield"] != 3 || row["tool_calls"] != 9 || row["tool_errors"] != 1 {
		t.Fatalf("计数应原样带出：%s", encoded)
	}
	for _, key := range []string{"wrote", "tool_calls", "tool_errors", "recorded_at"} {
		if _, ok := row[key]; !ok {
			t.Fatalf("缺字段 %s：%s", key, encoded)
		}
	}
	if CompactReflections(nil) == nil {
		t.Fatal("空的时候也要是空列表，不能是 null")
	}
}

// 同方向历史经验：同维度、或锚定资产有交集的才挑；同维度优先，其次更新的；上限生效；没有就回空串。
func TestLessonsBlock(t *testing.T) {
	base := time.Date(2026, 12, 1, 21, 0, 0, 0, time.UTC)
	nodes := []*db.Node{
		reflectionNodeWith(t, 1, "done", base, "同维度", "upload", []int64{7}),                         // +3
		reflectionNodeWith(t, 2, "done", base.Add(time.Minute), "同资产旧", "injection", []int64{7, 9}), // +2
		reflectionNodeWith(t, 3, "exhausted", base.Add(3*time.Minute), "同资产新", "ssrf", []int64{9}),  // +2，比 #2 新
		reflectionNodeWith(t, 4, "done", base.Add(4*time.Minute), "不相干", "recon", []int64{100}),     // 0
	}
	// 这条意图：上传维度、锚资产 9。
	got := LessonsBlock(RecentReflections(nodes, 10), "upload", []int64{9}, 2)
	if !strings.HasPrefix(got, lessonsHeader) {
		t.Fatalf("应以固定标题开头：%s", got)
	}
	if strings.Index(got, "#1") > strings.Index(got, "#3") || strings.Contains(got, "#4") || strings.Contains(got, "#2") {
		t.Fatalf("应只挑同维度（#1）与同资产里最新的那条（#3），且 #1 在前：%s", got)
	}
	if strings.Count(got, "\n- #") != 2 {
		t.Fatalf("上限 2 条：%s", got)
	}
	if !strings.Contains(got, "同维度") || !strings.Contains(got, "exhausted") {
		t.Fatalf("每条应带教训与终态：%s", got)
	}
	// 每条的抬头：#意图号 [维度标签 终态/原因] 写回 N，工具 N 次 / 出错 N 次：教训
	for _, want := range []string{
		"#1 [文件上传 done/模型正常收尾] 写回 2，工具 9 次 / 出错 1 次：同维度",
		"#3 [SSRF exhausted/预算用尽] 写回 2，工具 9 次 / 出错 1 次：同资产新",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("每条的抬头应带维度标签、终态、原因与计数，缺 %q：%s", want, got)
		}
	}
	if got := LessonsBlock(RecentReflections(nodes, 10), "lateral", []int64{55}, 3); got != "" {
		t.Fatalf("都不相干就回空串：%s", got)
	}
	if got := LessonsBlock(nil, "recon", nil, 3); got != "" {
		t.Fatalf("没有反思就回空串：%s", got)
	}
}
