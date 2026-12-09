package db

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// 报告对话回填只认能唯一定位的出处：标题与本漏洞精确相等，或 report_finding 的
// tool_result 里带引号的 finding_id 字段。旧的 ILIKE 会把 finding#1 认成 finding#15、
// 把 finding_id=1 认成 finding_id=15，还能靠 update_finding_report 的入参（探索节点 ID）
// 挑中另一条发现的会话并永久写回。
func TestResolveFindingReportConversationIsExact(t *testing.T) {
	d := openReproDB(t)
	ctx := context.Background()
	task := replayTestTask(t, d)
	record := func(summary string) int64 {
		t.Helper()
		got, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: summary, Severity: "high",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, got.FindingID) })
		return got.FindingID
	}
	newConv := func(title string) int64 {
		t.Helper()
		c, err := d.CreateConversation("reporter", title, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteConversation(c.ID) })
		return c.ID
	}
	addActivity := func(convID int64, tool, kind, detail string) {
		t.Helper()
		if _, err := d.AppendConvActivity(convID, Activity{Tool: tool, Kind: kind, Detail: detail}); err != nil {
			t.Fatal(err)
		}
	}
	convOf := func(findingID int64) *int64 {
		t.Helper()
		var id *int64
		if err := d.QueryRow(`SELECT report_conversation_id FROM findings WHERE id=$1`, findingID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}

	t.Run("标题只是前缀相似的会话不算", func(t *testing.T) {
		f := record("prefix finding")
		newConv(fmt.Sprintf("漏洞报告 · finding#%d0", f))
		got, err := d.ResolveFindingReportConversation(f)
		if err != nil || got != nil {
			t.Fatalf("前缀相似的标题不该被认成本漏洞：got=%v err=%v", got, err)
		}
		if id := convOf(f); id != nil {
			t.Fatalf("不该写回：%d", *id)
		}
	})

	t.Run("report_finding 的 tool_result 里带引号的 finding_id 能唯一定位", func(t *testing.T) {
		f := record("detail finding")
		want := newConv("人工报告")
		addActivity(want, "report_finding", "tool_result", fmt.Sprintf(`finding recorded: 7
{"finding_id":"%d","finding_node_id":"7"}`, f))
		got, err := d.ResolveFindingReportConversation(f)
		if err != nil || got == nil || *got != want {
			t.Fatalf("应回填到 detail 里那条 report_finding 的会话：got=%v want=%d err=%v", got, want, err)
		}
		if id := convOf(f); id == nil || *id != want {
			t.Fatalf("应写回 %d，实际 %v", want, id)
		}
	})

	t.Run("按 report_finding 的真实回包文本（RecordedFinding 的 json）能唯一定位", func(t *testing.T) {
		// detail 判据依赖 RecordedFinding.FindingID 的 `json:"finding_id,string"`：这里用真实
		// 结构体序列化出工具回包，tag 一旦去掉 ,string（变成数字形态）这条用例就会红。
		f := record("real payload finding")
		want := newConv("真实回包")
		payload, err := json.Marshal(RecordedFinding{FindingID: f, NodeID: 7})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(payload), fmt.Sprintf(`"finding_id":"%d"`, f)) {
			t.Fatalf("回包里的 finding_id 不是带引号的文本形态：%s", payload)
		}
		addActivity(want, "report_finding", "tool_result", fmt.Sprintf("finding recorded: 7\n%s", payload))
		got, err := d.ResolveFindingReportConversation(f)
		if err != nil || got == nil || *got != want {
			t.Fatalf("应回填到真实回包所在会话：got=%v want=%d err=%v", got, want, err)
		}
	})

	t.Run("裸子串 finding_id=<别的数字> 不算", func(t *testing.T) {
		f := record("substring finding")
		other := newConv("别处的会话")
		addActivity(other, "report_finding", "tool_result", fmt.Sprintf(`finding_id=%d9`, f))
		got, err := d.ResolveFindingReportConversation(f)
		if err != nil || got != nil {
			t.Fatalf("裸子串不该被认成本漏洞：got=%v err=%v", got, err)
		}
	})

	t.Run("update_finding_report 的入参（探索节点 ID）不算出处", func(t *testing.T) {
		f := record("node id finding")
		other := newConv("报告对话")
		addActivity(other, "update_finding_report", "tool_use", fmt.Sprintf(`{"finding_id":%d,"report":"x"}`, f))
		got, err := d.ResolveFindingReportConversation(f)
		if err != nil || got != nil {
			t.Fatalf("update_finding_report 入参不是漏洞记录 ID 的出处：got=%v err=%v", got, err)
		}
	})

	t.Run("候选多于一个且无法唯一定位：不落库", func(t *testing.T) {
		f := record("ambiguous finding")
		newConv(fmt.Sprintf("漏洞报告 · finding#%d", f))
		extra := newConv("另一次报告")
		addActivity(extra, "report_finding", "tool_result", fmt.Sprintf(`{"finding_id":"%d"}`, f))
		got, err := d.ResolveFindingReportConversation(f)
		if err != nil || got != nil {
			t.Fatalf("候选不唯一时应返回 nil：got=%v err=%v", got, err)
		}
		if id := convOf(f); id != nil {
			t.Fatalf("候选不唯一时不该写回：%d", *id)
		}
	})

	// 匹配不到时每次打开详情都重扫全表是本条的另一半：查过一次没结果就记下来，之后的
	// GetFinding 不再重跑那条 ILIKE / 子查询（这里用「后续补上的会话不会被发现」来证明
	// 确实没再查——负缓存命中就返回 nil）。
	t.Run("查过一次没结果：之后不再重扫（负缓存）", func(t *testing.T) {
		f := record("miss cache finding")
		if got, err := d.ResolveFindingReportConversation(f); err != nil || got != nil {
			t.Fatalf("第一次查应返回 nil：got=%v err=%v", got, err)
		}
		late := newConv(fmt.Sprintf("漏洞报告 · finding#%d", f))
		if got, err := d.ResolveFindingReportConversation(f); err != nil || got != nil {
			t.Fatalf("负缓存命中后不该再查库（否则会捡到后建的会话）：got=%v err=%v", got, err)
		}
		if id := convOf(f); id != nil {
			t.Fatalf("负缓存命中后不该写回：%d", *id)
		}
		// 清掉缓存再查，后建的会话能正常回填——证明上面那次不是查询写坏了。
		reportConvMisses.Lock()
		reportConvMisses.seen = map[int64]struct{}{}
		reportConvMisses.Unlock()
		got, err := d.ResolveFindingReportConversation(f)
		if err != nil || got == nil || *got != late {
			t.Fatalf("清掉负缓存后应能回填到 %d：got=%v err=%v", late, got, err)
		}
	})
}
