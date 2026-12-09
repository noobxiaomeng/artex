package agent

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func TestOverviewTextBudgetIsFairAndUTF8Safe(t *testing.T) {
	if got := relatedOverviewBudgetForSources(1); got != relatedOverviewMaxTextPerSource {
		t.Fatalf("single source budget=%d want=%d", got, relatedOverviewMaxTextPerSource)
	}
	perSource := relatedOverviewBudgetForSources(db.MaxTaskSourceCount)
	if perSource*db.MaxTaskSourceCount > relatedOverviewTotalTextRunes {
		t.Fatalf("aggregate budget exceeded: per_source=%d", perSource)
	}

	budget := overviewTextBudget{remaining: 5}
	got := budget.take(strings.Repeat("中", 10), 20)
	if !utf8.ValidString(got) {
		t.Fatalf("budget truncation produced invalid UTF-8: %q", got)
	}
	if utf8.RuneCountInString(got) != 5 || !budget.truncated || budget.remaining != 0 {
		t.Fatalf("unexpected truncation: got=%q budget=%+v", got, budget)
	}
	if tail := budget.take("more", 20); tail != "" {
		t.Fatalf("exhausted budget returned more text: %q", tail)
	}
}

// graph_overview 的 findings_total / facts 必须是真计数：它们此前取自
// ListByKind(kind,1000) 的截断结果，超过 1000 条就静默偏小，目标判定会以为
// 「还差得远」或「早就够了」。
func TestGraphOverviewCountsPastListCap(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("overview counts", "count past the list cap", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	const facts, findings = 1003, 1007
	if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
		SELECT $1, 'fact', jsonb_build_object('summary', 'bulk fact ' || g), 5, 'confirmed', 'worker'
		FROM generate_series(1,$2) g`, task.ExplorationID, facts); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
		SELECT $1, 'finding', jsonb_build_object('summary', 'bulk finding ' || g), 5, 'confirmed', 'worker'
		FROM generate_series(1,$2) g`, task.ExplorationID, findings); err != nil {
		t.Fatal(err)
	}

	tools := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	tools.SetTaskID(task.ID)
	overview := tools.graphOverviewData()

	// 任务起点那一条 origin fact 也算事实（与 ListByKind 的口径一致）。
	if got, _ := overview["facts"].(int); got != facts+1 {
		t.Fatalf("facts=%d，期望 %d（%d 条批量事实 + 1 条 origin，不能被 1000 的列表上限截断）",
			got, facts+1, facts)
	}
	if got, _ := overview["findings_total"].(int); got != findings {
		t.Fatalf("findings_total=%d，期望 %d（不能被 1000 的列表上限截断）", got, findings)
	}
}

// findings_total 在真计数之上还要扣掉不合格处置（人工 ignored/false_positive 与
// SRC 裁决 rejected）。没有 as 时 effective 直接等于总数，所以上面那条用例挡不住
// 扣减逻辑被改回「只看窗口内节点」——这里接上资产库、造带处置状态的 findings 行。
//
// 窗口内外必须分得开：造 1005 条 finding 节点（最新一窗是 1000 条），把 3 条不合格
// 处置挂在【窗口外】最老的 3 条上。旧实现（遍历窗口内节点数「没被处置的」）会得
// 1000；「真总数 − 不合格行数」得 1002。只有后者是对的：FindingMetaByNodeID 覆盖
// 本任务所有带 node_id 的行，不受 1000 的列表窗口限制。
func TestGraphOverviewDeductsDisqualifiedFindings(t *testing.T) {
	d := testDB(t)
	// 先登记关库（Cleanup 逆序执行）：下面登记的清库要在这之前跑完。
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("overview deductions", "deduct disqualified findings", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// findings.task_id 是 ON DELETE SET NULL，DeleteTask 不会带走这些行：显式清掉，
	// 否则每次跑都在共享隔离库里留孤儿。
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM finding_events WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})

	const findings = 1005
	if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
		SELECT $1, 'finding', jsonb_build_object('summary', 'finding ' || g), 5, 'confirmed', 'worker'
		FROM generate_series(1,$2) g`, task.ExplorationID, findings); err != nil {
		t.Fatal(err)
	}
	// 最老的 3 条（id 最小）在 1000 条窗口之外，挂不合格处置。
	rows, err := d.Query(`SELECT id FROM exploration_nodes
		WHERE exploration_id=$1 AND kind='finding' ORDER BY id LIMIT 3`, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	var outsideWindow []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		outsideWindow = append(outsideWindow, id)
	}
	rows.Close()
	if len(outsideWindow) != 3 {
		t.Fatalf("造了 %d 条 finding 节点，取窗口外 3 条失败", findings)
	}
	var findingIDs []int64
	for i, nid := range outsideWindow {
		fid, err := d.AddFinding(task.ID, nid, "sqli", fmt.Sprintf("f%d", i), db.SeverityMedium, "s", "e", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		findingIDs = append(findingIDs, fid)
	}
	// 3 条不合格：ignored、false_positive、rejected（后者连带把 status 置 ignored）。
	if _, err := d.SetFindingStatus(findingIDs[0], "ignored"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(findingIDs[1], "false_positive"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingIntake(findingIDs[2], db.IntakeRejected, "平台不收"); err != nil {
		t.Fatal(err)
	}

	tools := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Companies())
	overview := tools.graphOverviewData()

	// 1005（真总数，不受 1000 的窗口截断）− 3（窗口外那 3 条不合格处置）= 1002。
	// 退回「只数窗口内没被处置的节点」会得 1000，这条用例就会红。
	if got, _ := overview["findings_total"].(int); got != findings-3 {
		t.Fatalf("findings_total=%d，期望 %d（真总数 %d 扣掉窗口外的 3 条不合格处置；只数窗口内节点会得 %d）",
			got, findings-3, findings, findings-5)
	}
}
