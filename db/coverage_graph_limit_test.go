package db

import (
	"fmt"
	"testing"
	"time"
)

// TestBuildCoverageGraphTruncatesAtLimit 钉住覆盖图接口的条数上限：资产多到超过
// coverageGraphNodeLimit 时只取按 a.id 升序的前 N 条，并把 Truncated 置真，让前端
// 能提示「已截断」；没到上限时 Truncated 保持假。上限本身是变量，用例把它调小，
// 免得往隔离库里塞几千行。
func TestBuildCoverageGraphTruncatesAtLimit(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("coverage limit task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	const limit = 5
	const total = 8
	orig := coverageGraphNodeLimit
	coverageGraphNodeLimit = limit
	t.Cleanup(func() { coverageGraphNodeLimit = orig })

	root := fmt.Sprintf("limit-%d.invalid", time.Now().UnixNano())
	var ids []int64
	for i := 0; i < total; i++ {
		var id int64
		err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,task_ids,last_seen)
VALUES('subdomain',$1,$2,ARRAY[$3]::bigint[],now()) RETURNING id`,
			fmt.Sprintf("n%d.%s", i, root), root, task.ID).Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs(ids) })

	graph, err := assets.BuildCoverageGraph(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if !graph.Truncated {
		t.Fatalf("资产 %d 条超过上限 %d，应标 Truncated", total, limit)
	}
	inScope := map[int64]bool{}
	for _, n := range graph.Nodes {
		if n.InScope {
			inScope[n.AssetID] = true
		}
	}
	if len(inScope) != limit {
		t.Fatalf("截断后应有 %d 个范围内资产节点，实际 %d：%v", limit, len(inScope), inScope)
	}
	for i := 0; i < limit; i++ {
		if !inScope[ids[i]] {
			t.Fatalf("按 a.id 升序应保留前 %d 条，缺 %d：%v", limit, ids[i], inScope)
		}
	}
	for i := limit; i < total; i++ {
		if inScope[ids[i]] {
			t.Fatalf("超出上限的资产 %d 不该进图", ids[i])
		}
	}

	// 把上限调高到资产总数以上：不截断，也不该出现多读的那一行。
	coverageGraphNodeLimit = total + 1
	graph, err = assets.BuildCoverageGraph(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if graph.Truncated {
		t.Fatal("资产没超过上限时不该标 Truncated")
	}
	inScope = map[int64]bool{}
	for _, n := range graph.Nodes {
		if n.InScope {
			inScope[n.AssetID] = true
		}
	}
	if len(inScope) != total {
		t.Fatalf("未截断时应含全部 %d 条，实际 %d", total, len(inScope))
	}
}
