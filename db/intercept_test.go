package db

import "testing"

// TestCountPendingInterceptsCountsOnlyPending 待审计数只数 status='pending' 的行。
// 侧栏徽标每 5 秒轮询一次，这个计数必须便宜且准确（2026-12-04 加）。
func TestCountPendingInterceptsCountsOnlyPending(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	seed := func(status string, n int) {
		for i := 0; i < n; i++ {
			if _, err := d.Exec(`INSERT INTO intercept_pending(tool_name, tool_input, status) VALUES ('Bash','{}',$1)`, status); err != nil {
				t.Fatalf("seed %s: %v", status, err)
			}
		}
	}
	seed("pending", 3)
	seed("allowed", 2)
	seed("denied", 1)

	// 隔离库里可能留有别的用例的 pending 行，所以只断言「至少包含本次种的 3 条」。
	// 下面的 capped 用例会清表后精确断言条数。
	got, err := d.CountPendingIntercepts()
	if err != nil {
		t.Fatalf("CountPendingIntercepts: %v", err)
	}
	if got < 3 {
		t.Fatalf("应至少数到本次种的 3 条 pending，得到 %d", got)
	}
}

// TestListPendingInterceptsIsCapped 待审列表必须有上限：侧栏原来每 5 秒拉全量只为取 len()。
// 计数接口不受这个上限影响——两者语义不同，不能互相替代。
func TestListPendingInterceptsIsCapped(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// 清掉遗留的 pending 行，让条数可控（同包用例共用一个隔离库）。
	if _, err := d.Exec(`DELETE FROM intercept_pending WHERE status='pending'`); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	want := pendingInterceptListCap
	total := want + 25
	for i := 0; i < total; i++ {
		if _, err := d.Exec(`INSERT INTO intercept_pending(tool_name, tool_input, status) VALUES ('Bash','{}','pending')`); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}

	list, err := d.ListPendingIntercepts()
	if err != nil {
		t.Fatalf("ListPendingIntercepts: %v", err)
	}
	if len(list) != want {
		t.Fatalf("列表应被截到 %d 条（实际种了 %d 条），得到 %d", want, total, len(list))
	}

	n, err := d.CountPendingIntercepts()
	if err != nil {
		t.Fatalf("CountPendingIntercepts: %v", err)
	}
	if n != total {
		t.Fatalf("计数应为全量 %d（不受列表上限裁剪），得到 %d", total, n)
	}
}

// TestListTaskPendingInterceptsNotCrowdedByHistory 任务「有没有待审」的轮询查询必须按
// status='pending' 过滤：种一批较新的 denied 行 + 一条较早的 pending 行，专用查询要能
// 取到那条 pending，而按 created_at 取最新 N 条全量的旧写法会把它挤出窗口。
func TestListTaskPendingInterceptsNotCrowdedByHistory(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	scope := "task-pending-" + t.Name()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope) })
	// 先清一次：上一轮失败可能留下同名 scope 的行（t.Name() 稳定）。
	if _, err := d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope); err != nil {
		t.Fatalf("pre-clean: %v", err)
	}
	// 先种一条较早的 pending（created_at 更早）。
	if _, err := d.Exec(`INSERT INTO intercept_pending(tool_name, tool_input, status, task_id, created_at)
		VALUES ('Bash','{}','pending',$1, NOW() - INTERVAL '1 hour')`, scope); err != nil {
		t.Fatalf("seed pending: %v", err)
	}
	// 再种一批更新的 denied 行（数量超过一个小窗口），它们 created_at 更晚。
	if _, err := d.Exec(`INSERT INTO intercept_pending(tool_name, tool_input, status, task_id)
		SELECT 'Bash','{}','denied',$1 FROM generate_series(1,50)`, scope); err != nil {
		t.Fatalf("seed denied: %v", err)
	}

	// 专用 pending 查询不受历史行数影响：一定取到那条 pending。
	pending, err := d.ListTaskPendingIntercepts(scope, 10)
	if err != nil {
		t.Fatalf("ListTaskPendingIntercepts: %v", err)
	}
	if len(pending) != 1 || pending[0].Status != "pending" {
		t.Fatalf("应只取到 1 条 pending，得到 %d 条: %+v", len(pending), pending)
	}

	// 对照：按 created_at 取最新 10 条全量（旧写法）取不到那条 pending——证明被挤出窗口。
	recent, err := d.ListTaskIntercepts(scope, 10)
	if err != nil {
		t.Fatalf("ListTaskIntercepts: %v", err)
	}
	for _, r := range recent {
		if r.Status == "pending" {
			t.Fatalf("对照前提不成立：最新 10 条里仍含 pending，无法证明拥挤场景")
		}
	}

	// 计数专用：只数 pending，不受历史影响。
	n, err := d.CountTaskPendingIntercepts(scope)
	if err != nil {
		t.Fatalf("CountTaskPendingIntercepts: %v", err)
	}
	if n != 1 {
		t.Fatalf("pending 计数应为 1，得到 %d", n)
	}
}

// seedBoundedScope 为分页有界计数的用例种 scope 行，返回 (db, scope)。
func seedBoundedScope(t *testing.T, seeded int) (*DB, string) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	scope := "task-bounded-" + t.Name()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope) })
	// 先清一次：上一轮失败可能留下同名 scope 的行（t.Name() 稳定），否则总数翻倍。
	if _, err := d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope); err != nil {
		t.Fatalf("pre-clean: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO intercept_pending(tool_name, tool_input, status, task_id)
		SELECT 'Bash','{}','denied',$1 FROM generate_series(1,$2)`, scope, seeded); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return d, scope
}

// TestListTaskInterceptsPageTotalWithinCapExact 分页接口的 total 是有界计数（2026-12-06
// 结项口径，替代原来「total 必须等于直接 COUNT(*)」的 TestListTaskInterceptsPageTotalIsExact）：
// 不超过阈值时 total 是精确值、TotalExact=true，页数据照常返回。
func TestListTaskInterceptsPageTotalWithinCapExact(t *testing.T) {
	seeded := 7
	d, scope := seedBoundedScope(t, seeded)
	// 生产路径（阈值取常量）：7 行远低于阈值，必须是精确值。
	res, err := d.ListTaskInterceptsPage(scope, 1, 100, InterceptApprovalFilter{})
	if err != nil {
		t.Fatalf("ListTaskInterceptsPage: %v", err)
	}
	if !res.TotalExact {
		t.Fatalf("未超过阈值时 total 必须是精确值")
	}
	if res.Total != seeded {
		t.Fatalf("未超过阈值时 total 应等于全量 %d，得到 %d", seeded, res.Total)
	}
	if len(res.Items) != seeded {
		t.Fatalf("应返回 %d 行，得到 %d", seeded, len(res.Items))
	}
}

// TestListTaskInterceptsPageTotalAtCapStillExact 行数恰好等于阈值时仍是精确值：
// 数到 LIMIT 阈值+1 只拿到阈值条，说明没有第阈值+1 条。
func TestListTaskInterceptsPageTotalAtCapStillExact(t *testing.T) {
	seeded := 7
	d, scope := seedBoundedScope(t, seeded)
	res, err := d.listInterceptsPageCapped(scope, 1, 100, InterceptApprovalFilter{}, seeded)
	if err != nil {
		t.Fatalf("listInterceptsPageCapped: %v", err)
	}
	if !res.TotalExact {
		t.Fatalf("行数恰好等于阈值时 total 必须仍是精确值")
	}
	if res.Total != seeded || len(res.Items) != seeded {
		t.Fatalf("total=%d rows=%d，应都为 %d", res.Total, len(res.Items), seeded)
	}
}

// TestListTaskInterceptsPageTotalOverCapEstimated 超过阈值时数到阈值就停：total 等于阈值、
// TotalExact=false（前端显示「N+」并按阈值算页数）；页数据本身不受计数上限影响，翻到阈值
// 之外的页仍能取到行。
func TestListTaskInterceptsPageTotalOverCapEstimated(t *testing.T) {
	seeded := 7
	d, scope := seedBoundedScope(t, seeded)
	cap := 4
	res, err := d.listInterceptsPageCapped(scope, 1, 100, InterceptApprovalFilter{}, cap)
	if err != nil {
		t.Fatalf("listInterceptsPageCapped: %v", err)
	}
	if res.TotalExact {
		t.Fatalf("超过阈值时 total 必须标记为估算（exact=false）")
	}
	if res.Total != cap {
		t.Fatalf("超过阈值时 total 应封顶为 %d，得到 %d", cap, res.Total)
	}
	// 计数必须真的数到阈值就停：counted 是计数子查询实际取到的行数，最多 cap+1。
	// 这一条把「数到阈值就停」钉成可观测的——全量 COUNT(*) 会让 counted 等于真实行数。
	if res.counted != cap+1 {
		t.Fatalf("有界计数应停在 cap+1=%d 行，得到 counted=%d（说明计数没停、数了全量）", cap+1, res.counted)
	}
	if len(res.Items) != seeded {
		t.Fatalf("估算只影响计数，行数据仍应返回 %d 行，得到 %d", seeded, len(res.Items))
	}
	// 翻到阈值之外的页仍能取到行：页数据走 LIMIT/OFFSET，不受计数上限影响。
	res, err = d.listInterceptsPageCapped(scope, 2, cap, InterceptApprovalFilter{}, cap)
	if err != nil {
		t.Fatalf("listInterceptsPageCapped page 2: %v", err)
	}
	if res.TotalExact || res.Total != cap {
		t.Fatalf("第 2 页 total 仍应为估算值 %d，得到 total=%d exact=%v", cap, res.Total, res.TotalExact)
	}
	if len(res.Items) != seeded-cap {
		t.Fatalf("第 2 页应返回 %d 行，得到 %d", seeded-cap, len(res.Items))
	}
}

// TestInterceptPageCountCapValue 钉住阈值取值：几千到一万量级（兼顾翻页与大表性能），
// 并且必须是「有界」的——小于 pending 部分索引能扛的全表规模，又远大于任何一页。
func TestInterceptPageCountCapValue(t *testing.T) {
	if interceptPageCountCap < 1000 || interceptPageCountCap > 10000 {
		t.Fatalf("分页计数阈值应在 1000..10000 之间，得到 %d", interceptPageCountCap)
	}
}
