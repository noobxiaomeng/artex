package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dbtest"
)

const (
	deferredProbeTool  = "mcp__deferredprobe__act"    // 规则只写这个内层名
	deferredProbeOther = "mcp__deferredprobe__noRule" // 无规则对照（allow 侧）
	deferredProbeAsk   = "mcp__deferredprobe__ask"    // ask 规则的内层名（人工审批侧）
	// 包装名在这里写成字面量，**不要**引用 guard.DeferredToolWrapper：那样 guard
	// 编不过时 server 的测试二进制会跟着一起挂，FAIL_TESTS 就一条都出不来，
	// 「真跑真红」的证据反而没了。字面量由 guard/deferred_test.go 的
	// 「DeferredToolWrapper == tool.ExecuteExtraToolName」那条断言与本常量对齐。
	deferredWrapperName = "ExecuteExtraTool"
)

// deferredFixture 是「解包内层调用与直接调用同判」的端到端夹具：一组规则 +
// 一个可配置的白名单。
//
// 除了 *intercept.Interceptor 还交回 *db.DB 与规则本身：同判用例末尾要按
// rule_id 数 intercept_pending 的落账条数（Interceptor 的 db 字段未导出，不给
// 句柄就写不出这条断言），清理顺序的自证也要按同一个 rule_id 查孤儿行。
type deferredFixture struct {
	ic   *intercept.Interceptor
	pg   *db.DB
	rule db.InterceptRule
	// startedAt 是本夹具开始建数据的时刻，供用例按时间窗查「本次运行才产生的行」。
	startedAt time.Time
}

// deferredRuleSpec 描述夹具里要建的一条拦截规则。
type deferredRuleSpec struct {
	name     string
	pattern  string
	action   string
	message  string
	priority int
	// ask 类规则用：超时策略让用例在实现回退成「等不到决定」时能快速判红，
	// 而不是挂到 go test 的 30m 超时（那种形态既慢又看不出根因）。
	timeoutEnabled bool
	timeoutSeconds int
	timeoutAction  string
}

// deferredGuardFixture 建默认夹具：一条 tool_name deny 规则（只写 deferredProbeTool）。
func deferredGuardFixture(t *testing.T, whitelist []string) deferredFixture {
	t.Helper()
	return deferredFixtureWithRules(t, whitelist, deferredRuleSpec{
		name:     "deferred 同判 fixture",
		pattern:  deferredProbeTool,
		action:   "deny",
		message:  "fixture deny",
		priority: 100,
	})
}

// deferredFixtureWithRules 建夹具：打开隔离库、按 specs 建规则、把白名单设成
// whitelist 并注册复原/清理（规则可省略：只测资产闸门/非法包装的用例不需要规则）。
//
// 为什么必须显式 SetEnabledTools：applyIntercept 先判 IsToolEnabled，默认集合
// 只有 8 个内置工具（intercept/intercept.go:150-154），mcp__* 一个都不在。
// 用例对白名单的要求各不相同（含内层名 / 只给 Bash），所以白名单是夹具参数，
// 不能靠默认值。
func deferredFixtureWithRules(t *testing.T, whitelist []string, specs ...deferredRuleSpec) deferredFixture {
	t.Helper()
	startedAt := time.Now().Add(-time.Second) // 只追究本次运行产生的孤儿，库里的历史脏数据不算

	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() }) // 先注册 → 最后执行，删行的 Cleanup 跑的时候连接还在
	assertIsolatedPostgres(t, pg)

	ic := intercept.New(pg)
	// 全局设置还原必须按「键是否设过」：只写回现值会把库里的污染值（比如上一次跑到一半
	// 留下的探针白名单）原样再提交一次，键本来不存在时还会凭空留行。captureSettings 在
	// 开始时记下存在性，结束时「原来不存在就 DELETE」，与 restoreConcurrencySetting /
	// preserveEgressProbeSetting 同形态。
	enabledToolsRestore := captureSettings(t, pg, "intercept_enabled_tools")
	t.Cleanup(func() { enabledToolsRestore.restore(t) })

	var first db.InterceptRule
	for i, spec := range specs {
		rule, err := pg.CreateInterceptRule(spec.name, "tool_name", "string",
			spec.pattern, spec.action, spec.message, spec.priority, true,
			spec.timeoutEnabled, spec.timeoutSeconds, spec.timeoutAction)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = rule
		}
		// 自证规则按 spec 落库：ask 用例靠 timeout_enabled 让「审批永远等不到决定」时
		// 快速失败（否则回退成无限等待，挂到 go test 超时，看不出根因）。这条断言把
		// 「夹具没传超时字段 → 用例退化成挂死」挡在前面。
		if rule.TimeoutEnabled != spec.timeoutEnabled || rule.TimeoutSeconds != spec.timeoutSeconds ||
			rule.TimeoutAction != spec.timeoutAction || rule.Action != spec.action {
			t.Fatalf("规则 %q 落库与 spec 不符：got action=%q timeout=(%v,%d,%q), want action=%q timeout=(%v,%d,%q)",
				spec.name, rule.Action, rule.TimeoutEnabled, rule.TimeoutSeconds, rule.TimeoutAction,
				spec.action, spec.timeoutEnabled, spec.timeoutSeconds, spec.timeoutAction)
		}
		ruleID := rule.ID
		pattern := spec.pattern
		t.Cleanup(func() {
			// 顺序不许换：rule_id 是 ON DELETE SET NULL（db/schema.sql:1208）。先删规则会把
			// 本用例产生的 intercept_pending 行变成孤儿——该表在无 task/conversation 上下文时
			// task_id 与 conversation_id 都是 NULL（db/intercept.go:150-160），事后没有别的列
			// 能按任务回收，artex_test 会越跑越脏。
			if _, err := pg.Exec(`DELETE FROM intercept_pending WHERE rule_id=$1`, ruleID); err != nil {
				t.Errorf("清理 intercept_pending: %v", err)
			}
			if _, err := pg.Exec(`DELETE FROM intercept_rules WHERE id=$1`, ruleID); err != nil {
				t.Errorf("清理 intercept_rules: %v", err)
			}
			// 自证上面两步顺序没错：先删规则的话 rule_id 已被置空，这些行按 rule_id 再也
			// 回收不到。时间窗保证库里别处留下的历史脏行不会把本用例永久卡红。
			var orphans int
			if err := pg.QueryRow(`SELECT count(*) FROM intercept_pending
WHERE rule_id IS NULL AND tool_name=$1 AND created_at >= $2`, pattern, startedAt).Scan(&orphans); err != nil {
				t.Errorf("检查孤儿行: %v", err)
			} else if orphans != 0 {
				t.Errorf("intercept_pending 留下 %d 条孤儿行（清理顺序写反了？）", orphans)
			}
		})
	}

	// SetEnabledTools 内部会 Invalidate，规则缓存一起清掉；New() 之后本来也没加载过
	// 缓存，所以这里不需要再调一次 Invalidate。
	if err := ic.SetEnabledTools(whitelist); err != nil {
		t.Fatal(err)
	}
	return deferredFixture{ic: ic, pg: pg, rule: first, startedAt: startedAt}
}

// countedPendingRows 返回某条规则落下的 intercept_pending 行数（含已判定行）。
func countedPendingRows(t *testing.T, pg *db.DB, ruleID int64) int {
	t.Helper()
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE rule_id=$1`, ruleID).Scan(&n); err != nil {
		t.Fatalf("统计 intercept_pending: %v", err)
	}
	return n
}

// askDecidingContext 返回一个带任务上下文的 ctx，其活动回调在收到审批请求时
// 立刻按 approve 作出决定——与 agent/capture_approval_test.go:59-73 同款，
// 让 HandleAsk 的「人工审批」分支可以无人值守地跑完。
//
// 带一个 20s 的 deadline 作为第二道保险；真正防「挂到全局超时」的是
// mustFinishWithin 的看门狗——ctx 被包装路径丢掉时，deadline 跟着一起丢
// （wait 走的是无超时分支），只有看门狗能让用例带原因失败。
func askDecidingContext(t *testing.T, ic *intercept.Interceptor, taskID string, approve bool) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	ctx = intercept.WithTaskContext(ctx, taskID, "test-agent", func(a db.Activity) {
		if a.Kind != "intercept_request" {
			return
		}
		var detail struct {
			ID int64 `json:"pending_id"`
		}
		if err := json.Unmarshal([]byte(a.Detail), &detail); err != nil {
			t.Error(err)
			return
		}
		if err := ic.Decide(detail.ID, approve); err != nil {
			t.Errorf("审批决定失败: %v", err)
		}
	})
	return ctx, cancel
}

// mustFinishWithin 在 d 内等 call 返回，超时就判红并说明根因。
//
// 为什么必要：ask 分支的 HandleAsk 在没有超时策略时无限等待用户决定。若包装路径
// 没把 ctx 传下去，审批回调收不到通知（回调存在 ctx 里），等待永不结束——用例
// 会挂到 go test 的全局超时，报出来只是一份 goroutine 快照，看不出是哪条契约
// 破了。有了看门狗，回退会变成一条带原因的失败。
func mustFinishWithin(t *testing.T, d time.Duration, what string,
	call func() (bool, string, []byte)) (bool, string, []byte) {
	t.Helper()
	type outcome struct {
		blocked bool
		msg     string
		updated []byte
	}
	ch := make(chan outcome, 1)
	go func() {
		b, m, u := call()
		ch <- outcome{b, m, u}
	}()
	select {
	case r := <-ch:
		return r.blocked, r.msg, r.updated
	case <-time.After(d):
		t.Fatalf("%s 在 %s 内没有返回：包装路径没有把 ctx 传下去（审批回调存在 ctx 里，"+
			"收不到 intercept_request 就不会有人 Decide，等待永不结束）", what, d)
		return false, "", nil
	}
}

// TestDeferredParityWithDirectCall 钉住「包一层与直接调用同判」：白名单含内层名时，
// 同一工具用直接 / ExecuteExtraTool 包装两种方式调用，结果必须逐案一致。
//
// 断言必须是三条（direct == wantBlock、wrapped == wantBlock、direct == wrapped）：
// 只判「两侧相等」时，白名单没设对导致两侧都放行也会绿，那是假绿。
func TestDeferredParityWithDirectCall(t *testing.T) {
	fx := deferredGuardFixture(t, []string{deferredProbeTool, deferredProbeOther})
	g := guard.NewWithInterceptor(fx.ic)
	ctx := context.Background()

	for _, tc := range []struct {
		name      string
		wantBlock bool
	}{
		{name: deferredProbeTool, wantBlock: true},   // tool_name 规则命中 → deny
		{name: deferredProbeOther, wantBlock: false}, // 无规则命中、无 reviewer → 放行
	} {
		t.Run(tc.name, func(t *testing.T) {
			// 夹具参数不含域名/IP/URL，资产闸门不会命中（intercept/intercept.go:1012-1032）。
			direct, directMsg, _ := g.Hooks().PreToolUse(ctx, tc.name, []byte(`{"action":"probe"}`))
			wrapped, wrappedMsg, _ := g.Hooks().PreToolUse(ctx, deferredWrapperName,
				[]byte(`{"tool_name":"`+tc.name+`","params":{"action":"probe"}}`))

			if direct != tc.wantBlock {
				t.Errorf("直接调用 blocked = %v, want %v", direct, tc.wantBlock)
			}
			if wrapped != tc.wantBlock {
				t.Errorf("包装调用 blocked = %v, want %v (msg=%q)", wrapped, tc.wantBlock, wrappedMsg)
			}
			if direct != wrapped {
				t.Errorf("包装与直接调用不同判：direct=%v wrapped=%v", direct, wrapped)
			}
			if tc.wantBlock {
				if !strings.Contains(directMsg, "fixture deny") {
					t.Errorf("直接调用的拦截原因应由命名规则给出，msg=%q", directMsg)
				}
				if !strings.Contains(wrappedMsg, "fixture deny") {
					t.Errorf("包装调用的拦截原因应由命名规则给出，msg=%q", wrappedMsg)
				}
			}
		})
	}

	// 「确实落过账」：deny 侧直接一次 + 包装一次，规则名下应正好两条；
	// 这条计数是 Step 4 清理证据的一半（另一半是夹具里的孤儿行检查）。
	if got := countedPendingRows(t, fx.pg, fx.rule.ID); got != 2 {
		t.Errorf("intercept_pending 按 rule_id=%d 计数 = %d, want 2（直接 deny 一次 + 包装 deny 一次）", fx.rule.ID, got)
	}

	// 落账的工具名必须是**内层名**，不是包装器名：历史页要看的是真正被调用的工具，
	// 合法包装不该多出一行 ExecuteExtraTool。两条路径都只该记 deferredProbeTool。
	//
	// 按 tool_name + 时间窗查，不按 rule_id：包装器名那一行若被写出来，它没有规则归属，
	// rule_id 是 NULL，按 rule_id 过滤就看不见——那正是本仓库的孤儿行坑（夹具注释里
	// 记的那条）。时间窗（夹具里的 startedAt 同款）排除库里别处的历史行。
	var wrapperRows int
	if err := fx.pg.QueryRow(`SELECT count(*) FROM intercept_pending
WHERE tool_name=$1 AND created_at >= $2`, deferredWrapperName, fx.startedAt).Scan(&wrapperRows); err != nil {
		t.Fatal(err)
	}
	if wrapperRows != 0 {
		t.Errorf("拦截历史里出现 %d 条工具名为包装器 %q 的记录（合法包装不应多记包装器）", wrapperRows, deferredWrapperName)
	}
}

// TestDeferredOutOfWhitelistBothPathsSkipRules 钉住「解包内层调用与直接调用在
// 白名单判定上同判」：内层名不在白名单里时，包装调用与直接调用都只过资产闸门、
// 都不进规则与审批——`/system/intercept` 页的契约是「只有启用拦截的工具才会进入
// 规则匹配；其余工具直接放行」，管理员缩小拦截范围必须对两条路径同时生效。
//
// 反方向（白名单含内层名时包装调用必须被判）由 TestDeferredParityWithDirectCall
// 覆盖：那里两侧都拦，正是「名字在白名单里才进规则」的另一半。
func TestDeferredOutOfWhitelistBothPathsSkipRules(t *testing.T) {
	fx := deferredGuardFixture(t, []string{"Bash"}) // 内层 mcp__ 名故意不在白名单里
	g := guard.NewWithInterceptor(fx.ic)
	ctx := context.Background()

	wrapped, wrappedMsg, _ := g.Hooks().PreToolUse(ctx, deferredWrapperName,
		[]byte(`{"tool_name":"`+deferredProbeTool+`","params":{"action":"probe"}}`))
	direct, directMsg, _ := g.Hooks().PreToolUse(ctx, deferredProbeTool, []byte(`{"action":"probe"}`))

	if wrapped {
		t.Errorf("白名单不含内层名时，包装调用只过资产闸门、不进规则，必须放行（msg=%q）", wrappedMsg)
	}
	if direct {
		t.Errorf("白名单外的直接调用只过资产闸门，必须放行（msg=%q）", directMsg)
	}
	if wrapped != direct {
		t.Errorf("包装与直接调用在不在白名单这件事上不同判：direct=%v wrapped=%v", direct, wrapped)
	}
	// 都不进规则 ⇒ 一条 intercept_pending 都不该落下。
	if got := countedPendingRows(t, fx.pg, fx.rule.ID); got != 0 {
		t.Errorf("白名单外的包装/直接调用都应跳过规则，intercept_pending 按 rule_id=%d 计数 = %d, want 0", fx.rule.ID, got)
	}
}

// TestDeferredAssetGateCoversInnerParams 钉住资产闸门对内层入参照常生效：
// 内层参数里的黑名单域名必须让包装调用被拦，且与同一内层名的直接调用同判。
//
// 白名单只给 Bash，于是资产闸门是这条路径上唯一的防线——规则层已被跳过，
// 拦下它的只可能是 CheckAssetGate。
func TestDeferredAssetGateCoversInnerParams(t *testing.T) {
	fx := deferredGuardFixture(t, []string{"Bash"})
	asset, err := fx.pg.CreateAssetInterceptRule("fuzzy_domain", "blocked.example", "deferred 资产闸门夹具", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := fx.pg.DeleteAssetInterceptRule(asset.ID); err != nil {
			t.Errorf("清理 asset_intercept_rules: %v", err)
		}
	})
	fx.ic.Invalidate() // 资产规则缓存是懒加载的；建完规则后清一次，确保下一次判定读到它

	g := guard.NewWithInterceptor(fx.ic)
	ctx := context.Background()
	params := `{"url":"https://blocked.example/x"}`

	wrapped, wrappedMsg, _ := g.Hooks().PreToolUse(ctx, deferredWrapperName,
		[]byte(`{"tool_name":"`+deferredProbeOther+`","params":`+params+`}`))
	direct, directMsg, _ := g.Hooks().PreToolUse(ctx, deferredProbeOther, []byte(params))

	if !wrapped {
		t.Fatalf("内层参数里出现黑名单域名时包装调用必须被资产闸门拦下，实际放行")
	}
	if !strings.Contains(wrappedMsg, "目标资产被拦截") {
		t.Errorf("包装调用应被资产闸门拦下，msg=%q", wrappedMsg)
	}
	if !direct {
		t.Fatalf("同一内层名的直接调用也带同一份参数，资产闸门必须同样拦下，实际放行（msg=%q）", directMsg)
	}
	if !strings.Contains(directMsg, "目标资产被拦截") {
		t.Errorf("直接调用应被资产闸门拦下，msg=%q", directMsg)
	}
	if wrapped != direct {
		t.Errorf("资产闸门对包装与直接调用不同判：direct=%v wrapped=%v", direct, wrapped)
	}
}

// TestDeferredIllegalWrapperLeavesDeniedRecord 钉住「被拒的包装必须留痕」：
// 非法 / 自指包装在拦截历史（intercept_pending，GET /api/intercept/history 的
// 数据源）里各留一条 denied，工具名记包装器、原因写「包装非法」+ 具体原因——
// 与合法包装走到规则 deny 时的 intercept.Log 对等。
func TestDeferredIllegalWrapperLeavesDeniedRecord(t *testing.T) {
	fx := deferredFixtureWithRules(t, []string{"Bash"}) // 不需要规则：拒绝发生在规则之前
	g := guard.NewWithInterceptor(fx.ic)
	taskID := "deferred-illegal-wrapper"
	t.Cleanup(func() {
		if _, err := fx.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, taskID); err != nil {
			t.Errorf("清理 intercept_pending: %v", err)
		}
	})
	ctx := intercept.WithTaskContext(context.Background(), taskID, "test-agent", nil)

	cases := []struct{ name, input string }{
		{"不是 JSON", `not json`},
		{"空名", `{"tool_name":""}`},
		{"自指", `{"tool_name":"ExecuteExtraTool"}`},
	}
	for _, tc := range cases {
		blocked, msg, _ := g.Hooks().PreToolUse(ctx, deferredWrapperName, []byte(tc.input))
		if !blocked {
			t.Fatalf("非法包装 %s（%s）应被 block，实际放行", tc.name, tc.input)
		}
		if !strings.Contains(msg, "包装非法") {
			t.Errorf("非法包装 %s 的拦截原因应说明包装非法，msg=%q", tc.name, msg)
		}
	}

	rows, err := fx.pg.Query(`SELECT tool_name, status, reason FROM intercept_pending
WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var tool, status, reason string
		if err := rows.Scan(&tool, &status, &reason); err != nil {
			t.Fatal(err)
		}
		if tool != deferredWrapperName {
			t.Errorf("落账的工具名 = %q, want 包装器 %q（内层名此时还没解析出来）", tool, deferredWrapperName)
		}
		if status != "denied" {
			t.Errorf("落账状态 = %q, want denied", status)
		}
		if !strings.Contains(reason, "包装非法") {
			t.Errorf("落账原因应写明包装非法，reason=%q", reason)
		}
		got = append(got, reason)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(cases) {
		t.Errorf("被拒包装的落账条数 = %d, want %d（每个非法包装一条 denied，与合法包装的规则 deny 对等）", len(got), len(cases))
	}
}

// TestDeferredAskParityGranted 钉住同判的第三态：包装调用走到 ask（人工审批）
// 分支时与直接调用一致——审批通过后两者都放行，且都各留一条 allowed 落账。
func TestDeferredAskParityGranted(t *testing.T) {
	fx := deferredFixtureWithRules(t, []string{deferredProbeAsk}, deferredRuleSpec{
		name:           "deferred ask fixture",
		pattern:        deferredProbeAsk,
		action:         "ask",
		message:        "fixture ask",
		priority:       90,
		timeoutEnabled: true,
		timeoutSeconds: 1,
		timeoutAction:  "deny",
	})
	g := guard.NewWithInterceptor(fx.ic)

	for _, tc := range []struct {
		path   string
		call   func(context.Context) (bool, string, []byte)
		taskID string
	}{
		{
			path: "direct",
			call: func(ctx context.Context) (bool, string, []byte) {
				return g.Hooks().PreToolUse(ctx, deferredProbeAsk, []byte(`{"action":"probe"}`))
			},
			taskID: "deferred-ask-direct",
		},
		{
			path: "wrapped",
			call: func(ctx context.Context) (bool, string, []byte) {
				return g.Hooks().PreToolUse(ctx, deferredWrapperName,
					[]byte(`{"tool_name":"`+deferredProbeAsk+`","params":{"action":"probe"}}`))
			},
			taskID: "deferred-ask-wrapped",
		},
	} {
		t.Run(tc.path, func(t *testing.T) {
			taskID := tc.taskID
			t.Cleanup(func() {
				if _, err := fx.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, taskID); err != nil {
					t.Errorf("清理 intercept_pending: %v", err)
				}
			})
			ctx, cancel := askDecidingContext(t, fx.ic, taskID, true)
			defer cancel()
			// 看门狗：包装路径丢 ctx 时 HandleAsk 永不返回，这里 10s 判红并说明根因。
			blocked, msg, _ := mustFinishWithin(t, 10*time.Second, tc.path+" 路径的审批等待",
				func() (bool, string, []byte) { return tc.call(ctx) })
			if blocked {
				t.Fatalf("%s 路径人工审批已通过，必须放行，msg=%q", tc.path, msg)
			}
			var n int
			if err := fx.pg.QueryRow(`SELECT count(*) FROM intercept_pending
WHERE task_id=$1 AND tool_name=$2 AND status='allowed'`, taskID, deferredProbeAsk).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Errorf("%s 路径的审批通过落账 = %d 条, want 1（ask 分支必须与 deny/allow 一样留痕）", tc.path, n)
			}
		})
	}
}

// TestDeferredAskParityCancelledContext 钉住 ask 分支的第二态：工作已取消时
// 包装调用与直接调用同判——都在建审批记录之前就被拦下（guard/guard.go 的
// ctx.Err() 判点），因此不留 pending 行。
func TestDeferredAskParityCancelledContext(t *testing.T) {
	fx := deferredFixtureWithRules(t, []string{deferredProbeAsk}, deferredRuleSpec{
		name:           "deferred ask fixture",
		pattern:        deferredProbeAsk,
		action:         "ask",
		message:        "fixture ask",
		priority:       90,
		timeoutEnabled: true,
		timeoutSeconds: 1,
		timeoutAction:  "deny",
	})
	g := guard.NewWithInterceptor(fx.ic)
	taskID := "deferred-ask-cancelled"
	t.Cleanup(func() {
		if _, err := fx.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, taskID); err != nil {
			t.Errorf("清理 intercept_pending: %v", err)
		}
	})

	cancelled := func() context.Context {
		ctx, cancel := context.WithCancel(intercept.WithTaskContext(context.Background(), taskID, "test-agent", nil))
		cancel()
		return ctx
	}

	wrapped, wrappedMsg, _ := g.Hooks().PreToolUse(cancelled(), deferredWrapperName,
		[]byte(`{"tool_name":"`+deferredProbeAsk+`","params":{"action":"probe"}}`))
	direct, directMsg, _ := g.Hooks().PreToolUse(cancelled(), deferredProbeAsk, []byte(`{"action":"probe"}`))

	if !wrapped {
		t.Fatalf("工作已取消时包装调用必须被拦下，实际放行")
	}
	if !strings.Contains(wrappedMsg, "工作已取消") {
		t.Errorf("包装调用的拦截原因应说明工作已取消，msg=%q", wrappedMsg)
	}
	if !direct {
		t.Fatalf("工作已取消时直接调用必须被拦下，实际放行")
	}
	if !strings.Contains(directMsg, "工作已取消") {
		t.Errorf("直接调用的拦截原因应说明工作已取消，msg=%q", directMsg)
	}
	if wrapped != direct {
		t.Errorf("取消路径上包装与直接调用不同判：direct=%v wrapped=%v", direct, wrapped)
	}
	var n int
	if err := fx.pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE task_id=$1`, taskID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("取消发生在建审批记录之前，不应留下 %d 条 pending 行", n)
	}
}
