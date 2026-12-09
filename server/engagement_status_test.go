package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/engagement"
)

// 作战阶段状态注入规划者（k5）：每轮普通规划前现算一段阶段状态经 ctx 送进 planner；
// 没绑模式的任务零 DB 读取；终局轮不注入；失败只记日志、不阻断本轮。

// statusFixture 是绑定作战模式的真实库夹具：一个 src 任务。
type statusFixture struct {
	*engagementFixture
	task *Task
}

func newStatusFixture(t *testing.T, mode string) *statusFixture {
	t.Helper()
	f := &statusFixture{engagementFixture: newEngagementFixture(t)}
	var opts db.TaskCreateOptions
	if mode != "" {
		opts.EngagementMode = mode
	}
	task, err := f.m.CreateTaskWithOptions("https://engagement-status.example.test", "goal", opts)
	if err != nil {
		t.Fatal(err)
	}
	f.ownTask(taskNumber(task))
	f.task = task
	return f
}

// stubEngagementLoader 临时替换包级 loader，返回调用计数指针；用例结束还原。
func stubEngagementLoader(t *testing.T, fn func(ctx context.Context, pg *db.DB, task *Task) (taskEngagementView, error)) *int {
	t.Helper()
	calls := 0
	prev := engagementStatusLoader
	engagementStatusLoader = func(ctx context.Context, pg *db.DB, task *Task) (taskEngagementView, error) {
		calls++
		return fn(ctx, pg, task)
	}
	t.Cleanup(func() { engagementStatusLoader = prev })
	return &calls
}

// 没绑作战模式的任务：不注入，一个字都不多。
func TestEngagementStatusLineNonModeEmpty(t *testing.T) {
	f := newStatusFixture(t, "")
	if got := engagementStatusLine(t.Context(), f.d, f.task, engagement.DefaultStatusMax); got != "" {
		t.Fatalf("没绑模式不该有阶段状态：%q", got)
	}
}

// 零开销：没绑模式时一次 loader（即一次读库）都不调；绑了模式才调一次。
func TestEngagementStatusSkipsLoaderForNonMode(t *testing.T) {
	f := newStatusFixture(t, "")
	modeTask := f.task
	// 同一个库、同一个夹具里再建一个绑模式的任务。
	bound, err := f.m.CreateTaskWithOptions("https://engagement-status-bound.example.test", "goal",
		db.TaskCreateOptions{EngagementMode: "src"})
	if err != nil {
		t.Fatal(err)
	}
	f.ownTask(taskNumber(bound))

	calls := stubEngagementLoader(t, func(_ context.Context, _ *db.DB, task *Task) (taskEngagementView, error) {
		mode := engagementModeOf(task)
		if mode == nil {
			return taskEngagementView{}, errNoEngagement
		}
		return taskEngagementView{mode: mode, progress: mode.Derive(engagement.Signals{}, nil)}, nil
	})

	if got := engagementStatusLine(t.Context(), f.d, modeTask, engagement.DefaultStatusMax); got != "" {
		t.Fatalf("没绑模式：%q", got)
	}
	if *calls != 0 {
		t.Fatalf("没绑模式不该读库，loader 被调 %d 次", *calls)
	}
	if got := engagementStatusLine(t.Context(), f.d, bound, engagement.DefaultStatusMax); !strings.Contains(got, engagement.StatusMarker) {
		t.Fatalf("绑了模式应有阶段状态：%q", got)
	}
	if *calls != 1 {
		t.Fatalf("绑了模式应调一次 loader，实际 %d", *calls)
	}
}

// 绑模式的任务走真实推导：模式名与「第几个/共几个」来自库里现算的数据。
func TestEngagementStatusLineModeTask(t *testing.T) {
	f := newStatusFixture(t, "src")
	if _, err := f.d.Exec(`INSERT INTO assets(type,domain,task_ids) VALUES('subdomain','engagement-status.example.test',ARRAY[$1::bigint])`, taskNumber(f.task)); err != nil {
		t.Fatal(err)
	}
	got := engagementStatusLine(t.Context(), f.d, f.task, engagement.DefaultStatusMax)
	for _, want := range []string{engagement.StatusMarker, "SRC 漏洞挖掘", "第 2/5", "全清单轻量分诊"} {
		if !strings.Contains(got, want) {
			t.Fatalf("阶段状态里应有 %q：\n%s", want, got)
		}
	}
}

// 子任务继承父任务的模式，但进度只按子任务自己的数据算：从第 1 阶段起。
func TestSubtaskInheritsModeProgressFromOwnExploration(t *testing.T) {
	f := newStatusFixture(t, "src")
	if _, err := f.d.Exec(`INSERT INTO assets(type,domain,task_ids) VALUES('subdomain','engagement-parent.example.test',ARRAY[$1::bigint])`, taskNumber(f.task)); err != nil {
		t.Fatal(err)
	}
	var opts db.TaskCreateOptions
	inheritEngagement(f.task, "子任务描述", &opts)
	if opts.EngagementMode != "src" {
		t.Fatalf("前置：子任务应继承父模式，实际 %q", opts.EngagementMode)
	}
	child, err := f.m.CreateTaskWithOptions("https://engagement-child.example.test", "goal", opts)
	if err != nil {
		t.Fatal(err)
	}
	f.ownTask(taskNumber(child))

	parentLine := engagementStatusLine(t.Context(), f.d, f.task, engagement.DefaultStatusMax)
	childLine := engagementStatusLine(t.Context(), f.d, child, engagement.DefaultStatusMax)
	if !strings.Contains(parentLine, "第 2/5") {
		t.Fatalf("父任务有资产，应停在第 2 阶段：\n%s", parentLine)
	}
	if !strings.Contains(childLine, "第 1/5") {
		t.Fatalf("子任务按自己的数据从第 1 阶段起算：\n%s", childLine)
	}
}

// 读库失败/取消：只记日志、返回空，不阻断本轮，也不重试。
func TestEngagementStatusLineErrorReturnsEmpty(t *testing.T) {
	for name, wantErr := range map[string]error{
		"取消": context.Canceled,
		"出错": errors.New("query failed"),
	} {
		t.Run(name, func(t *testing.T) {
			f := newStatusFixture(t, "src")
			calls := stubEngagementLoader(t, func(context.Context, *db.DB, *Task) (taskEngagementView, error) {
				return taskEngagementView{}, wantErr
			})
			if got := engagementStatusLine(t.Context(), f.d, f.task, engagement.DefaultStatusMax); got != "" {
				t.Fatalf("出错时应返回空：%q", got)
			}
			if *calls != 1 {
				t.Fatalf("不该重试，loader 被调 %d 次", *calls)
			}
		})
	}
}

// 独立超时：loader 卡住时按 engagementStatusTimeout 返回空，不把整轮规划拖死。
func TestEngagementStatusLineTimeout(t *testing.T) {
	f := newStatusFixture(t, "src")
	prev := engagementStatusTimeout
	engagementStatusTimeout = 50 * time.Millisecond
	t.Cleanup(func() { engagementStatusTimeout = prev })
	// loader 等 300ms（或 ctx 先结束）：注入查询没带独立超时的话它会带着阶段状态返回。
	stubEngagementLoader(t, func(ctx context.Context, _ *db.DB, task *Task) (taskEngagementView, error) {
		select {
		case <-time.After(300 * time.Millisecond):
		case <-ctx.Done():
			return taskEngagementView{}, ctx.Err()
		}
		mode := engagementModeOf(task)
		return taskEngagementView{mode: mode, progress: mode.Derive(engagement.Signals{}, nil)}, nil
	})
	start := time.Now()
	got := engagementStatusLine(t.Context(), f.d, f.task, engagement.DefaultStatusMax)
	if got != "" {
		t.Fatalf("超时后应返回空，实际 %q", got)
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("应在超时后立刻返回，实际等了 %s", elapsed)
	}
}

// 字数上限来自环境变量；0 = 关闭注入（连库都不读）。
func TestEngagementStatusMaxFromEnv(t *testing.T) {
	f := newStatusFixture(t, "src")
	calls := stubEngagementLoader(t, func(_ context.Context, _ *db.DB, task *Task) (taskEngagementView, error) {
		mode := engagementModeOf(task)
		if mode == nil {
			return taskEngagementView{}, errNoEngagement
		}
		return taskEngagementView{mode: mode, progress: mode.Derive(engagement.Signals{}, nil)}, nil
	})

	t.Setenv("ARTEX_ENGAGEMENT_STATUS_MAX", "40")
	if got := engagementStatusMax(); got != 40 {
		t.Fatalf("环境变量应生效：%d", got)
	}
	got := engagementStatusLine(t.Context(), f.d, f.task, engagementStatusMax())
	if n := utf8.RuneCountInString(got); n > 40 || !strings.HasSuffix(got, "…（已截断）") {
		t.Fatalf("应按上限截断（%d 字）：\n%s", n, got)
	}

	t.Setenv("ARTEX_ENGAGEMENT_STATUS_MAX", "0")
	if got := engagementStatusMax(); got != 0 {
		t.Fatalf("0 是关闭：%d", got)
	}
	before := *calls
	if got := engagementStatusLine(t.Context(), f.d, f.task, engagementStatusMax()); got != "" {
		t.Fatalf("关闭后不该注入：%q", got)
	}
	if *calls != before {
		t.Fatalf("关闭后不该读库，loader 多调了 %d 次", *calls-before)
	}

	t.Setenv("ARTEX_ENGAGEMENT_STATUS_MAX", "abc")
	if got := engagementStatusMax(); got != engagement.DefaultStatusMax {
		t.Fatalf("非法值回落默认：%d", got)
	}
}

// 注入只在 planner 普通轮的调用点挂：goals 那条派生链上不带阶段状态。
func TestTaskAgentContextUnchangedForGoals(t *testing.T) {
	f := newStatusFixture(t, "src")
	if _, err := f.d.Exec(`INSERT INTO assets(type,domain,task_ids) VALUES('subdomain','engagement-goals.example.test',ARRAY[$1::bigint])`, taskNumber(f.task)); err != nil {
		t.Fatal(err)
	}
	// 同一任务上阶段状态是算得出来的：下面「没注入」才有意义。
	if line := engagementStatusLine(t.Context(), f.d, f.task, engagement.DefaultStatusMax); line == "" {
		t.Fatal("前置：这个任务应有阶段状态")
	}
	ctx, err := taskAgentContext(t.Context(), f.d, f.task, "goals", nil)
	if err != nil {
		t.Fatalf("taskAgentContext: %v", err)
	}
	provider := &idleRecordingProvider{}
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 3)
	if _, _, err := planner.Plan(ctx, taskNumber(f.task), nil, f.task.Store, "goal", nil, nil); err != nil {
		t.Fatalf("planner.Plan: %v", err)
	}
	_, inputs := provider.snapshot()
	if len(inputs) != 1 {
		t.Fatalf("应有一次模型调用，实际 %d", len(inputs))
	}
	if strings.Contains(inputs[0], engagement.StatusMarker) {
		t.Fatalf("goals 链上不该带阶段状态：%s", inputs[0][max(0, len(inputs[0])-300):])
	}
}

// 终局轮不注入：预算耗尽的任务只跑终局一轮，那一轮的输入里没有阶段状态
// （同一任务上普通轮是算得出来的，见前置断言）。
func TestFinalRoundNotInjected(t *testing.T) {
	m, task, _ := newIdleTask(t, "final no status")
	turnOffIdleSettle(t, m)
	if _, err := task.Store.AddNode(db.KindGoal, map[string]any{"summary": "找出问题"}, 0, "open", "user", nil); err != nil {
		t.Fatal(err)
	}
	task.profileMu.Lock()
	task.EngagementMode = "src"
	task.profileMu.Unlock()
	setBudget(t, m, 1000, 0, 0, 0)
	insertUsageRows(t, m, task.ID, 1000, 1)
	provider := &idleRecordingProvider{}
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, &agent.Worker{} })
	if line := engagementStatusLine(t.Context(), e.profileDB(), task, engagement.DefaultStatusMax); line == "" {
		t.Fatal("前置：这个任务在普通轮应有阶段状态")
	}
	// 终局轮连「现算」都不该发生：调用点不挂 ctx 既是不让 status 抢终局约束的位置，
	// 也省下这一轮本用不上的 5 条只读查询。planner 侧另有一道 !tc.Final 防御（agent 层），
	// 只看最终提示词的话调用点被改坏也看不出来，所以这里用计数 loader 直接钉住调用点。
	loaderCalls := stubEngagementLoader(t, func(ctx context.Context, pg *db.DB, tk *Task) (taskEngagementView, error) {
		return loadEngagementView(ctx, pg, tk)
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.Run(ctx, task)
	if !waitTaskStatus(m, task.ID, "timeout") {
		t.Fatalf("规划循环没把预算用尽的任务收尾，状态 %s", m.TaskStatus(task.ID))
	}
	if *loaderCalls != 0 {
		t.Fatalf("终局轮不该现算阶段状态，loader 被调 %d 次", *loaderCalls)
	}
	calls, inputs := provider.snapshot()
	if calls != 1 {
		t.Fatalf("应只跑终局那一轮，实际 %d 次模型调用", calls)
	}
	if strings.Contains(inputs[0], engagement.StatusMarker) {
		t.Fatalf("终局轮不该注入阶段状态：%s", inputs[0][max(0, len(inputs[0])-300):])
	}
}

// 走真实 Engine.Run 的普通轮：绑了模式的任务，首轮规划输入里有阶段状态；没绑的任务没有。
func TestPlannerLoopInjectsEngagementStatus(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode string
		want bool
	}{
		{"绑了模式", "src", true},
		{"没绑模式", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, task, _ := newIdleTask(t, "status loop "+tc.name)
			turnOffIdleSettle(t, m)
			if _, err := task.Store.AddNode(db.KindGoal, map[string]any{"summary": "找出问题"}, 0, "open", "user", nil); err != nil {
				t.Fatal(err)
			}
			task.profileMu.Lock()
			task.EngagementMode = tc.mode
			task.profileMu.Unlock()
			provider := &idleRecordingProvider{}
			planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 3)
			e := NewEngine(m)
			e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, nil })
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			e.Run(ctx, task)
			if !waitModelCalls(provider, 1) {
				t.Fatal("首轮规划没跑起来")
			}
			_, inputs := provider.snapshot()
			has := strings.Contains(inputs[0], engagement.StatusMarker)
			if has != tc.want {
				t.Fatalf("阶段状态注入=%v，期望 %v：%s", has, tc.want, inputs[0][max(0, len(inputs[0])-300):])
			}
		})
	}
}
