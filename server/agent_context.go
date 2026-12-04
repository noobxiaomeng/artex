package server

import (
	"context"
	"log"
	"strconv"
	"sync"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/taskprofile"
)

// lastProfileRuntime 是每个任务最后一次成功装出来的档位 Runtime（装配期字段：
// Variant/PromptTail/DisabledXxx）。快照读不到时按设计 §10.7 回落用它；连它也没有，
// 才让调用方拒绝启动——绝不静默按无档位继续跑。
//
// 缓存里的 *Runtime 是不可变对象：planner 与 worker 共享同一指针，任何人不得改写。
// 运行中换档的判定由任务 11/12/15 每次调用重读 DB 里的当前快照，与本缓存无关。
var lastProfileRuntime sync.Map // taskID -> *taskprofile.Runtime

// profileRuntimeForTask 按任务当前快照构造档位 Runtime。
//
// 判空口径是 GetTaskProfile(...).Key == ""（老任务走原路径），不看内存字段 t.Profile
// ——换档后内存不刷新会恒判空。pg == nil（单测桩）返回 nil, nil。
//
// 只认快照、不调 taskprofile.Load(key)：旧任务的快照不随内嵌 yaml 改版漂移（设计 §10.4）。
// 信封的解码与校验全归 taskprofile 包（db.GetTaskProfile 已经解好 Definition），这里只做
// 字段映射。
func profileRuntimeForTask(pg *db.DB, t *Task) (*taskprofile.Runtime, error) {
	if pg == nil || t == nil {
		return nil, nil
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return nil, err
	}
	tp, err := pg.GetTaskProfile(id)
	if err != nil {
		// 快照读不到：用本进程里这个任务最后一次的快照。连那个也没有，把错误交给调用方
		// （Engine.Run / runDetachedIntent / 会话入口的判点据此拒绝启动），不回退到通用档。
		//
		// 回落前必须核对「缓存里那份还是库里当前这一档」：任务换到更严的档（general→redteam）
		// 之后快照损坏时，拿缓存的 general 兜底等于把红队的禁用表/范围闸门悄悄丢掉，与
		// 设计 §10.7「换到更严的档不会变宽」直接冲突。读不到当前档位名、或两者不一致，
		// 一律返回错误，交给调用方拒绝。
		if cached, ok := lastProfileRuntime.Load(t.ID); ok {
			rt := cached.(*taskprofile.Runtime)
			current, keyErr := taskProfileKeyFromDB(pg, t.ID)
			switch {
			case keyErr != nil:
				log.Printf("[taskprofile] 任务 %s 快照读取失败，且读不到库里当前档位名，不回落: %v / %v", t.ID, err, keyErr)
				return nil, err
			case current != rt.Key:
				log.Printf("[taskprofile] 任务 %s 已换档（缓存 %q / 库里 %q）且快照读不到，不回落旧档: %v",
					t.ID, rt.Key, current, err)
				return nil, err
			}
			log.Printf("[taskprofile] 任务 %s 的档位快照读取失败，沿用本进程最后一次快照: %v", t.ID, err)
			return rt, nil
		}
		return nil, err
	}
	if tp.Key == "" {
		return nil, nil
	}
	if tp.Definition == nil {
		// db.GetTaskProfile 对 Key!="" 已保证 Definition 非空；走到这里说明数据层
		// 契约被破坏，报错而不是构造一个空档位。
		return nil, db.ErrTaskProfileSnapshotMissing
	}
	// 快照信封里的 key 与任务 profile 列的一致性由 db.GetTaskProfile 校验（不一致按
	// 快照缺失处理），这里不再重复。
	rt := taskprofile.RuntimeFromDefinition(tp.Definition)
	// 口径（stance）在档位定义里没有对应字段，RuntimeFromDefinition 不填，只能在这里从
	// DB 的 tasks.stance 补——tp 是 GetTaskProfile 的返回值（DB 真值），绝不读内存里的
	// Task.Stance 副本（换档后内存不刷新，读它会让「换口径要等重启」）。赋值必须在 Store 之前：Store 一
	// 执行这个指针就被 planner/worker 共享，再写就是改写已发布的缓存对象（契约裁定 4）。
	rt.Stance, rt.StanceTail = stanceRuntimeFields(tp.Stance)
	lastProfileRuntime.Store(t.ID, rt)
	return rt, nil
}

// stanceRuntimeFields 把 DB 里的原始口径串翻译成 Runtime 的 (Stance, StanceTail) 两字段。
//
// 纯函数，便于包内单测。口径是放宽项：解析失败只记一行日志、退回 standard，**不返回错误**
// ——绝不因脏数据放宽（与「档位未知必须报错」相反：档位错会走错规则集，口径错只是少放宽）。
func stanceRuntimeFields(raw string) (stance, tail string) {
	st, err := agent.ParseStance(raw)
	if err != nil {
		log.Printf("[stance] 任务执行口径无效，退回标准口径: %v", err)
		st = agent.StanceStandard
	}
	return string(st), agent.StanceTailFor(st)
}

// taskProfileKeyFromDB 只读 tasks.profile 列，不解析快照。用于「快照读不到时能不能用
// 缓存兜底」的一致性核对：缓存里的 Runtime.Key 必须等于库里当前这一档。
func taskProfileKeyFromDB(pg *db.DB, taskID string) (string, error) {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return "", err
	}
	var key string
	if err := pg.QueryRow(`SELECT COALESCE(profile,'') FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&key); err != nil {
		return "", err
	}
	return key, nil
}

// withCachedProfileRuntime 在 ctx 上补/换该任务的档位 Runtime。它是**全包唯一决定
// 「worker/planner 拿哪一档」的地方**，也是换档告知真正送到 planner/worker 的落点。
//
// 读库策略：刻意不读库。execContextFor 持有引擎全局锁 execMu 时才调它，每一轮规划、每次
// worker 领意图都要取执行上下文——在锁内做数据库往返等于给全部任务加一把全局串行锁。
// 换档后的「缓存换成新档」由任务 15 的 applyProfileRuntimeSwitch 在换档时清缓存并重建
// （lastProfileRuntime.Store），这里只按缓存/本次运行 Runtime 决定交付哪一份。
//
// 三级优先级（顺序不能颠倒）：
//
//	① 本 run 那份（runProfiles）与当前档一致 → 用它（它可能带本次运行的告知）；
//	② 手上那份（cur，来自 loop ctx / detached 的 ctx）**就是缓存里这一份**（同一指针）→ 保留；
//	③ 其余一律用缓存里的那份覆盖（换过档、或缓存已被换档钩子重建成新对象）。
//
// ① 必须在 ② 之前：registerTaskRoutines 会把 Run 入参 ctx 上的 Runtime 补挂到 loop ctx
// （server/engine.go），所以 loop ctx 上那份是**不带告知的原始指针**；若先看 ②，「手上那份
// 与当前档一致就保留」，告知就被它顶掉了。
//
// ② 的判据是**指针相等**而不是 Key/Version 相等（安全复核问题 1）：换档钩子
// （applyProfileRuntimeSwitch）会先把缓存 Delete、再按库重建成一个新的 *Runtime。旧指针
// 仍挂在 loop ctx / execCtx 派生链上，它的 Key/Version 可能与新缓存完全相同（同档换执行
// 口径、或两档版本号相同），此时若按 Key/Version 相等就「保留手上那份」，换档等于没发生：
// worker 的规则动作、审批超时、禁用表继续按旧档跑，而范围闸门每次读库已是新口径——同一轮
// worker 上出现两套判据，违反设计 §10.7「规则类立即生效」。指针判等能证明「手上这份就是
// 缓存里发布的同一个对象」，被替换过的一律落到 ③。
func (e *Engine) withCachedProfileRuntime(ctx context.Context, taskID string) context.Context {
	cur := taskprofile.RuntimeFrom(ctx)
	cached, hasCache := lastProfileRuntime.Load(taskID)
	var runRT *taskprofile.Runtime
	hasRun := false
	if e != nil {
		if v, ok := e.runProfiles.Load(taskID); ok {
			runRT = v.(*taskprofile.Runtime)
			hasRun = true
		}
	}
	if hasCache {
		want := cached.(*taskprofile.Runtime)
		// ① 本 run 那份与当前档一致 → 用它（可能带本次运行的告知）。
		if hasRun && runRT.Key == want.Key && runRT.Version == want.Version {
			return taskprofile.WithRuntime(ctx, runRT)
		}
		// ② 手上那份就是缓存发布的同一个对象 → 原样保留（不做无谓的 ctx 再包一层）。
		if cur == want {
			return ctx
		}
		// ③ 换过档 / 缓存已被重建成新对象 → 用缓存里的新档覆盖旧值。
		return taskprofile.WithRuntime(ctx, want)
	}
	if hasRun {
		return taskprofile.WithRuntime(ctx, runRT)
	}
	if cur != nil {
		return ctx
	}
	return ctx
}

// withRunProfileNotice 是**全包唯一** TakeProfileSwitchNotice 调用者：每次真正启动（Engine.Run
// 真起 goroutine / runDetachedIntent）取一次换档告知，以**拷贝**形式存进 runProfiles 并装到 ctx 上。
//
// 缓存对象 lastProfileRuntime 一个字节都不改（裁定 4：*Runtime 是不可变共享对象）：notice 非空时
// 拷贝一份、只改拷贝的 SwitchNotice。notice 为空时不拷贝，runProfiles 里存的就是原指针，
// 既有的「planner/worker/Run 三处 RuntimeFrom 是同一指针」用例不会被打红。
func (e *Engine) withRunProfileNotice(ctx context.Context, t *Task) context.Context {
	pr := taskprofile.RuntimeFrom(ctx)
	if pr == nil || e == nil || t == nil {
		return ctx // 未挂档位的老任务：不取告知
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return ctx
	}
	notice, nerr := e.profileDB().TakeProfileSwitchNotice(id)
	if nerr != nil {
		log.Printf("[taskprofile] task %s 取换档告知失败（不影响本次运行）: %v", t.ID, nerr)
	}
	runRT := pr
	if notice != "" {
		c := *pr
		c.SwitchNotice = notice // 裁定 4：不改写缓存对象，只拷一份
		runRT = &c
	}
	e.runProfiles.Store(t.ID, runRT) // 本次运行的 Runtime（可能带告知）
	return taskprofile.WithRuntime(ctx, runRT)
}

// profileRuntimeContext 是档位 Runtime 的唯一注入入口：已挂就原样返回，装配期值
// 只由一次装载决定，也不让下游某次重读吃掉换档告知。
//
// 读失败返回错误，**绝不「记日志、不装 Runtime、照常返回」**：挂了档位的任务拿不到
// 档位就继续跑，等于让红队任务的禁用表与范围闸门集体失效（安全面 fail-open，设计
// §10.7「这一轮不启动并报错、不回退通用档」）。错误交给调用方拒绝这一轮——主 agent
// 的 HTTP 会话回可读错误、目标拆解中止、planner 轮跳过。未挂档位的老任务返回 ctx, nil。
func profileRuntimeContext(ctx context.Context, pg *db.DB, t *Task) (context.Context, error) {
	if taskprofile.RuntimeFrom(ctx) != nil {
		return ctx, nil
	}
	pr, err := profileRuntimeForTask(pg, t)
	if err != nil {
		if t != nil {
			log.Printf("[taskprofile] task %s 装载档位失败，拒绝本轮回合: %v", t.ID, err)
		}
		return ctx, err
	}
	if pr == nil {
		return ctx, nil
	}
	return taskprofile.WithRuntime(ctx, pr), nil
}

// profileRuntimeForStart 是启动入口（Engine.Run / Engine.runDetachedIntent）的严格版：
// 挂了档位但快照读不到、且本进程里也没有最后一次快照时返回错误，由调用方拒绝启动。
// 判点只对 GetTaskProfile(...).Key != "" 生效——未挂档位的老任务返回 nil, nil，照常启动。
// 快照读不到就拒绝启动的原因：按无档位继续跑会让红队任务失去范围闸门与动作覆盖，且不回退
// 到通用档（契约裁定 4）。
func profileRuntimeForStart(ctx context.Context, pg *db.DB, t *Task) (context.Context, error) {
	if taskprofile.RuntimeFrom(ctx) != nil {
		return ctx, nil
	}
	pr, err := profileRuntimeForTask(pg, t)
	if err != nil {
		return ctx, err
	}
	if pr == nil {
		return ctx, nil
	}
	return taskprofile.WithRuntime(ctx, pr), nil
}

// taskAgentContext carries the same task rules and activity attribution through
// ordinary, interactive and final planning runs. 它同时负责把档位 Runtime 装进 ctx
// （planner / goals / mainagent 三个调用点）；worker 的 ctx 由 Engine.Run 注入的
// 祖先 ctx 派生。
//
// 第二个返回值是档位装载错误：非 nil 表示「这个任务挂了档位，但这一轮拿不到档位」，
// 调用方必须拒绝这一轮（不再继续跑一份没有禁用表/范围闸门的会话）。
func taskAgentContext(ctx context.Context, pg *db.DB, t *Task, role string, emit func(db.Activity)) (context.Context, error) {
	ctx, err := profileRuntimeContext(ctx, pg, t)
	if err != nil {
		return ctx, err
	}
	if t.Guard != nil {
		ctx = agent.WithTaskHooks(ctx, t.Guard.Hooks())
	}
	var attributedEmit func(db.Activity)
	if emit != nil {
		attributedEmit = func(activity db.Activity) {
			if activity.Worker == "" {
				activity.Worker = role
				if role == "goals" {
					activity.Worker = "planner" // Goal decomposition belongs to round zero.
				}
			}
			emit(activity)
		}
	}
	return intercept.WithTaskContext(ctx, t.ID, role, attributedEmit), nil
}

// profileDB 是 nil 安全的 DB 访问器：createGoals 里 s.m 可能是 nil（server/goals_test.go
// 直接 (&Server{}).createGoals(...)），Engine 在测试里也可能没有 Manager（NewEngine(nil)）。
// profileRuntimeForTask(pg==nil) 返回 nil, nil，正是为这些桩准备的。
func (s *Server) profileDB() *db.DB {
	if s.m == nil {
		return nil
	}
	return s.m.pg
}

// profileDB 同 Server 版本。注意不能叫 pg()：server/server_mgmt.go:69 已有
// func (s *Server) pg(w http.ResponseWriter) *db.DB，Go 不支持重载。
func (e *Engine) profileDB() *db.DB {
	if e.m == nil {
		return nil
	}
	return e.m.pg
}
