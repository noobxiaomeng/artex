package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/taskprofile"
)

// 本文件是任务启动的统一判定（任务 13）：初始范围冻结 + 红队空初始范围不启动。
//
// 分工（与第一段的 Engine.Run 严格判点互补，互不替代）：
//   - Engine.Run / runDetachedIntent 已经负责「挂了档位但快照读不到 → 拒绝启动 + park」。
//     本文件**不重复实现**该判点，但在读取档位失败时**不能静默放行**：见下面第 3、4 条。
//   - 本文件负责「初始范围冻结」（仅 startTaskEngine 传 freeze=true）与「红队空初始范围不启动」。
//
// 拦点共用 Engine.parkProfileStartBlocked（server/engine.go），不新建 park 函数。

// ErrTaskScopeUnreadable 表示范围行/冻结读写失败。
var ErrTaskScopeUnreadable = errors.New("task scope unreadable")

// ErrTaskScopeRequired 表示档位要求初始范围但任务尚无任何初始范围。
var ErrTaskScopeRequired = errors.New("task scope required")

// profileStartSnapshot 是 bootstrap 路径（第 0 轮目标拆解之前）的严格快照判点。
//
// 为什么必须单独有这一条：「快照读不到 → 不启动」在 Engine.Run / runDetachedIntent 里已经
// 有判点，但 bootstrap 的 startTaskEngine 先跑第 0 轮拆解、再调 startPrecheck、最后才 Run。
// 拆解这一轮会发一次 LLM 并写 goal / task_scope（按无档位或缓存档位装配），拒绝晚一步就等于
// 已经产出了按非目标档判定的结果（server/goals.go 的注释明写不许这样）。
//
// 与 profileRuntimeForTask 的区别只有一个：**不走同档缓存回落**。缓存回落是给「已经在跑、
// 手上就有那次快照」的任务用的（设计 §10.7 允许它继续）；首次启动还没有任何一次运行，
// 拿进程里残留的同档 Runtime 继续拆解不成立。
//
// 未挂档位的老任务（profile 列为空）返回 nil，照常启动。
func (s *Server) profileStartSnapshot(t *Task) error {
	if s == nil || s.m == nil || s.profileDB() == nil || t == nil {
		return nil
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: 任务 ID 非法: %v", ErrTaskScopeUnreadable, err)
	}
	if _, err := s.profileDB().GetTaskProfile(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil // 行已不在：Run 侧另有处理，这里不制造新语义
		}
		return err
	}
	return nil
}

// startPrecheck 在任务启动前判定「初始范围」：
//
//  1. s.m / profileDB 为 nil（离屏构造的 Server 桩）→ nil。
//  2. 任务 ID 非法 → 包 ErrTaskScopeUnreadable 返回。
//  3. profileRuntimeForTask 报错（挂了档位却读不到快照）→ **原样返回该错误**，由调用方
//     park 成 paused_by_profile_gate。绝不 return nil：bootstrap 路径（startTaskEngine）
//     在 Engine.Run 的严格判点之前就会调本函数，静默放行等于让「红队空初始范围不启动」
//     这一条整段失效，第 0 轮拆解会照常发一次 LLM 并写 goal（安全复核问题 2）。
//     未挂档位的老任务（pr == nil, err == nil）→ nil，走通用档原路径。
//  4. 档位定义为 nil（老任务）→ nil。
//  5. 冻结：freeze=true → FreezeTaskScope（已冻结返回 false 属正常）；freeze=false → 先看
//     scope_frozen_at。未冻结且还没有目标（这一轮还没跑过 goals）：不冻结也不拦，留给下一次
//     startTaskEngine 补冻结（R7）。未冻结但已经有目标（第 0 轮之后、冻结之前被中断）：
//     恢复路径上补冻结，再照常判定——否则红队档任务会在没有任何初始边界的情况下跑起来。
//  6. ListEffectiveInitialScope → StartBlocked 判定。
//
// 被拦时返回 Wrap(ErrTaskScopeRequired)，由调用方调 s.engine.parkProfileStartBlocked(t, err)。
func (s *Server) startPrecheck(ctx context.Context, t *Task, freeze bool) error {
	if s.m == nil || s.profileDB() == nil || t == nil {
		return nil
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: 任务 ID 非法: %v", ErrTaskScopeUnreadable, err)
	}
	pr, err := profileRuntimeForTask(s.profileDB(), t)
	if err != nil {
		// 挂了档位却读不到快照：本函数必须与 Engine.Run 同口径拒绝，不许静默放行。
		// 返回的错误保留 ErrTaskProfileSnapshotMissing（调用方 park 时写进活动/暂停原因）。
		log.Printf("[precheck] task %s 读档位失败，拒绝启动: %v", t.ID, err)
		return err
	}
	if pr == nil {
		// 未挂档位的老任务：没有范围要求可判，走通用档原路径。
		return nil
	}
	def, err := s.m.PG().Assets().TaskProfileDefinition(id)
	if err != nil {
		// 挂档位而定义取不到（快照损坏）：与上面同口径拒绝启动，不许当作「无范围要求」放行。
		log.Printf("[precheck] task %s 读档位定义失败，拒绝启动: %v", t.ID, err)
		return err
	}
	if def == nil {
		return nil
	}

	// 冻结：freeze=true → FreezeTaskScope（已冻结返回 false 属正常）；freeze=false → 先看
	// scope_frozen_at，只对已冻结任务复判。未冻结且还没有目标（这一轮还没跑过 goals）→
	// 不冻结也不拦，留给下一次 startTaskEngine 补冻结（R7）。
	//
	// 未冻结但已经有目标：第 0 轮拆解写完目标之后、冻结之前进程退出过（换 exe 重启撞上、
	// 崩溃）。bootstrap 不会再为这个任务跑一遍，这一步只能在这里补上。以前这里因为
	// 「未冻结」直接放行，红队档任务就这样没有任何初始边界地跑起来。
	freezeNow := freeze
	if !freeze {
		frozen, err := s.scopeFrozen(id)
		switch {
		case err != nil && def.Scope.LoadFailureAction != "allow":
			return fmt.Errorf("%w: 读任务 %s 冻结时间失败: %v", ErrTaskScopeUnreadable, t.ID, err)
		case err != nil:
			log.Printf("[precheck] task %s 读 scope_frozen_at 失败（load_failure_action=allow，继续）: %v", t.ID, err)
		default:
			hasGoals, err := taskHasGoals(t)
			switch {
			case err != nil && def.Scope.LoadFailureAction != "allow":
				return fmt.Errorf("%w: 读任务 %s 的目标失败: %v", ErrTaskScopeUnreadable, t.ID, err)
			case err != nil:
				log.Printf("[precheck] task %s 读目标失败（load_failure_action=allow，继续）: %v", t.ID, err)
			case !frozen && !hasGoals:
				return nil
			case !frozen:
				log.Printf("[precheck] task %s 已有目标但范围未冻结（第 0 轮之后被中断），恢复时补冻结", t.ID)
				freezeNow = true
			}
		}
	}

	if freezeNow {
		if _, err := s.m.PG().FreezeTaskScope(id); err != nil {
			if def.Scope.LoadFailureAction != "allow" {
				return fmt.Errorf("%w: 冻结任务 %s 范围失败: %v", ErrTaskScopeUnreadable, t.ID, err)
			}
			log.Printf("[precheck] task %s 冻结范围失败（load_failure_action=allow，继续）: %v", t.ID, err)
		}
	}

	rows, err := s.m.PG().ListEffectiveInitialScope(id)
	if err != nil {
		if def.Scope.LoadFailureAction == "allow" {
			// 允许时按空集继续：冻结不回滚（scope_frozen_at 一旦写上就是授权边界）。
			log.Printf("[precheck] task %s 读初始范围失败（load_failure_action=allow，按空集继续）: %v", t.ID, err)
			rows = nil
		} else {
			return fmt.Errorf("%w: 读任务 %s 初始范围失败: %v", ErrTaskScopeUnreadable, t.ID, err)
		}
	}

	if taskprofile.StartBlocked(def, judgeableInitialScopeRows(rows)) {
		return fmt.Errorf("%w: 本任务还没有登记范围，请在任务页登记后启动", ErrTaskScopeRequired)
	}
	return nil
}

// scopeFrozen 报告任务的初始范围是否已经冻结（scope_frozen_at 非空）。
func (s *Server) scopeFrozen(id int64) (bool, error) {
	var frozenAtNull bool
	err := s.m.PG().QueryRow(`SELECT scope_frozen_at IS NULL FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&frozenAtNull)
	return err == nil && !frozenAtNull, err
}

// taskHasGoals 报告任务图里是否已经有目标节点。有目标说明第 0 轮目标拆解至少写下过
// 东西（与 resumeAdmissionMode 判 bootstrap / resume 用的是同一个判据）。
func taskHasGoals(t *Task) (bool, error) {
	if t == nil || t.Store == nil {
		return false, nil
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 1)
	if err != nil {
		return false, err
	}
	return len(goals) > 0, nil
}

// judgeableInitialScopeRows 把 db.TaskScope 行投影成 taskprofile 的可判定字段并计条数。
//
// 为什么不直接 len(rows)（安全复核问题 3）：company / icp / keyword 行都能让行数变成 1，
// 但执行侧对它们没有判定能力（company 行被丢、icp 永不命中、keyword 只放宽），matcher 落到
// ScopeUnknown 而 guard 对 Unknown 一律放行——一条 company 行就能让红队任务绕过空范围闸门。
// 口径与 intercept.ScopeMatcher.hasJudgeableRows 一致：只有 root_domain/subdomain/ip/cidr
// 且带相应字段、且不是待授权的 pending 行，才算「有初始范围」。
func judgeableInitialScopeRows(rows []db.TaskScope) int {
	projected := make([]taskprofile.JudgeableScopeRow, 0, len(rows))
	for _, r := range rows {
		projected = append(projected, taskprofile.JudgeableScopeRow{
			Kind:      r.Kind,
			Domain:    r.Domain,
			Net:       r.Net,
			Value:     r.Value,
			CompanyID: r.CompanyID,
			Source:    r.Source,
		})
	}
	return taskprofile.CountJudgeableInitialScopeRows(projected)
}

// startGate 是所有非 bootstrap 引擎入口（startAdmittedTask resume / restoreTaskRuntimes /
// setActive）的统一闸：只判定、不写生命周期字段，freeze=false。唯一的例外是「已经有目标
// 但范围未冻结」的任务（第 0 轮之后被中断）：这条路上补一次冻结，见 startPrecheck 第 5 条。
func (s *Server) startGate(ctx context.Context, t *Task) error {
	return s.startPrecheck(ctx, t, false)
}

// runEngine 先过 startGate，再调引擎。被拦时落持久暂停（复用 Engine.parkProfileStartBlocked）
// 并返回错误；放行则调引擎并返回 nil。
func (s *Server) runEngine(ctx context.Context, t *Task) error {
	if err := s.startGate(ctx, t); err != nil {
		if s.engine != nil {
			s.engine.parkProfileStartBlocked(t, err)
		}
		return err
	}
	s.engineRunFor(t)(ctx, t)
	return nil
}

// engineRunFor 返回真正调引擎的函数：优先注入桩 s.engineRun；否则用 s.engine.Run，
// s.engine 为 nil 时回退 NewEngine(s.m)（NewEngine(nil) 合法，离屏 Server 桩据此不 panic）。
func (s *Server) engineRunFor(t *Task) func(context.Context, *Task) {
	if s.engineRun != nil {
		return s.engineRun
	}
	e := s.engine
	if e == nil {
		e = NewEngine(s.m)
	}
	return e.Run
}
