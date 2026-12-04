package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/taskprofile"
)

// 范围闸门的 server 侧装配：一个把 db.AssetStore 适配成 guard.ScopeSource 的 adapter，
// 以及每次工具调用重读当前档位策略的回调 scopePolicyFor。

// assetScopeSource 是独立 adapter（**不嵌入 *db.AssetStore**）：AssetStore.ListTaskScope
// 返回 []db.TaskScope，不满足 guard.ScopeSource，嵌入后同名方法会提升出歧义/编译错，
// 所以必须自带方法。
type assetScopeSource struct {
	assets *pgdb.AssetStore
}

// ListTaskScope 用 ListTaskScopeWithSources 取「本任务 + 直接来源任务」的范围行，再经
// intercept.ScopeRowsFromTaskScope 转形并过滤（source=="pending" 与三者皆空的 company 行）。
// 用 WithSources 而不是 ListTaskScope：派生/来源任务的条目要一起算（与覆盖度、可见性同口径）。
func (a assetScopeSource) ListTaskScope(taskID int64) ([]intercept.ScopeRow, error) {
	rows, err := a.assets.ListTaskScopeWithSources(taskID)
	if err != nil {
		return nil, err
	}
	return intercept.ScopeRowsFromTaskScope(rows), nil
}

// scopeSource 返回本 Manager 的范围源；m.assets==nil → nil（不加闸门）。手搓
// &Manager{pg:…, interceptor:…} 的测试走这条；m.assets 只在 NewManager 里赋值。
func (m *Manager) scopeSource() guard.ScopeSource {
	if m.assets == nil {
		return nil
	}
	return assetScopeSource{m.assets}
}

// scopePolicyFor 每次工具调用都重读一次当前快照（裁定 2：范围动作属「规则类立即生效」，
// 真值来源是 DB）。GetTaskProfile 对老任务返回 Key==""（不报错），对挂了档位但快照坏的
// 行返回 ErrTaskProfileSnapshotMissing（db/task_profile.go:32）。
//
// 判据一律用 GetTaskProfile 的档位 key（R6）：**只有 key=="" 才算老任务、才放行**。
// 已挂档位而策略取不到（读库失败、数据层给不出定义）一律返回错误，由闸门 fail-closed
// 拒绝——绝不因「读不到」而静默按无范围继续跑，也不回退到「别的档」。
//
// 关于 ctx 上的 Runtime 兜底（设计 §10.7「用本任务内存里最后一次的快照」）：只在**同档**时
// 成立。换到更严的档（general→redteam）之后快照坏掉、缓存被打回旧档时，拿 ctx 上那份旧
// general Runtime 兜底等于把 out_of_scope_action 从 ask 放宽成 record、load_failure 从 deny
// 放宽成 allow（安全复核问题 3）。所以兜底前必须核对 ctx Runtime 的 Key 与库里 profile 列
// 一致；不一致就返回错误。key 列本身读不到时同样拒绝。
//
// 成本：每条工具调用两次查询（GetTaskProfile + ListTaskScopeWithSources）。本任务**不做
// 缓存**（R5 已定：多两条查询、不缓存，以保证换档立即生效）。要缓存只能按
// (taskID, profile_snapshot digest) 键，超出本轮范围。
func scopePolicyFor(pg *pgdb.DB, taskID int64) func(context.Context) (*guard.ScopePolicy, error) {
	return func(ctx context.Context) (*guard.ScopePolicy, error) {
		if pg == nil {
			return nil, nil // 单测桩：无库可读，闸门按 nil,nil 放行
		}
		tp, err := pg.GetTaskProfile(taskID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				// 任务行已不存在（归档先 StopTask 再写 deleted_at=now()，之后的调用都是收尾期
				// 的零星调用）。ctx 上有 Runtime 说明这个任务挂过档位：行不在也是「取不到策略」，
				// 照样报错（R6 补充）；没有 Runtime 的是没挂过档位的老任务，维持 nil,nil，行为不变。
				if taskprofile.RuntimeFrom(ctx) == nil {
					return nil, nil
				}
				return nil, err
			}
			// 读库失败：只能退回 ctx 里那份。但必须核对它与库里当前档位一致——
			// 换到更严的档之后旧 Runtime 还在 ctx 上时，用它就是放宽。
			return scopePolicyFromStaleRuntime(pg, taskID, ctx, err)
		}
		if tp == nil || tp.Key == "" {
			return nil, nil // 判据是 key=="": 老任务 → 放行
		}
		// 已挂档位（key!=""）：往下任何一条取不到定义都必须报错，不许返回 nil,nil。
		if tp.Definition == nil {
			if pr := taskprofile.RuntimeFrom(ctx); pr != nil && pr.Key == tp.Key {
				return guard.ScopePolicyFromRuntime(pr), nil
			}
			return nil, fmt.Errorf("档位 %q 的快照没有可用定义", tp.Key)
		}
		return guard.ScopePolicyFromDefinition(tp.Definition), nil // 快照，不读 yaml
	}
}

// scopePolicyFromStaleRuntime 处理「GetTaskProfile 报错、ctx 上有 Runtime」的兜底：
// 只有 ctx Runtime 的 Key 等于库里 profile 列（同一档位）才允许用它，其余一律把原错误
// 透给闸门（fail-closed）。读 profile 列本身失败也拒绝。
func scopePolicyFromStaleRuntime(pg *pgdb.DB, taskID int64, ctx context.Context, readErr error) (*guard.ScopePolicy, error) {
	pr := taskprofile.RuntimeFrom(ctx)
	if pr == nil {
		return nil, readErr
	}
	var current string
	if err := pg.QueryRow(`SELECT COALESCE(profile,'') FROM tasks WHERE id=$1 AND deleted_at IS NULL`,
		taskID).Scan(&current); err != nil {
		return nil, readErr // 连库里的档位名都读不到：不能用任何旧值兜底
	}
	if current == "" {
		// 库里已退化回「未挂档位」，ctx 上还挂着 Runtime：既不能放宽成空策略（那是另一个档），
		// 也不能按旧 Runtime 判。报错交给闸门拒绝。
		return nil, readErr
	}
	if pr.Key != current {
		return nil, readErr // 换过档：旧 Runtime 可能是更宽的档，不许兜底
	}
	return guard.ScopePolicyFromRuntime(pr), nil
}

// scopePolicyForContext 是给「一个 Guard 服务多个任务」的通道用的策略回调（任务级会话的
// chatGuard）：每次调用从 ctx 取任务号。ctx 上没有任务号（不挂任务的会话）返回 nil,nil，
// 有任务号时与 scopePolicyFor(pg, taskID) 完全一致——按该任务库里的当前档位判。
func scopePolicyForContext(pg *pgdb.DB) func(context.Context) (*guard.ScopePolicy, error) {
	return func(ctx context.Context) (*guard.ScopePolicy, error) {
		taskID := intercept.TaskIDFromContext(ctx)
		if taskID == 0 {
			return nil, nil
		}
		return scopePolicyFor(pg, taskID)(ctx)
	}
}
