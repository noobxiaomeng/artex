package db

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// ConcludeToolName 是规划器收束工具的名字。放在 db 是因为要共用它的两处互相引用不了：
// agent（工具表与目录种子）依赖 intercept，intercept 的范围闸门豁免清单也要按它登记。
const ConcludeToolName = "conclude_no_high_impact"

// 收束（规划器判定「范围内已无可行的中高危方向」）的终局写回。未开始的意图停掉、未达成的目标放弃、
// 写一条结论事实挂在任务起点之下——三样在同一个事务里成立：要么全部落库，要么一个都不动。
// 逐条改到一半失败会留下「目标已弃、意图还开着」这类半截状态，任务既收不了尾也续不上。
var (
	// ErrConcludeNoOpenGoal：没有 open 目标可收束（都已 met / abandoned，或本来就没有目标）。
	ErrConcludeNoOpenGoal = errors.New("no open goal to conclude")
	// ErrConcludeNothingTried：任务还没有任何跑过或被停掉的意图。没验证过就不能宣布「没有可行方向」——
	// 上游的 goal_met 正是因为规划器刚开跑就误判整个任务完成，才被改成默认不绑的。
	ErrConcludeNothingTried = errors.New("no intent has run yet")
	// ErrConcludeIntentRunning：还有意图在跑。收束连任务一起结束，在跑的 work 会就此作废，
	// 所以先让它跑完（或由规划器 kill_work 止损）再收束。
	ErrConcludeIntentRunning = errors.New("an intent is running")
)

// Conclusion 是一次收束改动了什么。
type Conclusion struct {
	StoppedIntents int64 // open → stopped 的意图数
	AbandonedGoals int64 // open → abandoned 的目标数
	FactID         int64 // 结论事实（fact / confirmed / priority 5 / planner）
}

// Conclude 停掉本探索全部未开始的意图、放弃全部未达成的目标，并以 payload 写一条结论事实
// （挂在任务起点之下；老探索图没有起点事实时只写事实）。已 met 的目标与已了结的意图不动。
// 三条拒绝都不留痕迹：没有 open 目标（ErrConcludeNoOpenGoal）、还没跑过任何意图
// （ErrConcludeNothingTried）、有意图在跑（ErrConcludeIntentRunning）。
func (s *ExplorationStore) Conclude(payload map[string]any) (Conclusion, error) {
	var out Conclusion
	tx, err := s.db.Begin()
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	// 「跑过」要在停意图之前读：下一步会把 open 改成 stopped，之后就分不清哪些是这次停的。
	var tried bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes
	WHERE exploration_id=$1 AND kind='intent' AND state IN ('done','blocked','exhausted','stopped'))`, s.expID).Scan(&tried); err != nil {
		return out, err
	}

	// 先停意图：这一步连同行锁把「未开始」的意图全部握住。之后还 running 的，只可能是它在这之前
	// 就被领走；而之后也领不到了——open 的一个不剩，并发领取在被握住的行上复查 state='open'
	// 必然落空。所以 running 判定放在两步改动之后才是权威的。
	res, err := tx.Exec(`UPDATE exploration_nodes
	SET state='stopped', blocked_reason=NULL, content_version=content_version+1, completed_at=now()
	WHERE exploration_id=$1 AND kind='intent' AND state='open'`, s.expID)
	if err != nil {
		return out, err
	}
	if out.StoppedIntents, err = res.RowsAffected(); err != nil {
		return out, err
	}
	res, err = tx.Exec(`UPDATE exploration_nodes
	SET state='abandoned', blocked_reason=NULL, content_version=content_version+1
	WHERE exploration_id=$1 AND kind='goal' AND state='open'`, s.expID)
	if err != nil {
		return out, err
	}
	// 「还有 open 目标」以这一步实际改到的行数为准：事务外先查再改，与并发的 prove_goal 抢不到同一条判定。
	if out.AbandonedGoals, err = res.RowsAffected(); err != nil {
		return out, err
	}
	if out.AbandonedGoals == 0 {
		return out, ErrConcludeNoOpenGoal
	}
	if !tried {
		return out, ErrConcludeNothingTried
	}
	var running bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes
	WHERE exploration_id=$1 AND kind='intent' AND state='running')`, s.expID).Scan(&running); err != nil {
		return out, err
	}
	if running {
		return out, ErrConcludeIntentRunning
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return out, err
	}
	raw = jsonbClean(raw)
	if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`, s.expID, KindFact, string(raw), 5, "confirmed", "planner").Scan(&out.FactID); err != nil {
		return out, err
	}
	var origin int64
	err = tx.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1`, s.expID).Scan(&origin)
	if err == nil {
		if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4)
ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, s.expID, origin, RelDerivedFrom, out.FactID); err != nil {
			return out, err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	return out, tx.Commit()
}
