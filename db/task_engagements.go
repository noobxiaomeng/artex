package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Autumn-27/artex/engagement"
)

// 任务的作战状态：人工确认的闸门、采纳的演进、最近一次推导结果。
// 阶段进度本身由数据现算（engagement.Mode.Derive），这里只存「人说过的话」和快照；
// 模式 key 在 tasks.engagement_mode。所有写入都是「锁住这一行 → 读 → 改 → 写回」。

// EvolutionRecord 是一次被采纳的演进。
type EvolutionRecord struct {
	ID      string    `json:"id"`
	At      time.Time `json:"at"`
	ToStage string    `json:"to_stage,omitempty"` // 这次演进把当前阶段定成了什么；空 = 没改
	ToMode  string    `json:"to_mode,omitempty"`  // 演进建议转入的模式；只记录，不改任务
}

type TaskEngagement struct {
	TaskID        int64               `json:"-"`
	ManualGates   map[string]bool     `json:"manual_gates"`
	Evolutions    []EvolutionRecord   `json:"evolutions"`
	StageOverride string              `json:"stage_override,omitempty"`
	Snapshot      engagement.Progress `json:"snapshot"`
	UpdatedAt     time.Time           `json:"updated_at"`
}

const engagementCols = `manual_gates,evolutions,COALESCE(stage_override,''),snapshot,updated_at`

func emptyTaskEngagement(taskID int64) TaskEngagement {
	return TaskEngagement{TaskID: taskID, ManualGates: map[string]bool{}, Evolutions: []EvolutionRecord{}}
}

// scan 把一行读进状态。
func (s *TaskEngagement) scan(sc interface{ Scan(...any) error }) error {
	var gates, evolutions, snapshot []byte
	if err := sc.Scan(&gates, &evolutions, &s.StageOverride, &snapshot, &s.UpdatedAt); err != nil {
		return err
	}
	if err := json.Unmarshal(gates, &s.ManualGates); err != nil {
		return err
	}
	if err := json.Unmarshal(evolutions, &s.Evolutions); err != nil {
		return err
	}
	if len(snapshot) > 0 && string(snapshot) != "{}" {
		if err := json.Unmarshal(snapshot, &s.Snapshot); err != nil {
			return err
		}
	}
	if s.ManualGates == nil {
		s.ManualGates = map[string]bool{}
	}
	if s.Evolutions == nil {
		s.Evolutions = []EvolutionRecord{}
	}
	return nil
}

// GetTaskEngagement 读一个任务的作战状态；没有记录时返回零值（不是错误）。
func (d *DB) GetTaskEngagement(ctx context.Context, taskID int64) (TaskEngagement, error) {
	state := emptyTaskEngagement(taskID)
	err := state.scan(d.QueryRowContext(ctx, `SELECT `+engagementCols+` FROM task_engagements WHERE task_id=$1`, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return emptyTaskEngagement(taskID), nil
	}
	return state, err
}

// SetEngagementGate 记下人对一个闸门的确认或取消；decided 为 nil 表示撤回这条人工记录，回到按数据判定。
func (d *DB) SetEngagementGate(ctx context.Context, taskID int64, gateID string, decided *bool) error {
	return d.updateTaskEngagement(ctx, taskID, func(_ *sql.Tx, state *TaskEngagement) error {
		if decided == nil {
			delete(state.ManualGates, gateID)
		} else {
			state.ManualGates[gateID] = *decided
		}
		return nil
	})
}

// ClearEngagementGates 清掉全部人工确认，回到纯按数据判定。
func (d *DB) ClearEngagementGates(ctx context.Context, taskID int64) error {
	return d.updateTaskEngagement(ctx, taskID, func(_ *sql.Tx, state *TaskEngagement) error {
		state.ManualGates = map[string]bool{}
		return nil
	})
}

// AddEngagementEvolution 记一次采纳的演进；记录里的 ToStage 非空时把当前阶段定成它。
// 同一条演进重复采纳只覆盖原来的记录，不重复追加。
func (d *DB) AddEngagementEvolution(ctx context.Context, taskID int64, record EvolutionRecord) error {
	return d.updateTaskEngagement(ctx, taskID, func(_ *sql.Tx, state *TaskEngagement) error {
		if record.ToStage != "" {
			state.StageOverride = record.ToStage
		}
		for i, existing := range state.Evolutions {
			if existing.ID == record.ID {
				state.Evolutions[i] = record
				return nil
			}
		}
		state.Evolutions = append(state.Evolutions, record)
		return nil
	})
}

// SaveEngagementSnapshot 存最近一次推导结果，并把当前阶段写到 tasks.engagement_stage（任务列表的徽章用）。
func (d *DB) SaveEngagementSnapshot(ctx context.Context, taskID int64, progress engagement.Progress) error {
	return d.updateTaskEngagement(ctx, taskID, func(tx *sql.Tx, state *TaskEngagement) error {
		state.Snapshot = progress
		_, err := tx.ExecContext(ctx, `UPDATE tasks SET engagement_stage=$2 WHERE id=$1`, taskID, progress.CurrentStage)
		return err
	})
}

// updateTaskEngagement 在一个事务里锁住这一行、改、写回。change 拿到事务，可以顺带改别的表。
func (d *DB) updateTaskEngagement(ctx context.Context, taskID int64, change func(*sql.Tx, *TaskEngagement) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// 没有行就先建一行（老任务、刚建的任务）。
	if _, err := tx.ExecContext(ctx, `INSERT INTO task_engagements(task_id) VALUES($1) ON CONFLICT(task_id) DO NOTHING`, taskID); err != nil {
		return err
	}
	state := emptyTaskEngagement(taskID)
	if err := state.scan(tx.QueryRowContext(ctx, `SELECT `+engagementCols+` FROM task_engagements WHERE task_id=$1 FOR UPDATE`, taskID)); err != nil {
		return err
	}
	if err := change(tx, &state); err != nil {
		return err
	}
	gates, err := json.Marshal(state.ManualGates)
	if err != nil {
		return err
	}
	evolutions, err := json.Marshal(state.Evolutions)
	if err != nil {
		return err
	}
	snapshot, err := json.Marshal(state.Snapshot)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE task_engagements SET manual_gates=$2::jsonb,evolutions=$3::jsonb,stage_override=$4,snapshot=$5::jsonb,updated_at=now() WHERE task_id=$1`,
		taskID, string(gates), string(evolutions), state.StageOverride, string(snapshot)); err != nil {
		return err
	}
	return tx.Commit()
}

// LoadEngagementSignals 汇出推导作战进度所要的数据：资产、事实、发现、意图、目标的计数，
// 「SRC分诊完成」这条事实在不在。任务是不是终态由调用方填（它手里有任务状态）。
func (d *DB) LoadEngagementSignals(ctx context.Context, taskID, explorationID int64) (engagement.Signals, error) {
	var sig engagement.Signals
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM assets WHERE $1 = ANY(task_ids)`, taskID).Scan(&sig.Assets); err != nil {
		return sig, err
	}
	if err := d.QueryRowContext(ctx, `SELECT count(*),
		count(*) FILTER (WHERE status IN ('confirmed','resolved','fixed')),
		count(*) FILTER (WHERE COALESCE(evidence,'') <> ''),
		count(*) FILTER (WHERE COALESCE(report,'') <> '')
		FROM findings WHERE task_id=$1`, taskID).
		Scan(&sig.Findings, &sig.Confirmed, &sig.Evidenced, &sig.Reported); err != nil {
		return sig, err
	}
	if err := d.QueryRowContext(ctx, `SELECT
		count(*) FILTER (WHERE kind='intent'),
		count(*) FILTER (WHERE kind='intent' AND state='done'),
		-- 每个任务一建出来就有一条起源事实（任务描述本身），不算产出。
		count(*) FILTER (WHERE kind='fact' AND COALESCE(state,'') <> 'origin'),
		count(*) FILTER (WHERE kind='goal' AND state='met'),
		count(*) FILTER (WHERE kind='goal')
		FROM exploration_nodes WHERE exploration_id=$1`, explorationID).
		Scan(&sig.Intents, &sig.IntentDone, &sig.Facts, &sig.GoalsMet, &sig.GoalsTotal); err != nil {
		return sig, err
	}
	if explorationID > 0 {
		// 起源事实的 summary 就是任务描述。绑了作战模式时描述末尾拼着作战简报，简报里有「SRC分诊完成」
		// 这几个字：它是起点不是产出，不算，否则 SRC 任务一建出来「有效 URL 已完成分类」就按数据通过了。
		// 标记与简报共用一个常量：改字只改那一处，有用例钉住两头一致。
		if err := d.QueryRowContext(ctx, `SELECT EXISTS(
			SELECT 1 FROM exploration_nodes
			WHERE exploration_id=$1 AND kind='fact' AND COALESCE(state,'') <> 'origin'
				AND COALESCE(payload->>'summary','') LIKE '%' || $2 || '%'
		)`, explorationID, engagement.SRCTriageDoneMarker).Scan(&sig.SRCTriageDone); err != nil {
			return sig, err
		}
	}
	return sig, nil
}
