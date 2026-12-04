package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// 终态反思：意图到终态时由引擎写下的一条教训，不调模型、内容全部来自数据。
// 它落在意图节点自己的 payload 里（键 reflection），不另建表——归档快照、恢复、
// 冷区折叠、节点详情都随之自动带上。只在终态时有意义：重开重跑后再结束会覆盖同一个键。

// ReflectionPayloadKey is the payload key an intent's terminal reflection lives under.
const ReflectionPayloadKey = "reflection"

// ErrIntentNotTerminal is returned when a reflection is written for an intent that
// is not done/blocked/exhausted/stopped; nothing is written in that case.
var ErrIntentNotTerminal = errors.New("intent is not in a terminal state")

// WriteBackCounts is how many nodes one run wrote back into the graph, by kind.
type WriteBackCounts struct {
	Intelligence int `json:"intelligence"`
	Facts        int `json:"facts"`
	Assets       int `json:"assets"`
	Findings     int `json:"findings"`
}

// Total is every node persisted, regardless of kind.
func (w WriteBackCounts) Total() int {
	return w.Intelligence + w.Facts + w.Assets + w.Findings
}

// IntentReflection is the deterministic lesson recorded when an intent reaches a
// terminal state. Written by the engine (no LLM) and read by the planner and the
// worker so a failed or zero-yield direction is not repeated blindly.
type IntentReflection struct {
	Dimension  string          `json:"dimension"`         // 固定维度之一或 other
	State      string          `json:"state"`             // 写入时库里的终态
	Reason     string          `json:"reason,omitempty"`  // 为什么停了（短码）
	Wrote      WriteBackCounts `json:"wrote"`             // 本次运行写回的节点数
	ToolCalls  int             `json:"tool_calls"`        // 这条意图累计的工具调用数
	ToolErrors int             `json:"tool_errors"`       // 其中出错的
	Yield      int             `json:"yield"`             // 累计产出（yields 边数）
	Anchors    []int64         `json:"anchors,omitempty"` // 锚定的资产
	Lesson     string          `json:"lesson"`            // 代码拼的一句教训
	RecordedAt time.Time       `json:"recorded_at"`       // 写入时间
}

// IntentIsTerminal reports whether an intent state is one the reflection is written in.
func IntentIsTerminal(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	}
	return false
}

// SetIntentReflection merges a reflection into the intent's payload. The intent
// must be an intent of this exploration and currently in a terminal state; the
// stored state is taken from the row (never from the caller), the timestamp is
// stamped here, every other payload key is kept byte-for-byte as decoded, and
// content_version is deliberately not bumped — a lesson changes neither the
// summary nor the state, so it must not warm a cold node up.
func (s *ExplorationStore) SetIntentReflection(ctx context.Context, nodeID int64, r IntentReflection) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var kind, state string
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT kind, state, payload FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 FOR UPDATE`, nodeID, s.expID).Scan(&kind, &state, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("intent %d not found in exploration %d", nodeID, s.expID)
	}
	if err != nil {
		return err
	}
	if kind != KindIntent {
		return fmt.Errorf("node %d is a %s, not an intent", nodeID, kind)
	}
	if !IntentIsTerminal(state) {
		return fmt.Errorf("%w: intent %d is %s", ErrIntentNotTerminal, nodeID, state)
	}
	payload := map[string]json.RawMessage{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &payload); err != nil {
			return fmt.Errorf("intent %d payload: %w", nodeID, err)
		}
	}
	if len(r.Anchors) == 0 {
		if r.Anchors, err = intentAnchors(ctx, tx, nodeID); err != nil {
			return err
		}
	}
	r.State = state
	r.RecordedAt = time.Now()
	encoded, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("intent %d reflection: %w", nodeID, err)
	}
	payload[ReflectionPayloadKey] = encoded
	merged, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("intent %d payload: %w", nodeID, err)
	}
	res, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=$3
WHERE id=$1 AND exploration_id=$2 AND kind='intent'`, nodeID, s.expID, string(merged))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("%w: intent %d", ErrIntentStateConflict, nodeID)
	}
	return tx.Commit()
}

func intentAnchors(ctx context.Context, tx *sql.Tx, nodeID int64) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, `SELECT asset_id FROM exploration_anchors WHERE node_id=$1 ORDER BY asset_id`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ReflectionOf decodes the reflection stored on a node; ok is false when the
// node carries none or is not in a terminal state (a stale lesson from an
// earlier run is not a lesson about the current state).
func ReflectionOf(n *Node) (r IntentReflection, ok bool) {
	if n == nil || n.Kind != KindIntent || !IntentIsTerminal(n.State) {
		return r, false
	}
	var payload struct {
		Reflection json.RawMessage `json:"reflection"`
	}
	if json.Unmarshal(n.Payload, &payload) != nil || len(payload.Reflection) == 0 {
		return r, false
	}
	if json.Unmarshal(payload.Reflection, &r) != nil {
		return r, false
	}
	return r, r.Lesson != ""
}
