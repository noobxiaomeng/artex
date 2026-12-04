package db

import (
	"encoding/json"
	"strings"
)

// 覆盖率矩阵（asset × dimension）的取数。矩阵本身在 agent 包里读的时候现算、不落库；
// 这里只负责把三个数据源取齐：范围内的资产、意图、漏洞。都是只读视图，不复制任何行。

// CoverageScopeAsset 是范围内的一个资产（覆盖率的分母）；Tested = 至少被一个事实节点锚定。
type CoverageScopeAsset struct {
	ID     int64  `json:"id"`
	Type   string `json:"type"`
	Label  string `json:"label"`
	Tested bool   `json:"tested"`
}

// CoverageIntentRecord 是矩阵要用的一个意图：当前状态、payload、锚定的资产、yields 边数。
type CoverageIntentRecord struct {
	ID       int64           `json:"id"`
	State    string          `json:"state"`
	Payload  json.RawMessage `json:"payload"`
	AssetIDs []int64         `json:"asset_ids"`
	Yields   int             `json:"yields"`
}

// CoverageFindingRecord 是一条带受影响资产的漏洞。
type CoverageFindingRecord struct {
	ID        int64   `json:"id"`
	Severity  string  `json:"severity"`
	Vulnclass string  `json:"vulnclass"`
	Name      string  `json:"name"`
	Summary   string  `json:"summary"`
	AssetIDs  []int64 `json:"asset_ids"`
}

// ScopeAssetsWithSources lists every asset in the current task's coverage
// denominator (its declared scope, its own assets and anything anchored by its
// context — the same `target` the coverage percentage is computed over), each
// with the fact-anchored `tested` mark. The coverage_enabled switch is the
// caller's business: this only reads.
func (s *AssetStore) ScopeAssetsWithSources(taskID int64) ([]CoverageScopeAsset, error) {
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT target.id, target.type, target.label,
       (target.id IN (SELECT asset_id FROM tested)) AS tested
FROM target
ORDER BY target.type, target.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CoverageScopeAsset{}
	for rows.Next() {
		var a CoverageScopeAsset
		if err := rows.Scan(&a.ID, &a.Type, &a.Label, &a.Tested); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CoverageIntentsForTask returns the non-deleted intents of the current task and
// its direct source tasks with their asset anchors and yields-edge count.
func (s *ExplorationStore) CoverageIntentsForTask(taskID int64) ([]CoverageIntentRecord, error) {
	rows, err := s.db.Query(`WITH `+directTaskContextCTE+`
SELECT n.id, n.state, n.payload FROM exploration_nodes n
JOIN context_tasks ctx ON ctx.exploration_id=n.exploration_id
WHERE n.kind='intent' AND n.state <> 'deleted'
ORDER BY n.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CoverageIntentRecord{}
	byID := map[int64]*CoverageIntentRecord{}
	for rows.Next() {
		var r CoverageIntentRecord
		if err := rows.Scan(&r.ID, &r.State, &r.Payload); err != nil {
			return nil, err
		}
		r.AssetIDs = []int64{}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		byID[out[i].ID] = &out[i]
	}
	if err := s.attachAnchorsAndYields(taskID, byID); err != nil {
		return nil, err
	}
	return out, nil
}

// attachAnchorsAndYields fills each record's anchored assets and the number of
// fact/finding nodes it yielded. Both are small grouped reads over the same task context.
func (s *ExplorationStore) attachAnchorsAndYields(taskID int64, byID map[int64]*CoverageIntentRecord) error {
	rows, err := s.db.Query(`WITH `+directTaskContextCTE+`
SELECT ea.node_id, ea.asset_id FROM exploration_anchors ea
JOIN exploration_nodes n ON n.id=ea.node_id
JOIN context_tasks ctx ON ctx.exploration_id=n.exploration_id
WHERE n.kind='intent' AND n.state <> 'deleted'
ORDER BY ea.node_id, ea.asset_id`, taskID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var nodeID, assetID int64
		if err := rows.Scan(&nodeID, &assetID); err != nil {
			rows.Close()
			return err
		}
		if r := byID[nodeID]; r != nil {
			r.AssetIDs = append(r.AssetIDs, assetID)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	yields, err := s.db.Query(`WITH `+directTaskContextCTE+`
SELECT e.src_id, count(*) FROM exploration_edges e
JOIN context_tasks ctx ON ctx.exploration_id=e.exploration_id
WHERE e.rel='yields'
GROUP BY e.src_id`, taskID)
	if err != nil {
		return err
	}
	defer yields.Close()
	for yields.Next() {
		var nodeID int64
		var n int
		if err := yields.Scan(&nodeID, &n); err != nil {
			return err
		}
		if r := byID[nodeID]; r != nil {
			r.Yields = n
		}
	}
	return yields.Err()
}

// CoverageFindingsForTask returns the task's findings with their affected asset
// ids. asset_ids is JSONB; a value that is not an array of numbers reads as "no anchors".
func (s *ExplorationStore) CoverageFindingsForTask(taskID int64) ([]CoverageFindingRecord, error) {
	rows, err := s.db.Query(`SELECT id, COALESCE(severity,''), COALESCE(vulnclass,''),
       COALESCE(name,''), COALESCE(summary,''), asset_ids::text
FROM findings WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CoverageFindingRecord{}
	for rows.Next() {
		var r CoverageFindingRecord
		var idsText string
		if err := rows.Scan(&r.ID, &r.Severity, &r.Vulnclass, &r.Name, &r.Summary, &idsText); err != nil {
			return nil, err
		}
		r.AssetIDs = []int64{}
		idsText = strings.TrimSpace(idsText)
		if idsText != "" && idsText != "null" {
			_ = json.Unmarshal([]byte(idsText), &r.AssetIDs)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ActivityStatsForIntent counts one intent's tool calls and failed tool
// results. The worker writes two activity rows per call (tool_use and
// tool_result), so calls are the tool_use rows and failures the errored
// tool_result rows. Used by the terminal reflection writer (no LLM).
func (s *ExplorationStore) ActivityStatsForIntent(nodeID int64) (calls, failures int, err error) {
	err = s.db.QueryRow(`SELECT count(*) FILTER (WHERE kind='tool_use'),
       count(*) FILTER (WHERE kind='tool_result' AND is_error)
FROM activity WHERE exploration_id=$1 AND node_id=$2`, s.expID, nodeID).Scan(&calls, &failures)
	return
}

// IntentYieldCount is how many fact/finding nodes an intent has yielded so far
// (across every run of it, not just the last one).
func (s *ExplorationStore) IntentYieldCount(nodeID int64) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM exploration_edges
WHERE exploration_id=$1 AND src_id=$2 AND rel='yields'`, s.expID, nodeID).Scan(&n)
	return n, err
}
