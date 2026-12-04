package db

import (
	"database/sql"
	"encoding/json"
	"time"
)

// FindingEvent is one append-only row on the finding disposition timeline
// (see finding_events). Every status/intake setter writes one; rows outlive
// their task — the table has no foreign keys, same rationale as llm_usage.
type FindingEvent struct {
	FindingID       int64
	CaseID          int64
	TaskID          int64
	IntentID        int64
	Actor           string // system / auto_intake / auto_review / retester / user / export
	Kind            string // created / status_changed / intake_changed / retest_verdict / merged / exported / gated / evidence_verified
	FromValue       string
	ToValue         string
	EvidenceVersion int64
	Meta            map[string]any
}

// FindingEventEvidenceVerified 是「证据回验」那一笔的 kind：上报漏洞时核对过证据出处，就在时间线上
// 留一笔，核对细则在 meta 里（verdict / anchors / matched / mode / missing）。
const FindingEventEvidenceVerified = "evidence_verified"

// FindingEvidenceCheck 是上报那一刻的证据逐字回验结果（agent/evidence_verify.go）。随登记入参带进来，
// 时间线上就多一笔「证据回验：m/n 个关键片段有出处」，给人看。
type FindingEvidenceCheck struct {
	Verdict          string   // all | partial | none
	Anchors, Matched int      // 一共核对几个锚点、其中几个找到了出处
	Mode             string   // warn | block
	Missing          []string // 没找到出处的锚点（最多列几个、各截到 60 字符）
}

// event 把核对结果变成时间线上的一笔。
func (c FindingEvidenceCheck) event(findingID, taskID, intentID int64) *FindingEvent {
	missing := c.Missing
	if missing == nil {
		missing = []string{}
	}
	return &FindingEvent{
		FindingID: findingID,
		TaskID:    taskID,
		IntentID:  intentID,
		Actor:     "system",
		Kind:      FindingEventEvidenceVerified,
		ToValue:   c.Verdict,
		Meta: map[string]any{
			"verdict": c.Verdict, "anchors": c.Anchors, "matched": c.Matched, "mode": c.Mode, "missing": missing,
		},
	}
}

// InsertFindingEvent appends one timeline row. Best-effort by design: callers
// log and continue on error — a lost metering row must never fail the triage
// write that triggered it.
func (d *DB) InsertFindingEvent(e *FindingEvent) error {
	meta := []byte("{}")
	if len(e.Meta) > 0 {
		if b, err := json.Marshal(e.Meta); err == nil {
			meta = b
		}
	}
	_, err := d.Exec(`
INSERT INTO finding_events(finding_id, case_id, task_id, intent_id, actor, kind, from_value, to_value, evidence_version, meta)
VALUES ($1, $2, $3, $4, NULLIF($5,''), $6, $7, $8, $9, $10)`,
		nullIfZero(e.FindingID), nullIfZero(e.CaseID), nullIfZero(e.TaskID), nullIfZero(e.IntentID),
		e.Actor, e.Kind, e.FromValue, e.ToValue, nullIfZero(e.EvidenceVersion), meta)
	return err
}

// InsertFindingEventTx is InsertFindingEvent inside a caller-owned transaction,
// so the timeline row commits atomically with the triage change it describes.
func InsertFindingEventTx(tx *sql.Tx, e *FindingEvent) error {
	meta := []byte("{}")
	if len(e.Meta) > 0 {
		if b, err := json.Marshal(e.Meta); err == nil {
			meta = b
		}
	}
	_, err := tx.Exec(`
INSERT INTO finding_events(finding_id, case_id, task_id, intent_id, actor, kind, from_value, to_value, evidence_version, meta)
VALUES ($1, $2, $3, $4, NULLIF($5,''), $6, $7, $8, $9, $10)`,
		nullIfZero(e.FindingID), nullIfZero(e.CaseID), nullIfZero(e.TaskID), nullIfZero(e.IntentID),
		e.Actor, e.Kind, e.FromValue, e.ToValue, nullIfZero(e.EvidenceVersion), meta)
	return err
}

// FindingGateEvent is one gate decision from the report tool (see
// finding_gate_events): which gate branch fired, on what class/severity, and
// whether the finding was rejected, capped or accepted.
type FindingGateEvent struct {
	TaskID    int64
	IntentID  int64
	Gate      string
	VulnClass string
	Severity  string
	Action    string // rejected / capped / accepted
	Meta      map[string]any
}

// InsertFindingGateEvent appends one gate telemetry row (best-effort).
func (d *DB) InsertFindingGateEvent(e *FindingGateEvent) error {
	meta := []byte("{}")
	if len(e.Meta) > 0 {
		if b, err := json.Marshal(e.Meta); err == nil {
			meta = b
		}
	}
	_, err := d.Exec(`
INSERT INTO finding_gate_events(task_id, intent_id, gate, vulnclass, severity, action, meta)
VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		nullIfZero(e.TaskID), nullIfZero(e.IntentID), e.Gate, e.VulnClass, e.Severity, e.Action, meta)
	return err
}

// FindingSubmission is one platform ground-truth row (see
// finding_submissions): what was actually sent to an SRC platform and how it
// was adjudicated there. Entered by humans; compared against the intake gate
// and gate telemetry for real precision signals.
type FindingSubmission struct {
	FindingID   int64
	CaseID      int64
	TaskID      int64
	Platform    string
	ExternalID  string
	Outcome     string // pending / accepted / duplicate / rejected / rewarded
	Bounty      *float64
	SubmittedAt *string // RFC3339; nil = now
	Meta        map[string]any
}

// InsertFindingSubmission appends one submission row.
func (d *DB) InsertFindingSubmission(s *FindingSubmission) error {
	meta := []byte("{}")
	if len(s.Meta) > 0 {
		if b, err := json.Marshal(s.Meta); err == nil {
			meta = b
		}
	}
	var submittedAt any
	if s.SubmittedAt != nil && *s.SubmittedAt != "" {
		submittedAt = *s.SubmittedAt
	}
	_, err := d.Exec(`
INSERT INTO finding_submissions(finding_id, case_id, task_id, platform, external_id, outcome, bounty, submitted_at, meta)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		nullIfZero(s.FindingID), nullIfZero(s.CaseID), nullIfZero(s.TaskID),
		s.Platform, s.ExternalID, s.Outcome, s.Bounty, submittedAt, meta)
	return err
}

// FindingMetricRow is one dimension slice of the metrics payload. Count is the
// raw total; the intake counters support acceptance-rate math on the client
// without a second round trip (Rate is precomputed where meaningful).
type FindingMetricRow struct {
	Dim         string  `json:"dim"`
	Dim2        string  `json:"dim2,omitempty"`
	Count       int     `json:"count"`
	Eligible    int     `json:"eligible,omitempty"`
	Rejected    int     `json:"rejected,omitempty"`
	NeedsReview int     `json:"needs_review,omitempty"`
	Rate        float64 `json:"rate,omitempty"` // eligible / (eligible + rejected)
}

// FindingMetrics is the aggregated view served by GET /api/metrics/findings.
type FindingMetrics struct {
	Totals          map[string]int     `json:"totals"`
	IntakeFunnel    []FindingMetricRow `json:"intake_funnel"`
	GateTop         []FindingMetricRow `json:"gate_top"`
	BySeverity      []FindingMetricRow `json:"by_severity"`
	ByVulnClass     []FindingMetricRow `json:"by_vulnclass"`
	ByModel         []FindingMetricRow `json:"by_model"`
	ByTaskMode      []FindingMetricRow `json:"by_task_mode"`
	SubmissionStats []FindingMetricRow `json:"submission_stats"`
	PerTask         []FindingMetricRow `json:"per_task"`
	PeriodDays      int                `json:"period_days"`
}

// qualityRows runs one "GROUP BY dimension with intake split" query. col must
// be a trusted identifier (not user input) interpolated by the caller.
func (d *DB) qualityRows(q string, args []any, limit int) ([]FindingMetricRow, error) {
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingMetricRow{}
	for rows.Next() {
		var r FindingMetricRow
		var eligible, rejected, needsReview int
		if err := rows.Scan(&r.Dim, &r.Count, &eligible, &rejected, &needsReview); err != nil {
			return nil, err
		}
		r.Eligible, r.Rejected, r.NeedsReview = eligible, rejected, needsReview
		if eligible+rejected > 0 {
			r.Rate = float64(eligible) / float64(eligible+rejected)
		}
		out = append(out, r)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, rows.Err()
}

// FindingMetricsSnapshot computes the metrics endpoint payload. periodDays<=0
// means all time. Skill-level slicing is deliberately not included: findings
// carry no skill dimension; the skill_usage ledger fills that view.
func (d *DB) FindingMetricsSnapshot(periodDays int) (*FindingMetrics, error) {
	m := &FindingMetrics{PeriodDays: periodDays, Totals: map[string]int{}, IntakeFunnel: []FindingMetricRow{}, GateTop: []FindingMetricRow{},
		BySeverity: []FindingMetricRow{}, ByVulnClass: []FindingMetricRow{}, ByModel: []FindingMetricRow{},
		ByTaskMode: []FindingMetricRow{}, SubmissionStats: []FindingMetricRow{}, PerTask: []FindingMetricRow{}}
	var args []any
	whereF := "" // findings-table period filter
	whereE := "" // events-table period filter
	if periodDays > 0 {
		whereF = ` WHERE created_at >= now() - make_interval(days => $1)`
		whereE = ` WHERE ts >= now() - make_interval(days => $1)`
		args = []any{periodDays}
	}

	var totalFindings int
	if err := d.QueryRow(`SELECT count(*) FROM findings`+whereF, args...).Scan(&totalFindings); err != nil {
		return nil, err
	}
	m.Totals["findings"] = totalFindings

	// Intake funnel.
	rows, err := d.Query(`SELECT COALESCE(intake_status,'unevaluated'), count(*) FROM findings`+whereF+` GROUP BY 1 ORDER BY 2 DESC`, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r FindingMetricRow
		var n int
		if err := rows.Scan(&r.Dim, &n); err != nil {
			rows.Close()
			return nil, err
		}
		r.Count = n
		m.IntakeFunnel = append(m.IntakeFunnel, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Dimension slices with intake split + precomputed acceptance rate.
	split := `, count(*)
		, count(*) FILTER (WHERE COALESCE(intake_status,'unevaluated')='eligible')
		, count(*) FILTER (WHERE COALESCE(intake_status,'unevaluated')='rejected')
		, count(*) FILTER (WHERE COALESCE(intake_status,'unevaluated')='needs_review')`
	if m.BySeverity, err = d.qualityRows(`SELECT severity`+split+` FROM findings`+whereF+` GROUP BY 1 ORDER BY 2 DESC`, args, 0); err != nil {
		return nil, err
	}
	if m.ByVulnClass, err = d.qualityRows(`SELECT vulnclass`+split+` FROM findings`+whereF+` GROUP BY 1 ORDER BY 2 DESC`, args, 20); err != nil {
		return nil, err
	}
	if m.ByModel, err = d.qualityRows(`SELECT llm_profile`+split+` FROM findings`+whereF+` GROUP BY 1 HAVING llm_profile <> '' ORDER BY 2 DESC`, args, 20); err != nil {
		return nil, err
	}
	if m.ByTaskMode, err = d.qualityRows(`SELECT task_mode`+split+` FROM findings`+whereF+` GROUP BY 1 HAVING task_mode <> '' ORDER BY 2 DESC`, args, 20); err != nil {
		return nil, err
	}
	if m.PerTask, err = d.qualityRows(`SELECT COALESCE(task_id::text,'')`+split+` FROM findings`+whereF+` GROUP BY 1 ORDER BY 2 DESC`, args, 20); err != nil {
		return nil, err
	}

	// Gate telemetry: which branches fire most, and what they do.
	grows, err := d.Query(`SELECT gate, action, count(*) FROM finding_gate_events`+whereE+` GROUP BY 1,2 ORDER BY 3 DESC LIMIT 50`, args...)
	if err != nil {
		return nil, err
	}
	for grows.Next() {
		var r FindingMetricRow
		var n int
		if err := grows.Scan(&r.Dim, &r.Dim2, &n); err != nil {
			grows.Close()
			return nil, err
		}
		r.Count = n
		m.GateTop = append(m.GateTop, r)
	}
	grows.Close()
	if err := grows.Err(); err != nil {
		return nil, err
	}

	// Platform ground truth: outcome mix (and bounty totals) per platform.
	srows, err := d.Query(`SELECT platform, outcome, count(*) FROM finding_submissions`+whereE+` GROUP BY 1,2 ORDER BY 3 DESC LIMIT 50`, args...)
	if err != nil {
		return nil, err
	}
	for srows.Next() {
		var r FindingMetricRow
		var n int
		if err := srows.Scan(&r.Dim, &r.Dim2, &n); err != nil {
			srows.Close()
			return nil, err
		}
		r.Count = n
		m.SubmissionStats = append(m.SubmissionStats, r)
	}
	srows.Close()
	if err := srows.Err(); err != nil {
		return nil, err
	}
	return m, nil
}

// FindingEventRow 是时间线上的一笔（带写入时间），给接口与界面用。
type FindingEventRow struct {
	ID              int64          `json:"id,string"`
	Actor           string         `json:"actor"`
	Kind            string         `json:"kind"`
	FromValue       string         `json:"from_value,omitempty"`
	ToValue         string         `json:"to_value,omitempty"`
	EvidenceVersion int64          `json:"evidence_version,omitempty"`
	Meta            map[string]any `json:"meta"`
	CreatedAt       time.Time      `json:"created_at"`
}

// FindingEvents 按写入顺序列出一条漏洞的时间线；没有记录时返回空切片。
func (d *DB) FindingEvents(findingID int64) ([]FindingEventRow, error) {
	rows, err := d.Query(`SELECT id, actor, kind, from_value, to_value, COALESCE(evidence_version,0), meta, ts
FROM finding_events WHERE finding_id=$1 ORDER BY id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingEventRow{}
	for rows.Next() {
		var e FindingEventRow
		var meta []byte
		dest := []any{&e.ID, &e.Actor, &e.Kind, &e.FromValue, &e.ToValue, &e.EvidenceVersion, &meta, &e.CreatedAt}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		e.Meta = map[string]any{}
		if len(meta) > 0 {
			_ = json.Unmarshal(meta, &e.Meta)
		}
		if e.Meta == nil { // 库里存的是 JSON null；接口那头（界面）按对象用
			e.Meta = map[string]any{}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
