package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/Autumn-27/artex/vulnintel"
)

// 漏洞情报离线库的存储层（表在 schema.sql 的 V 节；NVD / KEV / EPSS 的解析与归一在 vulnintel 包）。
//
// kev 与 kev_* 几列由 KEV 目录说了算：UpsertCVEs 只在新插入一行时带上 NVD 自带的 CISA 字段，更新已有行时
// 这几列不动（kev 只会从假变真）；改它们的是 ApplyKEV。first_seen_at 只在插入时写一次。

// epssChunk 是 EPSS 整表替换时一次 unnest 写多少行：EPSS 一期三十万行上下，分块是为了不让单个绑定参数太大。
const epssChunk = 10_000

// 漏洞情报的设置（settings 表里的键）。同步引擎每轮现读，改了不用重启。
const (
	SettingVulnIntelEnabled   = "vulnintel_enabled"               // 缺省开着
	SettingVulnIntelInterval  = "vulnintel_sync_interval_minutes" // 增量同步间隔（分钟），缺省 30
	SettingVulnIntelNVDAPIKey = "vulnintel_nvd_api_key"           // 空 = 没有 key（NVD 限流按无 key 算）
	SettingVulnIntelProxy     = "vulnintel_proxy"                 // 空 = 直连
)

// 提醒（同步一轮之后给相关任务排的提醒）的两个设置，也是每轮现读；怎么挑见 server/vulnintel_hints.go。
const (
	SettingVulnIntelHintsEnabled = "vulnintel_hints_enabled" // 缺省开着
	SettingVulnIntelHintMinCVSS  = "vulnintel_hint_min_cvss" // 缺省 9.0；在野利用的不看分，照样提醒
)

// VulnIntelToolName 是 Agent 查离线漏洞库的只读工具（search_cve）；名字的唯一出处在 db，agent / server 里是别名。
const VulnIntelToolName = "search_cve"

// vulnintelCVEUpsert 写一行 CVE：编号已经有了就更新内容，first_seen_at 与 kev_* 不动。xmax = 0 的是这一句刚
// 插进去的行（与 UpsertPoc 同一个判法）。
const vulnintelCVEUpsert = `INSERT INTO vulnintel.cves AS c (id, published_at, last_modified, status, summary, cvss31_score,
cvss31_severity, cvss31_vector, cvss2_score, cvss4_score, cwe, ssvc_exploitation, has_exploit_ref, kev, kev_added,
kev_due, kev_name, kev_required_action, refs)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::text[], $12, $13, $14, $15, $16, $17, $18, $19::jsonb)
ON CONFLICT (id) DO UPDATE SET
published_at = EXCLUDED.published_at, last_modified = EXCLUDED.last_modified, status = EXCLUDED.status,
summary = EXCLUDED.summary, cvss31_score = EXCLUDED.cvss31_score, cvss31_severity = EXCLUDED.cvss31_severity,
cvss31_vector = EXCLUDED.cvss31_vector, cvss2_score = EXCLUDED.cvss2_score, cvss4_score = EXCLUDED.cvss4_score,
cwe = EXCLUDED.cwe, ssvc_exploitation = EXCLUDED.ssvc_exploitation, has_exploit_ref = EXCLUDED.has_exploit_ref,
kev = c.kev OR EXCLUDED.kev, refs = EXCLUDED.refs
RETURNING (xmax = 0)`

// vulnintelProductsInsert 把一批约束行一次写进产品索引。七列都按 text[] 传（ranges、tokens 是 JSON 文本），
// 同一行（同产品键、同编号、同 CPE）出现两次只留一条。
const vulnintelProductsInsert = `INSERT INTO vulnintel.cve_products (product_key, vendor_key, cpe_uri, cve_id, source, tokens, ranges)
SELECT u.key, u.vendor, u.cpe, u.id, u.source, ARRAY(SELECT jsonb_array_elements_text(u.tokens::jsonb)), u.ranges::jsonb
FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[])
    AS u(key, vendor, cpe, id, source, ranges, tokens)
ON CONFLICT DO NOTHING`

// vulnintelKEVUpdate 按目录整批回填：目录里的条目以目录为准，kev_* 几列全部覆盖。库里没有的编号不产生行。
const vulnintelKEVUpdate = `UPDATE vulnintel.cves AS c
SET kev = true, kev_added = e.added, kev_due = e.due, kev_name = e.name, kev_required_action = e.action,
    kev_ransomware = e.ransomware
FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[])
    AS e(id, added, due, name, action, ransomware)
WHERE c.id = e.id`

// vulnintelEPSSInsert 写一块 EPSS 行；$4 是这一期的取数时刻。同一编号出现两次只留先来的那条。
const vulnintelEPSSInsert = `INSERT INTO vulnintel.epss (cve_id, score, percentile, fetched_at)
SELECT u.id, u.score, u.percentile, $4::timestamptz FROM unnest($1::text[], $2::float8[], $3::float8[]) AS u(id, score, percentile)
ON CONFLICT (cve_id) DO NOTHING`

// UpsertCVEs 写一批归一后的 CVE，返回这次新插进去的编号（顺序与输入一致）。整批一个事务，
// 但每条记录各自套一个保存点：某条被 PostgreSQL 确定性拒收（清洗漏掉的控制字符之类）时只
// 回滚这一条、记日志跳过，不让整页回滚。否则同步层每轮都从同一个 startIndex 重试、每轮
// 同样失败，NVD 同步永远完不成（见 server/vulnintel_sync.go 的 pullWindow）。
// 产品索引随记录整体替换：这批 CVE 的旧行先清掉，再整批写入。
func (d *DB) UpsertCVEs(ctx context.Context, recs []vulnintel.Record) ([]string, error) {
	inserted := []string{}
	if len(recs) == 0 {
		return inserted, nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("vulnintel upsert: begin: %w", err)
	}
	defer tx.Rollback()

	cveIDs := make([]string, 0, len(recs))
	var products vulnintelProductRows
	for _, rec := range recs {
		// 每条记录一个保存点：PG 里事务内任一语句报错会让整个事务进入 aborted 状态，此后所有
		// 语句（含 COMMIT）一律失败——只有保存点能把错误隔离在这一条上（与 db/notification.go
		// 的 RecordNotificationEventTx 同一手法）。
		if _, err := tx.ExecContext(ctx, `SAVEPOINT vulnintel_rec`); err != nil {
			return nil, fmt.Errorf("vulnintel upsert: savepoint: %w", err)
		}
		if err := upsertCVERecord(ctx, tx, rec, &products, &inserted); err != nil {
			log.Printf("[vulnintel] 跳过一条落库被拒的 CVE %s（其余记录不受影响）: %v", rec.ID, err)
			if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT vulnintel_rec`); rbErr != nil {
				return nil, fmt.Errorf("vulnintel upsert: rollback to savepoint: %w", rbErr)
			}
			continue
		}
		// 释放保存点，避免长事务里积攒无用的保存点。
		if _, err := tx.ExecContext(ctx, `RELEASE SAVEPOINT vulnintel_rec`); err != nil {
			return nil, fmt.Errorf("vulnintel upsert: release savepoint: %w", err)
		}
		cveIDs = append(cveIDs, rec.ID)
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM vulnintel.cve_products WHERE cve_id = ANY($1::text[])`, cveIDs); err != nil {
		return nil, fmt.Errorf("vulnintel upsert: clearing products: %w", err)
	}
	if products.count() > 0 {
		if _, err = tx.ExecContext(ctx, vulnintelProductsInsert,
			products.keys, products.vendors, products.cpes, products.cveIDs, products.sources, products.ranges, products.tokens); err != nil {
			return nil, fmt.Errorf("vulnintel upsert: indexing products: %w", err)
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, fmt.Errorf("vulnintel upsert: commit: %w", err)
	}
	return inserted, nil
}

// upsertCVERecord 写一条 CVE 并把它摊进产品索引；失败由调用方回滚到保存点。
func upsertCVERecord(ctx context.Context, tx *sql.Tx, rec vulnintel.Record, products *vulnintelProductRows, inserted *[]string) error {
	// cwe 与 refs 两列不允许 NULL：没给就按空数组写。
	cwe := rec.CWE
	if cwe == nil {
		cwe = []string{}
	}
	refs, err := vulnintelArrayJSON(rec.Refs)
	if err != nil {
		return fmt.Errorf("vulnintel upsert %s: encoding refs: %w", rec.ID, err)
	}
	var isNew bool
	err = tx.QueryRowContext(ctx, vulnintelCVEUpsert,
		rec.ID, rec.Published, rec.LastModified, rec.Status, rec.Summary, rec.CVSS31Score, rec.CVSS31Severity,
		rec.CVSS31Vector, rec.CVSS2Score, rec.CVSS4Score, cwe, rec.SSVCExploitation, rec.HasExploitRef,
		rec.KEVAdded != "", rec.KEVAdded, rec.KEVDue, rec.KEVName, rec.KEVRequiredAction, refs).Scan(&isNew)
	if err != nil {
		return fmt.Errorf("vulnintel upsert %s: %w", rec.ID, err)
	}
	if err := products.add(rec.ID, rec.Constraints); err != nil {
		return fmt.Errorf("vulnintel upsert: indexing products: %w", err)
	}
	if isNew {
		*inserted = append(*inserted, rec.ID)
	}
	return nil
}

// vulnintelArrayJSON 把切片编成 JSON 文本；没给（nil）按空数组 []，列里不出现 null。
func vulnintelArrayJSON[T any](items []T) (string, error) {
	if len(items) == 0 {
		return "[]", nil
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// vulnintelProductRows 是一批约束行摊平后的七列。顺序与 vulnintelProductsInsert 的占位符一致：
// 产品键、厂商键、CPE、CVE 编号、来源、版本约束（JSON）、词元（JSON）。
type vulnintelProductRows struct {
	cveIDs, keys, vendors, cpes, sources, ranges, tokens []string
}

func (p *vulnintelProductRows) count() int {
	return len(p.keys)
}

// add 把一条 CVE 的约束摊进去。没有产品键的约束不进索引（反查是按产品键来的）。
func (p *vulnintelProductRows) add(cveID string, constraints []vulnintel.Constraint) error {
	for _, c := range constraints {
		if c.ProductKey == "" {
			continue
		}
		rules, err := vulnintelArrayJSON(c.Rules)
		if err != nil {
			return fmt.Errorf("%s / %s: encoding rules: %w", cveID, c.ProductKey, err)
		}
		tokens, err := vulnintelArrayJSON(vulnintel.ProductTokens(c.ProductKey))
		if err != nil {
			return fmt.Errorf("%s / %s: encoding tokens: %w", cveID, c.ProductKey, err)
		}
		p.cveIDs = append(p.cveIDs, cveID)
		p.keys = append(p.keys, c.ProductKey)
		p.vendors = append(p.vendors, c.VendorKey)
		p.cpes = append(p.cpes, c.CPEURI)
		p.sources = append(p.sources, c.Source)
		p.ranges = append(p.ranges, rules)
		p.tokens = append(p.tokens, tokens)
	}
	return nil
}

// vulnintelCVECols 是读一行 CVE 的列：cves 的全部列（text[] 与 jsonb 都转成 JSON 文本再解），
// 再左连 epss 带上分数（没有分数的两列是 NULL，按 0 算）。GetCVE 与检索列表共用。
const vulnintelCVECols = `c.id, c.published_at, c.last_modified, c.status, c.summary, c.cvss31_score, c.cvss31_severity,
c.cvss31_vector, c.cvss2_score, c.cvss4_score, array_to_json(c.cwe)::text, c.ssvc_exploitation, c.has_exploit_ref,
c.kev, c.kev_added, c.kev_due, c.kev_name, c.kev_required_action, c.kev_ransomware, c.refs::text, c.first_seen_at,
e.score, e.percentile`

func scanCVE(row interface{ Scan(...any) error }) (*vulnintel.CVE, error) {
	var c vulnintel.CVE
	var cwe, refs []byte
	var epss, percentile sql.Null[float64]
	err := row.Scan(&c.ID, &c.Published, &c.LastModified, &c.Status, &c.Summary, &c.CVSS31Score, &c.CVSS31Severity,
		&c.CVSS31Vector, &c.CVSS2Score, &c.CVSS4Score, &cwe, &c.SSVCExploitation, &c.HasExploitRef, &c.KEV,
		&c.KEVAdded, &c.KEVDue, &c.KEVName, &c.KEVRequiredAction, &c.KEVRansomware, &refs, &c.FirstSeenAt, &epss, &percentile)
	if err != nil {
		return nil, err
	}
	items, err := decodeTextArray(cwe)
	if err != nil {
		return nil, fmt.Errorf("cve %s: decoding cwe: %w", c.ID, err)
	}
	c.CWE = items
	c.Refs = []vulnintel.Ref{}
	if len(refs) > 0 {
		if err := json.Unmarshal(refs, &c.Refs); err != nil {
			return nil, fmt.Errorf("cve %s: decoding refs: %w", c.ID, err)
		}
	}
	if c.Refs == nil {
		c.Refs = []vulnintel.Ref{}
	}
	c.EPSS, c.EPSSPercentile = epss.V, percentile.V
	return &c, nil
}

// GetCVE 按编号取一条，带产品约束（Products 是约束里出现过的产品键，去重、按键排序）。没有这一条返回 (nil, nil)。
func (d *DB) GetCVE(ctx context.Context, id string) (*vulnintel.CVE, error) {
	row := d.QueryRowContext(ctx, `SELECT `+vulnintelCVECols+`
FROM vulnintel.cves c LEFT JOIN vulnintel.epss e ON e.cve_id = c.id WHERE c.id = $1`, id)
	cve, err := scanCVE(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vulnintel: get cve %s: %w", id, err)
	}
	constraints, err := d.CVEConstraints(ctx, []string{id})
	if err != nil {
		return nil, err
	}
	cve.Constraints, cve.Products = constraints[id], productKeysOf(constraints[id])
	if cve.Constraints == nil {
		cve.Constraints = []vulnintel.Constraint{}
	}
	return cve, nil
}

// CVEConstraints 读一批 CVE 的产品索引行（版本约束），按编号分组；每组内按产品键、CPE、来源排序。
// 没有索引行的编号不在结果里，空批给空 map。GetCVE 与工具层（判「这个版本在不在受影响范围里」）共用。
func (d *DB) CVEConstraints(ctx context.Context, ids []string) (map[string][]vulnintel.Constraint, error) {
	out := map[string][]vulnintel.Constraint{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT cve_id, product_key, vendor_key, cpe_uri, source, ranges::text
FROM vulnintel.cve_products WHERE cve_id = ANY($1::text[]) ORDER BY cve_id, product_key, cpe_uri, source`, ids)
	if err != nil {
		return nil, fmt.Errorf("vulnintel: loading constraints: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var c vulnintel.Constraint
		var ranges []byte
		if err := rows.Scan(&id, &c.ProductKey, &c.VendorKey, &c.CPEURI, &c.Source, &ranges); err != nil {
			return nil, fmt.Errorf("vulnintel: loading constraints: %w", err)
		}
		if c.Rules, err = decodeRules(ranges); err != nil {
			return nil, fmt.Errorf("cve %s: decoding rules: %w", id, err)
		}
		out[id] = append(out[id], c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("vulnintel: loading constraints: %w", err)
	}
	return out, nil
}

// decodeRules 把 ranges 列（JSON 文本）解成约束的版本规则；空值给空切片，列里不该出现 null。
func decodeRules(raw []byte) ([]vulnintel.Rule, error) {
	rules := []vulnintel.Rule{}
	if len(raw) == 0 {
		return rules, nil
	}
	if err := json.Unmarshal(raw, &rules); err != nil {
		return nil, err
	}
	if rules == nil {
		rules = []vulnintel.Rule{}
	}
	return rules, nil
}

// productKeysOf 从排好序的约束里取去重后的产品键。
func productKeysOf(constraints []vulnintel.Constraint) []string {
	products := []string{}
	for _, c := range constraints {
		if len(products) == 0 || products[len(products)-1] != c.ProductKey {
			products = append(products, c.ProductKey)
		}
	}
	return products
}

// ApplyKEV 按目录回填 KEV 标记与处置信息，返回这次才进 KEV 的编号（库里原来不是 KEV、这次在目录里的），
// 按编号排序。库里没有的编号不产生行，等 NVD 把它写进来、下一轮回填时再标。空目录什么都不做。
func (d *DB) ApplyKEV(ctx context.Context, entries []vulnintel.KEVEntry) ([]string, error) {
	newly := []string{}
	ids := make([]string, 0, len(entries))
	added := make([]string, 0, len(entries))
	due := make([]string, 0, len(entries))
	names := make([]string, 0, len(entries))
	actions := make([]string, 0, len(entries))
	ransomware := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.CVE == "" {
			continue
		}
		ids = append(ids, e.CVE)
		added = append(added, e.DateAdded)
		due = append(due, e.DueDate)
		names = append(names, e.Name)
		actions = append(actions, e.RequiredAction)
		ransomware = append(ransomware, e.KnownRansomware)
	}
	if len(ids) == 0 {
		return newly, nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("vulnintel kev: begin: %w", err)
	}
	defer tx.Rollback()

	// 先记下哪些是这次才进 KEV 的：更新之后 kev 都是 true，就分不出来了。
	rows, err := tx.QueryContext(ctx, `SELECT id FROM vulnintel.cves WHERE id = ANY($1::text[]) AND NOT kev ORDER BY id`, ids)
	if err != nil {
		return nil, fmt.Errorf("vulnintel kev: finding new entries: %w", err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, fmt.Errorf("vulnintel kev: finding new entries: %w", err)
		}
		newly = append(newly, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("vulnintel kev: finding new entries: %w", err)
	}
	rows.Close()

	if _, err = tx.ExecContext(ctx, vulnintelKEVUpdate, ids, added, due, names, actions, ransomware); err != nil {
		return nil, fmt.Errorf("vulnintel kev: applying catalog: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return nil, fmt.Errorf("vulnintel kev: commit: %w", err)
	}
	return newly, nil
}

// ApplyEPSS 用新一期的分数把 EPSS 表整个换掉，每行记下这一期的取数时刻 at。整表替换在一个事务里，
// 中途失败时旧一期原样保留。空批什么都不做（取数失败时不该把表清空）。编号为空的行跳过。
func (d *DB) ApplyEPSS(ctx context.Context, rows []vulnintel.EPSSRow, at time.Time) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("vulnintel epss: begin: %w", err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM vulnintel.epss`); err != nil {
		return fmt.Errorf("vulnintel epss: clearing: %w", err)
	}
	for start := 0; start < len(rows); start += epssChunk {
		end := min(start+epssChunk, len(rows))
		ids := make([]string, 0, end-start)
		scores := make([]float64, 0, end-start)
		percentiles := make([]float64, 0, end-start)
		for _, r := range rows[start:end] {
			if r.CVE == "" {
				continue
			}
			ids = append(ids, r.CVE)
			scores = append(scores, r.Score)
			percentiles = append(percentiles, r.Percentile)
		}
		if len(ids) == 0 {
			continue
		}
		if _, err = tx.ExecContext(ctx, vulnintelEPSSInsert, ids, scores, percentiles, at); err != nil {
			return fmt.Errorf("vulnintel epss: writing rows %d-%d: %w", start, end, err)
		}
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("vulnintel epss: commit: %w", err)
	}
	return nil
}

// SyncState 是一个数据源的同步断点：Phase 是当前阶段，Cursor 是续跑要的游标（全量加载到哪个时间窗的第几页），
// Counts 是进度统计，LastSuccessAt 是上一次整轮成功的时间。Cursor 与 Counts 的形状由同步引擎定，这里原样存。
type SyncState struct {
	Source        string          `json:"source"`
	Phase         string          `json:"phase"`
	Cursor        json.RawMessage `json:"cursor"`
	Counts        json.RawMessage `json:"counts"`
	LastSuccessAt *time.Time      `json:"last_success_at,omitempty"`
	LastError     string          `json:"last_error,omitempty"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

const vulnintelSyncStateCols = `source, phase, cursor::text, counts::text, last_success_at, last_error, updated_at`

func scanSyncState(row interface{ Scan(...any) error }) (*SyncState, error) {
	var st SyncState
	var cursor, counts []byte
	err := row.Scan(&st.Source, &st.Phase, &cursor, &counts, &st.LastSuccessAt, &st.LastError, &st.UpdatedAt)
	if err != nil {
		return nil, err
	}
	st.Cursor, st.Counts = json.RawMessage(cursor), json.RawMessage(counts)
	return &st, nil
}

// vulnintelJSONText 把一段 JSON 当作 jsonb 参数的文本：没给（nil 或空）按空对象写，列不允许 NULL。
func vulnintelJSONText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "{}"
	}
	return string(raw)
}

// GetSyncState 取一个源的同步状态；这个源还没写过返回 (nil, nil)。
func (d *DB) GetSyncState(ctx context.Context, source string) (*SyncState, error) {
	st, err := scanSyncState(d.QueryRowContext(ctx, `SELECT `+vulnintelSyncStateCols+` FROM vulnintel.sync_state WHERE source = $1`, source))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vulnintel: get sync state %s: %w", source, err)
	}
	return st, nil
}

// SyncStates 列出写过状态的源，按源名排序。
func (d *DB) SyncStates(ctx context.Context) ([]SyncState, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+vulnintelSyncStateCols+` FROM vulnintel.sync_state ORDER BY source`)
	if err != nil {
		return nil, fmt.Errorf("vulnintel: listing sync states: %w", err)
	}
	defer rows.Close()
	states := []SyncState{}
	for rows.Next() {
		st, err := scanSyncState(rows)
		if err != nil {
			return nil, fmt.Errorf("vulnintel: listing sync states: %w", err)
		}
		states = append(states, *st)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("vulnintel: listing sync states: %w", err)
	}
	return states, nil
}

// SetSyncState 整行替换一个源的同步状态（没有就新建）。updated_at 由库里取当前时间。
func (d *DB) SetSyncState(ctx context.Context, st SyncState) error {
	var success any
	if st.LastSuccessAt != nil {
		success = *st.LastSuccessAt
	}
	_, err := d.ExecContext(ctx, `INSERT INTO vulnintel.sync_state (source, phase, cursor, last_success_at, last_error, counts, updated_at)
VALUES ($1, $2, $3::jsonb, $4, $5, $6::jsonb, now())
ON CONFLICT (source) DO UPDATE SET phase = EXCLUDED.phase, cursor = EXCLUDED.cursor,
last_success_at = EXCLUDED.last_success_at, last_error = EXCLUDED.last_error, counts = EXCLUDED.counts, updated_at = now()`,
		st.Source, st.Phase, vulnintelJSONText(st.Cursor), success, st.LastError, vulnintelJSONText(st.Counts))
	if err != nil {
		return fmt.Errorf("vulnintel: set sync state %s: %w", st.Source, err)
	}
	return nil
}

// CVECounts 是状态接口要的几个数：库里一共多少条、其中多少条在 KEV 里、EPSS 表有多少行、EPSS 是哪一刻取的。
// SearchIndex 报检索列上有没有三元组索引：trigram 有，scan 没有（关键词检索是全表扫）。
type CVECounts struct {
	Total       int        `json:"total"`
	KEV         int        `json:"kev"`
	EPSSRows    int        `json:"epss_rows"`
	EPSSAt      *time.Time `json:"epss_at,omitempty"`
	SearchIndex string     `json:"search_index"`
}

func (d *DB) CVECounts(ctx context.Context) (CVECounts, error) {
	var counts CVECounts
	var epssAt sql.Null[time.Time]
	err := d.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM vulnintel.cves), (SELECT count(*) FROM vulnintel.cves WHERE kev),
(SELECT count(*) FROM vulnintel.epss), (SELECT max(fetched_at) FROM vulnintel.epss)`).Scan(&counts.Total, &counts.KEV, &counts.EPSSRows, &epssAt)
	if err != nil {
		return CVECounts{}, fmt.Errorf("vulnintel counts: %w", err)
	}
	if epssAt.Valid {
		counts.EPSSAt = &epssAt.V
	}
	// 有没有三元组索引是现查的：装不装得上是运行环境的事。
	if counts.SearchIndex, err = cveSearchIndex(ctx, d); err != nil {
		return CVECounts{}, err
	}
	return counts, nil
}
