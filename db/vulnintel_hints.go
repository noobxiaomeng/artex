package db

import (
	"context"
	"fmt"

	"github.com/Autumn-27/artex/vulnintel"
)

// 「同步一轮之后给任务提醒」要用到的几处存取（提醒本身在 server/vulnintel_hints.go）。task_hints 记哪条 CVE
// 已经提醒过哪个任务（一个任务一条 CVE 只提醒一次）；产品反查走 cve_products 的 GIN 索引做初筛，是不是同一个
// 产品由调用方按词元子集判（与检索层同一个口径）。

// NotableCVEIDs 从一批 CVE 里挑出「该提醒的」——在野利用的，或 CVSS 不低于 minCVSS 的——按「先看哪个」排
// （与 SearchCVEs 的缺省排序同一个口径：KEV → CVSS → EPSS → 编号）。库里没有的编号不算。空批给空切片。
func (d *DB) NotableCVEIDs(ctx context.Context, ids []string, minCVSS float64) ([]string, error) {
	out := []string{}
	ids = cveUpperIDs(ids)
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT c.id FROM vulnintel.cves c
LEFT JOIN vulnintel.epss e ON e.cve_id = c.id
WHERE c.id = ANY($1::text[]) AND (c.kev OR c.cvss31_score >= $2)
ORDER BY c.kev DESC, c.cvss31_score DESC, COALESCE(e.score, 0) DESC, c.id`, ids, minCVSS)
	if err != nil {
		return nil, fmt.Errorf("vulnintel: picking notable cves: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("vulnintel: picking notable cves: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// CVEsByIDs 按编号取一批 CVE（带 EPSS 分数，不带产品约束），顺序跟着入参走；库里没有的编号跳过。
func (d *DB) CVEsByIDs(ctx context.Context, ids []string) ([]*vulnintel.CVE, error) {
	ids = cveUpperIDs(ids)
	if len(ids) == 0 {
		return []*vulnintel.CVE{}, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT `+vulnintelCVECols+`
FROM vulnintel.cves c LEFT JOIN vulnintel.epss e ON e.cve_id = c.id WHERE c.id = ANY($1::text[])`, ids)
	if err != nil {
		return nil, fmt.Errorf("vulnintel: loading cves: %w", err)
	}
	defer rows.Close()
	byID := map[string]*vulnintel.CVE{}
	for rows.Next() {
		cve, err := scanCVE(rows)
		if err != nil {
			return nil, fmt.Errorf("vulnintel: loading cves: %w", err)
		}
		byID[cve.ID] = cve
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("vulnintel: loading cves: %w", err)
	}
	out := make([]*vulnintel.CVE, 0, len(ids))
	for _, id := range ids {
		if cve := byID[id]; cve != nil {
			out = append(out, cve)
		}
	}
	return out, nil
}

// CVEsForProducts 在一批 CVE（ids）里找出「至少有一个受影响产品与给定词元有交集」的，返回它们各产品的词元
// （按产品键排）。只是初筛：有交集不等于同一个产品，调用方再按词元子集判（vulnintel.ProductMatches）。
// 一个产品都没有的 CVE 不在结果里。任一入参为空就返回空 map。
func (d *DB) CVEsForProducts(ctx context.Context, tokens, ids []string) (map[string][][]string, error) {
	out := map[string][][]string{}
	ids = cveUpperIDs(ids)
	tokens = nonEmptyUnique(tokens)
	if len(ids) == 0 || len(tokens) == 0 {
		return out, nil
	}
	rows, err := d.QueryContext(ctx, `WITH hit AS (
	SELECT DISTINCT cve_id FROM vulnintel.cve_products WHERE tokens && $2::text[] AND cve_id = ANY($1::text[]))
SELECT p.cve_id, array_to_json(p.tokens)::text
FROM vulnintel.cve_products p JOIN hit ON hit.cve_id = p.cve_id
ORDER BY p.cve_id, p.product_key`, ids, tokens)
	if err != nil {
		return nil, fmt.Errorf("vulnintel: matching products: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, fmt.Errorf("vulnintel: matching products: %w", err)
		}
		product, err := decodeTextArray(raw)
		if err != nil {
			return nil, fmt.Errorf("vulnintel: matching products: %w", err)
		}
		out[id] = append(out[id], product)
	}
	return out, rows.Err()
}

// TaskHintsNew 从候选编号里挑出这个任务还没被提醒过的（保持入参顺序，重复的只留一个）。
func (d *DB) TaskHintsNew(ctx context.Context, taskID int64, ids []string) ([]string, error) {
	fresh := []string{}
	ids = cveUpperIDs(ids)
	if len(ids) == 0 {
		return fresh, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT u.id FROM unnest($1::text[]) WITH ORDINALITY AS u(id, ord)
WHERE NOT EXISTS (SELECT 1 FROM vulnintel.task_hints h WHERE h.task_id = $2 AND h.cve_id = u.id)
ORDER BY u.ord`, ids, taskID)
	if err != nil {
		return nil, fmt.Errorf("vulnintel: reading task hints: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("vulnintel: reading task hints: %w", err)
		}
		fresh = append(fresh, id)
	}
	return fresh, rows.Err()
}

// TaskHintsMark 记下这些 CVE 已经提醒过这个任务；记过的不重复、不报错。
func (d *DB) TaskHintsMark(ctx context.Context, taskID int64, ids []string) error {
	ids = cveUpperIDs(ids)
	if len(ids) == 0 {
		return nil
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO vulnintel.task_hints (task_id, cve_id)
SELECT $1, u.id FROM unnest($2::text[]) AS u(id) ON CONFLICT DO NOTHING`, taskID, ids); err != nil {
		return fmt.Errorf("vulnintel: recording task hints: %w", err)
	}
	return nil
}

// nonEmptyUnique 去掉空项与重复项，保持先后。
func nonEmptyUnique(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}
