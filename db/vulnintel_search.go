package db

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/vulnintel"
)

// 漏洞情报的检索层（表在 schema.sql 的 V 节；条目形状在 vulnintel 包）。
//
// 关键词检索走 vulnintel.cves.search_text 上的三元组索引。那个索引和它要的 pg_trgm 扩展不在 schema.sql 里：
// 由 Open 建完表之后尽力去装（ensureVulnIntelSearchIndex）。装不上时检索退化成全表扫，结果不变，
// CVECounts 的 SearchIndex 会把这件事报出来。
//
// 要不要这个索引是量过的（2026-12-03，隔离库里 44.6 万行、表 673 MB 的副本上）：全表扫的关键词检索 0.43 秒，
// 命中面窄的词走索引 0.003 秒；索引 199 MB（约为表的 30%），建一次 70 秒。全表扫能用，但它随库线性涨
// （NVD 一年新增约 19 万条）；索引在首次上线时建在空表上，之后随写入增量维护。

const vulnintelSearchIndexName = "idx_vulnintel_cves_search_trgm"

// vulnintelIndexExistsSQL 报检索列上有没有三元组索引：限 vulnintel schema。CVECounts 与用例用的是同一句判据。
const vulnintelIndexExistsSQL = `SELECT EXISTS (SELECT 1 FROM pg_indexes
WHERE schemaname = 'vulnintel' AND tablename = 'cves' AND indexname = $1)`

// rowQuerier 是一次查询的读法：*DB 与 *sql.Tx 都满足。
type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// cveSearchIndex 报检索列上有没有三元组索引：trigram 有，scan 没有（关键词检索是全表扫）。
func cveSearchIndex(ctx context.Context, q rowQuerier) (string, error) {
	var indexed bool
	if err := q.QueryRowContext(ctx, vulnintelIndexExistsSQL, vulnintelSearchIndexName).Scan(&indexed); err != nil {
		return "", fmt.Errorf("vulnintel: search index: %w", err)
	}
	if indexed {
		return "trigram", nil
	}
	return "scan", nil
}

// ensureVulnIntelSearchIndex 尽力装上关键词检索要的 pg_trgm 扩展和三元组索引，与 PoC 检索（ensurePocSearchIndex）
// 同一个做法：这两样不在 schema.sql 里，装扩展要权限，混在 schema.sql 里一失败整个启动都失败。调用方（Open）
// 拿到错只记日志，检索退化成全表扫。
func ensureVulnIntelSearchIndex(ctx context.Context, execer schemaExecer) error {
	if _, err := execer.ExecContext(ctx, `CREATE EXTENSION IF NOT EXISTS pg_trgm`); err != nil {
		return fmt.Errorf("create extension pg_trgm: %w", err)
	}
	if _, err := execer.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS `+vulnintelSearchIndexName+
		` ON vulnintel.cves USING gin (search_text gin_trgm_ops)`); err != nil {
		return fmt.Errorf("create index vulnintel.%s: %w", vulnintelSearchIndexName, err)
	}
	return nil
}

// ---- 检索 ----

const (
	// CVEDefaultListLimit 是列表不给 limit 时取多少条，CVEMaxListLimit 是一次最多取多少条。
	CVEDefaultListLimit = 20
	CVEMaxListLimit     = 200
	// cveMaxDays 是「最近 N 天」的上限（十年）。
	cveMaxDays = 3650
	// cveMaxOffset 是翻页起点(offset)的上限：再往后的页要扫完整张结果集再丢掉，没有意义。
	cveMaxOffset = 100000
	// CVESortPriority 是缺省的「先看哪个」：KEV 的在前，其次 CVSS 高的，再其次 EPSS 高的；CVESortNewest 是新披露的在前。
	CVESortPriority = "priority"
	CVESortNewest   = "newest"
)

var (
	// cveFullIDRE 是完整的 CVE 编号；cvePartialIDRE 是「只给一段」时允许的字符（CVE-2024-34）。
	cveFullIDRE    = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,}$`)
	cvePartialIDRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,40}$`)
)

// CVEFilter 驱动检索列表。字符串筛选项给了才生效；「包含」的不分大小写。所有条件之间是「且」。
type CVEFilter struct {
	Query   string // 关键词：按空白切词，每个词都要在检索列里出现（AND）；LIKE 的通配符当普通字符
	ID      string // CVE 编号：形态完整的是相等，否则是包含（CVE-2024-34 能找出 CVE-2024-34xx）
	Product string // 产品：按产品键的词元子集判（tomcat 找得出 apache tomcat），带别名（httpd → apache http server）
	KEVOnly bool   // 只要在野利用目录（KEV）里的
	MinCVSS float64
	Days    int    // 只看最近 N 天披露的；0 是不限
	Sort    string // CVESortPriority（缺省）或 CVESortNewest
	Limit   int
	Offset  int
}

// cveWhere 把关键词与筛选项拼成 WHERE 子句和参数（表的别名是 c）。不合法的条件报 vulnintel.ErrInvalid，
// 不悄悄回空集。分词、LIKE 的转义与 PoC 检索用的是同一套（那边的转义写法走得了三元组索引）。
func cveWhere(f CVEFilter) (string, []any, error) {
	if utf8.RuneCountInString(f.Query) > pocMaxQueryRunes {
		return "", nil, fmt.Errorf("%w：检索词超过 %d 个字符", vulnintel.ErrInvalid, pocMaxQueryRunes)
	}
	switch f.Sort {
	case "", CVESortPriority, CVESortNewest:
	default:
		return "", nil, fmt.Errorf("%w：排序 %q 不认识（priority 或 newest）", vulnintel.ErrInvalid, f.Sort)
	}
	if f.MinCVSS < 0 || f.MinCVSS > 10 || math.IsNaN(f.MinCVSS) {
		// NaN 与任何数比较都是假：要单独判，不然它越过上下限、变成「不筛」。±Inf 被上下限挡住，不用另判。
		return "", nil, fmt.Errorf("%w：CVSS 下限要在 0–10 之间", vulnintel.ErrInvalid)
	}
	if f.Days < 0 || f.Days > cveMaxDays {
		return "", nil, fmt.Errorf("%w：天数要在 1–%d 之间", vulnintel.ErrInvalid, cveMaxDays)
	}
	if f.Offset > cveMaxOffset {
		return "", nil, fmt.Errorf("%w：翻页起点 offset 不能超过 %d", vulnintel.ErrInvalid, cveMaxOffset)
	}
	conds := []string{}
	args := []any{}
	add := func(cond string, arg any) {
		args = append(args, arg)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
	}
	for _, token := range pocQueryTokens(f.Query) {
		add(`c.search_text ILIKE $%d`+pocLikeEscape, likeContains(token))
	}
	if v := strings.TrimSpace(f.ID); v != "" {
		switch {
		case cveFullIDRE.MatchString(v):
			add(`c.id = $%d`, strings.ToUpper(v))
		case cvePartialIDRE.MatchString(v):
			add(`c.id ILIKE $%d`+pocLikeEscape, likeContains(v))
		default:
			return "", nil, fmt.Errorf("%w：CVE 编号里只能有字母、数字和连字符", vulnintel.ErrInvalid)
		}
	}
	if v := strings.TrimSpace(f.Product); v != "" {
		// 产品键自己加上别名表里的正式名，各比一次。GIN 索引做初筛：查询词元是行里词元的子集，或者反过来
		// （tomcat ⊂ apache tomcat），都算——与 vulnintel.ProductMatches 同一个口径。
		keys := vulnintel.CandidateKeys(v)
		if len(keys) == 0 {
			return "", nil, fmt.Errorf("%w：产品名里要有字母或数字", vulnintel.ErrInvalid)
		}
		matches := make([]string, 0, len(keys))
		for _, key := range keys {
			args = append(args, vulnintel.ProductTokens(key))
			matches = append(matches, fmt.Sprintf(`(p.tokens @> $%d::text[] OR p.tokens <@ $%d::text[])`, len(args), len(args)))
		}
		conds = append(conds, `EXISTS (SELECT 1 FROM vulnintel.cve_products p WHERE p.cve_id = c.id AND (`+
			strings.Join(matches, ` OR `)+`))`)
	}
	if f.KEVOnly {
		conds = append(conds, `c.kev`)
	}
	if f.MinCVSS > 0 {
		add(`c.cvss31_score >= $%d`, f.MinCVSS)
	}
	if f.Days > 0 {
		add(`c.published_at >= $%d`, time.Now().UTC().Add(-time.Duration(f.Days)*24*time.Hour))
	}
	if len(conds) == 0 {
		return "true", args, nil
	}
	return strings.Join(conds, " AND "), args, nil
}

// cveListPage 收拢分页参数：limit 不给用默认值，超过上限截到上限，offset 不能是负数。
func cveListPage(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = CVEDefaultListLimit
	}
	return min(limit, CVEMaxListLimit), max(offset, 0)
}

// SearchCVEs 按关键词与筛选项列出 CVE，第二个返回值是分页前的总数。排序缺省是「先看哪个」（与
// vulnintel.OrderCVEs 同一个口径：KEV → CVSS → EPSS → 编号），要时间流给 CVESortNewest。
// 列表条目带受影响产品的键；版本约束与参考链接不带（那些用 GetCVE 或 CVEConstraints 取）。
func (d *DB) SearchCVEs(ctx context.Context, f CVEFilter) ([]*vulnintel.CVE, int, error) {
	where, args, err := cveWhere(f)
	if err != nil {
		return nil, 0, err
	}
	f.Limit, f.Offset = cveListPage(f.Limit, f.Offset)

	var total int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM vulnintel.cves c WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("vulnintel: count cves: %w", err)
	}
	order := `c.kev DESC, c.cvss31_score DESC, COALESCE(e.score, 0) DESC, c.id`
	if f.Sort == CVESortNewest {
		order = `c.published_at DESC, c.id DESC`
	}
	query := fmt.Sprintf(`SELECT %s FROM vulnintel.cves c LEFT JOIN vulnintel.epss e ON e.cve_id = c.id
WHERE %s ORDER BY %s LIMIT $%d OFFSET $%d`, vulnintelCVECols, where, order, len(args)+1, len(args)+2)
	rows, err := d.QueryContext(ctx, query, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("vulnintel: search cves: %w", err)
	}
	defer rows.Close()
	list := []*vulnintel.CVE{}
	for rows.Next() {
		cve, err := scanCVE(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("vulnintel: search cves: %w", err)
		}
		list = append(list, cve)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("vulnintel: search cves: %w", err)
	}
	ids := make([]string, 0, len(list))
	for _, cve := range list {
		ids = append(ids, cve.ID)
	}
	products, err := d.cveProductKeys(ctx, ids)
	if err != nil {
		return nil, 0, err
	}
	for _, cve := range list {
		cve.Products = products[cve.ID]
	}
	return list, total, nil
}

// cveProductKeys 读一批 CVE 受影响产品的键（去重、按键排序），按编号分组；没有产品索引行的编号不在结果里。
// 每条给的是空切片而不是 nil：条目的 JSON 里不出现 null。
func (d *DB) cveProductKeys(ctx context.Context, ids []string) (map[string][]string, error) {
	out := map[string][]string{}
	for _, id := range ids {
		out[id] = []string{}
	}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT cve_id, product_key FROM vulnintel.cve_products
WHERE cve_id = ANY($1::text[]) ORDER BY cve_id, product_key`, ids)
	if err != nil {
		return nil, fmt.Errorf("vulnintel: loading products: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, key string
		if err := rows.Scan(&id, &key); err != nil {
			return nil, fmt.Errorf("vulnintel: loading products: %w", err)
		}
		if keys := out[id]; len(keys) == 0 || keys[len(keys)-1] != key {
			out[id] = append(keys, key)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("vulnintel: loading products: %w", err)
	}
	return out, nil
}

// CVEPoc 是本地 PoC 库里一条与某个 CVE 相关的 PoC 引用（不带正文）。
type CVEPoc struct {
	CVE      string `json:"cve"`
	ID       int64  `json:"id"`
	Key      string `json:"key"`
	Name     string `json:"name"`
	Severity string `json:"severity,omitempty"`
	Verified bool   `json:"verified"`
}

// cveUpperIDs 把一批编号收拢成去空、去重的大写形态。
func cveUpperIDs(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// KEVAddedDates 取一批 CVE 里在 KEV 目录中的那几条的收录日期（YYYY-MM-DD），按编号（大写）。空批给空 map。
func (d *DB) KEVAddedDates(ctx context.Context, ids []string) (map[string]string, error) {
	dates := map[string]string{}
	ids = cveUpperIDs(ids)
	if len(ids) == 0 {
		return dates, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT id, kev_added FROM vulnintel.cves WHERE kev AND id = ANY($1::text[])`, ids)
	if err != nil {
		return nil, fmt.Errorf("vulnintel: kev dates: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, added string
		if err := rows.Scan(&id, &added); err != nil {
			return nil, fmt.Errorf("vulnintel: kev dates: %w", err)
		}
		dates[id] = added
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("vulnintel: kev dates: %w", err)
	}
	return dates, nil
}

// PocsForCVEs 按 CVE 找本地 PoC 库里的条目，按 CVE 编号（大写）分组：每组里已验证的在前、再按编号，最多 limit 条
// （0 是不限）。只要启用中的——停用是管理员的决定。categories 是类别白名单：nil 是不限，否则只留列表里的类别；
// 未分类的条目不自动算在内，要它就把空串放进来（与 search_poc 的档位可见性同一个口径）。没有条目的 CVE 不在结果里。
func (d *DB) PocsForCVEs(ctx context.Context, ids, categories []string, limit int) (map[string][]CVEPoc, error) {
	out := map[string][]CVEPoc{}
	ids = cveUpperIDs(ids)
	if len(ids) == 0 {
		return out, nil
	}
	where := `p.enabled AND upper(x.cve) = ANY($1::text[])`
	args := []any{ids}
	if categories != nil {
		args = append(args, categories)
		where += fmt.Sprintf(` AND p.category = ANY($%d::text[])`, len(args))
	}
	// 一条 PoC 的 CVE 列表里同一个编号可能出现两次（大小写不同），按大写比、DISTINCT 收拢。
	rows, err := d.QueryContext(ctx, `SELECT DISTINCT upper(x.cve) AS cve, p.id, p.key, p.name, p.severity, p.verified
FROM pocs p, unnest(p.cve) AS x(cve)
WHERE `+where+`
ORDER BY cve, p.verified DESC, p.id`, args...)
	if err != nil {
		return nil, fmt.Errorf("vulnintel: pocs for cves: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var p CVEPoc
		if err := rows.Scan(&p.CVE, &p.ID, &p.Key, &p.Name, &p.Severity, &p.Verified); err != nil {
			return nil, fmt.Errorf("vulnintel: pocs for cves: %w", err)
		}
		if limit > 0 && len(out[p.CVE]) == limit {
			continue
		}
		out[p.CVE] = append(out[p.CVE], p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("vulnintel: pocs for cves: %w", err)
	}
	return out, nil
}
