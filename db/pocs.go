package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/poc"
	"github.com/jackc/pgx/v5/pgconn"
)

// PoC 知识库的存储层（表在 schema.sql 的 U 节；条目形状、归一化与素材解析在 poc 包）。
//
// 检索走 search_text 上的三元组索引。那个索引和它要的 pg_trgm 扩展不在 schema.sql 里：
// 由 Open 建完表之后尽力去装（ensurePocSearchIndex）。装不上时检索退化成全表扫，结果不变，
// PocStats 的 SearchIndex 会把这件事报出来。

const (
	pocSearchIndexName = "idx_pocs_search_trgm"
	// PocDefaultListLimit 是列表不给 limit 时取多少条，PocMaxListLimit 是一次最多取多少条。
	PocDefaultListLimit = 20
	PocMaxListLimit     = 200
	// pocMaxQueryRunes 是检索词的长度上限（按字符数）；pocMaxQueryTokens 是最多取几个词。
	pocMaxQueryRunes  = 500
	pocMaxQueryTokens = 8
	// pocLikeEscape 是 LIKE 的转义子句。转义符写成 E 串：不管 standard_conforming_strings 怎么设，
	// 它都是一个反斜杠。
	pocLikeEscape = ` ESCAPE E'\\'`
)

// pocIndexExistsSQL 报三元组索引在不在：限当前 schema。PocStats 与用例用的是同一句判据。
const pocIndexExistsSQL = `SELECT EXISTS (SELECT 1 FROM pg_indexes
WHERE schemaname = current_schema() AND tablename = 'pocs' AND indexname = $1)`

// PocFilter 驱动列表与检索。字符串筛选项给了才生效；「包含」的不分大小写，「相等」的也不分大小写。
type PocFilter struct {
	Query   string // 检索词：按空白切词，每个词都要在检索列里出现（AND）；LIKE 的通配符当普通字符
	CVE     string // CVE 列表里有一项包含它
	Product string // 包含
	Tag     string // 标签里有一项包含它
	// Severity / VulnType / Source 为 nil 时不限；指向空串（或只有空白）是「只要没写这一项的」——
	// 统计里「未标注」那一组的键是空串，拿它来筛要筛得中。其余的值：严重度要相等，类型与来源是包含。
	Severity *string
	VulnType *string
	Source   *string
	// Category 为 nil 时不限；指向空串是「只要未分类的」。
	Category *string
	// Categories 是类别白名单（档位可见性）：nil 时不限；否则只留列表里的类别，空列表是一条都不要。
	// 未分类不自动算在内——要它就把空串放进来。每个值按 Category 的口径校验，可以和 Category 同时给。
	Categories []string
	// Enabled 为 nil 时不限。
	Enabled     *bool
	Limit       int
	Offset      int
	WithContent bool // 列表默认不带正文，要正文才带
}

// PocFlags 是快捷开关要改的几项（启用、已验证、类别）；指针为 nil 的项不动。
type PocFlags struct {
	Enabled  *bool
	Verified *bool
	Category *string
}

// PocStats 是管理页顶上的统计。分组的键就是筛选值：没写严重度 / 类别的条目归到空串。
// SearchIndex 报检索列上有没有三元组索引：trigram 有，scan 没有（检索是全表扫）。
type PocStats struct {
	Total       int            `json:"total"`
	Enabled     int            `json:"enabled"`
	Verified    int            `json:"verified"`
	WithCVE     int            `json:"with_cve"`
	BySeverity  map[string]int `json:"by_severity"`
	ByVulnType  map[string]int `json:"by_vuln_type"`
	ByCategory  map[string]int `json:"by_category"`
	BySource    map[string]int `json:"by_source"`
	SearchIndex string         `json:"search_index"`
}

// pocInsert 是新建与导入共用的写入部分：$1 是 key，$2 起依次是 pocValues 的各项。
// verified / enabled 没给（NULL）时是「未验证、启用」。
const pocInsert = `INSERT INTO pocs(key, name, cve, product, vuln_type, severity, tags, description, content, refs, source, category, verified, enabled)
VALUES ($1, $2, $3::text[], $4, $5, $6, $7::text[], $8, $9, $10::text[], $11, $12, COALESCE($13::boolean, false), COALESCE($14::boolean, true))`

// pocCols 是条目的全部列。三个 text[] 列经 array_to_json 转成 JSON 文本，读回来再解（与 assets 的写法一致）。
const pocCols = `id, key, name, array_to_json(cve)::text, product, vuln_type, severity, array_to_json(tags)::text, description, content,
	array_to_json(refs)::text, source, category, verified, enabled, created_at, updated_at`

// pocColsNoContent 是列表用的列：不带正文（正文可能有几 KB，列表只要元数据）。
const pocColsNoContent = `id, key, name, array_to_json(cve)::text, product, vuln_type, severity, array_to_json(tags)::text, description, ''::text,
	array_to_json(refs)::text, source, category, verified, enabled, created_at, updated_at`

// pocValues 是归一化后的条目里除 key 以外的可写列，顺序与 pocInsert / UpdatePoc 的占位符一致：
// name、cve、product、vuln_type、severity、tags、description、content、refs、source、category、verified、enabled。
// verified / enabled 没给时是 nil（SQL 的 NULL），怎么取默认值由语句自己定。
func pocValues(in poc.Input) []any {
	return []any{in.Name, in.CVE, in.Product, in.VulnType, in.Severity, in.Tags, in.Description, in.Content, in.Refs,
		in.Source, in.Category, boolOrNull(in.Verified), boolOrNull(in.Enabled)}
}

// boolOrNull 把「没给」的开关留给 SQL：指针为 nil 时参数就是 NULL。
func boolOrNull(flag *bool) any {
	if flag == nil {
		return nil
	}
	return *flag
}

func scanPoc(row interface{ Scan(...any) error }) (*poc.Entry, error) {
	var e poc.Entry
	var cve, tags, refs []byte
	err := row.Scan(&e.ID, &e.Key, &e.Name, &cve, &e.Product, &e.VulnType, &e.Severity, &tags, &e.Description, &e.Content,
		&refs, &e.Source, &e.Category, &e.Verified, &e.Enabled, &e.CreatedAt, &e.UpdatedAt)
	if err != nil {
		return nil, err
	}
	for _, col := range []struct {
		name string
		raw  []byte
		dst  *[]string
	}{
		{name: "cve", raw: cve, dst: &e.CVE},
		{name: "tags", raw: tags, dst: &e.Tags},
		{name: "refs", raw: refs, dst: &e.Refs},
	} {
		items, err := decodeTextArray(col.raw)
		if err != nil {
			return nil, fmt.Errorf("poc %d: decoding %s: %w", e.ID, col.name, err)
		}
		*col.dst = items
	}
	return &e, nil
}

// decodeTextArray 解 array_to_json(text[])::text 的结果。空数组（和 NULL，防御）给 []string{}：
// 条目的 JSON 里不出现 null。
func decodeTextArray(raw []byte) ([]string, error) {
	out := []string{}
	if len(raw) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

func pocUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// CreatePoc 新建一条；同一个 key 已经有了回 ErrConflict（改内容用 UpdatePoc）。
func (d *DB) CreatePoc(ctx context.Context, in poc.Input) (*poc.Entry, error) {
	in, err := poc.Normalize(in)
	if err != nil {
		return nil, err
	}
	e, err := scanPoc(d.QueryRowContext(ctx, pocInsert+` RETURNING `+pocCols, append([]any{in.Key}, pocValues(in)...)...))
	if pocUniqueViolation(err) {
		return nil, poc.ErrConflict
	}
	if err != nil {
		return nil, fmt.Errorf("insert poc %q: %w", in.Key, err)
	}
	return e, nil
}

// UpsertPoc 导入用：key 已经有了就更新那一行（inserted=false），否则新插入。
// 更新的是名称、元数据、正文、来源；这一行原来的 enabled、verified 和非空的 category 保留——
// 停用、标已验证、改成利用类是人做的决定，机器不该改回去。
func (d *DB) UpsertPoc(ctx context.Context, in poc.Input) (id int64, inserted bool, err error) {
	in, err = poc.Normalize(in)
	if err != nil {
		return 0, false, err
	}
	// xmax = 0 的是这一句刚插进去的行（还没提交，别的事务看不到、锁不上它）；走了更新分支的行带着
	// 不为 0 的 xmax（更新它的事务，或并发加锁时的多事务编号）。这里只分「插入 / 更新」，不为 0 就够。
	// TestUpsertPocKeepsManualDecisions 盯着这个判断。
	err = d.QueryRowContext(ctx, pocInsert+`
ON CONFLICT (key) DO UPDATE SET
    name = EXCLUDED.name, cve = EXCLUDED.cve, product = EXCLUDED.product, vuln_type = EXCLUDED.vuln_type,
    severity = EXCLUDED.severity, tags = EXCLUDED.tags, description = EXCLUDED.description,
    content = EXCLUDED.content, refs = EXCLUDED.refs, source = EXCLUDED.source,
    category = COALESCE(NULLIF(pocs.category, ''), EXCLUDED.category), updated_at = now()
RETURNING id, (xmax = 0) AS inserted`, append([]any{in.Key}, pocValues(in)...)...).Scan(&id, &inserted)
	if err != nil {
		return 0, false, fmt.Errorf("upsert poc %q: %w", in.Key, err)
	}
	return id, inserted, nil
}

// UpsertParsed 把一份素材解析出来的条目逐条入库（界面导入与运维工具 scripts/poc-import 共用）；条目没写
// 来源的按解析格式记。返回这一份的计数与第一个错误：单条失败不中断这一份的其余条目。
func (d *DB) UpsertParsed(ctx context.Context, res poc.ParseResult) (inserted, updated, failed int, firstErr error) {
	for _, in := range res.Inputs {
		if in.Source == "" {
			in.Source = res.Format
		}
		_, wasInserted, err := d.UpsertPoc(ctx, in)
		if err != nil {
			failed++
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if wasInserted {
			inserted++
		} else {
			updated++
		}
	}
	return inserted, updated, failed, firstErr
}

// UpdatePoc 整体替换一条的可写内容。key 不变；Enabled / Verified 没给（nil）时保留原值——
// 停用与标已验证是人做的决定，请求没提就不动。没有这条回 ErrNotFound。
func (d *DB) UpdatePoc(ctx context.Context, id int64, in poc.Input) (*poc.Entry, error) {
	in, err := poc.Normalize(in)
	if err != nil {
		return nil, err
	}
	e, err := scanPoc(d.QueryRowContext(ctx, `UPDATE pocs SET
    name = $2, cve = $3::text[], product = $4, vuln_type = $5, severity = $6, tags = $7::text[], description = $8,
    content = $9, refs = $10::text[], source = $11, category = $12, verified = COALESCE($13::boolean, verified),
    enabled = COALESCE($14::boolean, enabled), updated_at = now()
WHERE id = $1
RETURNING `+pocCols, append([]any{id}, pocValues(in)...)...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, poc.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("update poc %d: %w", id, err)
	}
	return e, nil
}

// SetPocFlags 只改快捷开关管的那几项（启用、已验证、类别），不碰内容；没给的项不动。没有这条回 ErrNotFound。
func (d *DB) SetPocFlags(ctx context.Context, id int64, flags PocFlags) (*poc.Entry, error) {
	var enabled, verified, category any
	if flags.Enabled != nil {
		enabled = *flags.Enabled
	}
	if flags.Verified != nil {
		verified = *flags.Verified
	}
	if flags.Category != nil {
		normalized, err := poc.NormalizeCategory(*flags.Category)
		if err != nil {
			return nil, err
		}
		category = normalized
	}
	e, err := scanPoc(d.QueryRowContext(ctx, `UPDATE pocs SET
    enabled = COALESCE($2::boolean, enabled), verified = COALESCE($3::boolean, verified),
    category = COALESCE($4::text, category), updated_at = now()
WHERE id = $1
RETURNING `+pocCols, id, enabled, verified, category))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, poc.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("set poc flags %d: %w", id, err)
	}
	return e, nil
}

// GetPoc 读一条（带正文）；没有这条返回 (nil, nil)。
func (d *DB) GetPoc(ctx context.Context, id int64) (*poc.Entry, error) {
	e, err := scanPoc(d.QueryRowContext(ctx, `SELECT `+pocCols+` FROM pocs WHERE id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get poc %d: %w", id, err)
	}
	return e, nil
}

// DeletePoc 删一条；返回 false 表示没有这条。
func (d *DB) DeletePoc(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM pocs WHERE id = $1`, id)
	if err != nil {
		return false, fmt.Errorf("delete poc %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("delete poc %d: %w", id, err)
	}
	return n > 0, nil
}

// SearchPocs 按检索词与筛选项列出条目；第二个返回值是分页前的总数。列表默认不带正文。
// 排序有两种口径：带检索词的（pocHasSearchTerms）按相关性排（pocRelevanceOrder）；只按类别 / 严重度 /
// 来源 / 启用状态筛的管理列表仍是新的在前。
func (d *DB) SearchPocs(ctx context.Context, f PocFilter) ([]*poc.Entry, int, error) {
	where, args, err := pocWhere(f)
	if err != nil {
		return nil, 0, err
	}
	f.Limit, f.Offset = pocListPage(f.Limit, f.Offset)

	var total int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM pocs WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count pocs: %w", err)
	}
	cols := pocColsNoContent
	if f.WithContent {
		cols = pocCols
	}
	order := `updated_at DESC, id DESC`
	if pocHasSearchTerms(f) {
		// 精确匹配那一项要检索词表：自由检索词的每个词 + 产品过滤词。
		terms := pocQueryTokens(f.Query)
		if v := strings.TrimSpace(f.Product); v != "" {
			terms = append(terms, v)
		}
		for i, term := range terms {
			terms[i] = strings.ToLower(term)
		}
		args = append(args, terms)
		order = fmt.Sprintf(pocRelevanceOrder, len(args))
	}
	query := fmt.Sprintf(`SELECT %s FROM pocs WHERE %s ORDER BY %s LIMIT $%d OFFSET $%d`,
		cols, where, order, len(args)+1, len(args)+2)
	rows, err := d.QueryContext(ctx, query, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("search pocs: %w", err)
	}
	defer rows.Close()
	list := []*poc.Entry{}
	for rows.Next() {
		e, err := scanPoc(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("search pocs: %w", err)
		}
		list = append(list, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("search pocs: %w", err)
	}
	return list, total, nil
}

// pocHasSearchTerms 报告这次查询是不是「在找什么」：自由检索词、CVE、产品、标签、漏洞类型里给了任一个
// 就是。只按类别 / 严重度 / 来源 / 启用状态筛的不算——那是管理界面的翻页列表，要的是稳定的先后。
func pocHasSearchTerms(f PocFilter) bool {
	if strings.TrimSpace(f.Query) != "" || strings.TrimSpace(f.CVE) != "" || strings.TrimSpace(f.Product) != "" ||
		strings.TrimSpace(f.Tag) != "" {
		return true
	}
	return f.VulnType != nil && strings.TrimSpace(*f.VulnType) != ""
}

// pocRelevanceOrder 是带检索词时的排序（$%d 是检索词表，见 SearchPocs）：产品名恰好等于检索词的在前——
// 精确匹配比「包含」更可能是要找的；其后已验证的、严重度高的、带 CVE 的、验证类的、标了漏洞类型的在前，
// 同一档里新的在前。只按更新时间排的话，同批导入一万多条时顺序就退化成 id 倒序，再导一遍整体翻转
// （2026-12-02 需求轴审查 I-4）。
const pocRelevanceOrder = `lower(product) = ANY($%d::text[]) DESC, verified DESC,
CASE lower(severity) WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END DESC,
cardinality(cve) > 0 DESC, category = 'verify' DESC, vuln_type <> '' DESC, updated_at DESC, id DESC`

// pocWhere 把检索词与筛选项拼成 WHERE 子句和参数。检索词按空白切成最多 pocMaxQueryTokens 个词，
// 每个词都要在检索列里出现（AND）；LIKE 的通配符当普通字符。
func pocWhere(f PocFilter) (string, []any, error) {
	if utf8.RuneCountInString(f.Query) > pocMaxQueryRunes {
		return "", nil, fmt.Errorf("%w：检索词超过 %d 个字符", poc.ErrInvalid, pocMaxQueryRunes)
	}
	conds := []string{}
	args := []any{}
	add := func(cond string, arg any) {
		args = append(args, arg)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
	}
	for _, token := range pocQueryTokens(f.Query) {
		add(`search_text ILIKE $%d`+pocLikeEscape, likeContains(token))
	}
	if v := strings.TrimSpace(f.CVE); v != "" {
		add(`EXISTS (SELECT 1 FROM unnest(cve) c WHERE c ILIKE $%d`+pocLikeEscape+`)`, likeContains(v))
	}
	if v := strings.TrimSpace(f.Product); v != "" {
		add(`product ILIKE $%d`+pocLikeEscape, likeContains(v))
	}
	// 严重度 / 类型 / 来源三态：没给不限；给了空串是「只要没写这一项的」；其余按各自的比法。
	// 没写的那一项存的就是空串（Normalize 去过首尾空白），所以直接比空串。
	if f.VulnType != nil {
		if v := strings.TrimSpace(*f.VulnType); v != "" {
			add(`vuln_type ILIKE $%d`+pocLikeEscape, likeContains(v))
		} else {
			conds = append(conds, `vuln_type = ''`)
		}
	}
	if f.Severity != nil {
		if v := strings.ToLower(strings.TrimSpace(*f.Severity)); v != "" {
			add(`lower(severity) = $%d`, v)
		} else {
			conds = append(conds, `severity = ''`)
		}
	}
	if v := strings.TrimSpace(f.Tag); v != "" {
		add(`EXISTS (SELECT 1 FROM unnest(tags) t WHERE t ILIKE $%d`+pocLikeEscape+`)`, likeContains(v))
	}
	if f.Source != nil {
		if v := strings.TrimSpace(*f.Source); v != "" {
			add(`source ILIKE $%d`+pocLikeEscape, likeContains(v))
		} else {
			conds = append(conds, `source = ''`)
		}
	}
	if f.Category != nil {
		// 与写入时同一个口径：不认识的类别报错，不悄悄回空集。
		category, err := poc.NormalizeCategory(*f.Category)
		if err != nil {
			return "", nil, err
		}
		add(`category = $%d`, category)
	}
	if f.Categories != nil {
		// 与单个类别同一个口径：列表里有不认识的整包报错，不悄悄少筛一类；重复的收拢。
		visible := make([]string, 0, len(f.Categories))
		seen := make(map[string]bool, len(f.Categories))
		for _, category := range f.Categories {
			normalized, err := poc.NormalizeCategory(category)
			if err != nil {
				return "", nil, err
			}
			if seen[normalized] {
				continue
			}
			seen[normalized] = true
			visible = append(visible, normalized)
		}
		add(`category = ANY($%d::text[])`, visible)
	}
	if f.Enabled != nil {
		add(`enabled = $%d`, *f.Enabled)
	}
	if len(conds) == 0 {
		return "true", args, nil
	}
	return strings.Join(conds, " AND "), args, nil
}

// pocQueryTokens 把检索词按空白切开：重复的词（不分大小写）只留一个，最多留 pocMaxQueryTokens 个。
func pocQueryTokens(q string) []string {
	fields := strings.Fields(q)
	tokens := make([]string, 0, len(fields))
	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		key := strings.ToLower(field)
		if seen[key] {
			continue
		}
		seen[key] = true
		tokens = append(tokens, field)
		if len(tokens) == pocMaxQueryTokens {
			break
		}
	}
	return tokens
}

// likeContains 把 s 当字面量包成「包含」的 LIKE 模式：先转义反斜杠，再转义 % 和 _。
func likeContains(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return "%" + s + "%"
}

// pocListPage 收拢分页参数：limit 不给用默认值，超过上限截到上限，offset 不能是负数。
func pocListPage(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = PocDefaultListLimit
	}
	return min(limit, PocMaxListLimit), max(offset, 0)
}

// PocStats 统计管理页顶上的计数与各筛选项的分布。
func (d *DB) PocStats(ctx context.Context) (*PocStats, error) {
	s := &PocStats{
		BySeverity: map[string]int{},
		ByVulnType: map[string]int{},
		ByCategory: map[string]int{},
		BySource:   map[string]int{},
	}
	err := d.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE enabled), count(*) FILTER (WHERE verified),
	count(*) FILTER (WHERE cardinality(cve) > 0) FROM pocs`).Scan(&s.Total, &s.Enabled, &s.Verified, &s.WithCVE)
	if err != nil {
		return nil, fmt.Errorf("poc stats: %w", err)
	}
	for _, group := range []struct {
		col string
		dst map[string]int
	}{
		{col: "severity", dst: s.BySeverity},
		{col: "vuln_type", dst: s.ByVulnType},
		{col: "category", dst: s.ByCategory},
		{col: "source", dst: s.BySource},
	} {
		if err := d.pocGroupCounts(ctx, group.col, group.dst); err != nil {
			return nil, err
		}
	}
	// 有没有三元组索引是现查的：装不装得上是运行环境的事。
	var indexed bool
	err = d.QueryRowContext(ctx, pocIndexExistsSQL, pocSearchIndexName).Scan(&indexed)
	if err != nil {
		return nil, fmt.Errorf("poc stats: search index: %w", err)
	}
	s.SearchIndex = "scan"
	if indexed {
		s.SearchIndex = "trigram"
	}
	return s, nil
}

// pocGroupCounts 按一列分组计数，写进 dst。col 是代码里写死的列名，不来自外部输入。
func (d *DB) pocGroupCounts(ctx context.Context, col string, dst map[string]int) error {
	rows, err := d.QueryContext(ctx, `SELECT `+col+`, count(*) FROM pocs GROUP BY 1`)
	if err != nil {
		return fmt.Errorf("poc stats by %s: %w", col, err)
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var n int
		if err := rows.Scan(&key, &n); err != nil {
			return fmt.Errorf("poc stats by %s: %w", col, err)
		}
		dst[key] = n
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("poc stats by %s: %w", col, err)
	}
	return nil
}

// ensurePocSearchIndex 尽力装上 PoC 检索要的 pg_trgm 扩展和三元组索引。这两样不在 schema.sql 里：
// 装扩展要权限，混在 schema.sql 里一失败整个启动都失败。调用方（Open）拿到错只记日志，
// 检索退化成全表扫。
func ensurePocSearchIndex(ctx context.Context, execer schemaExecer) error {
	if _, err := execer.ExecContext(ctx, `CREATE EXTENSION IF NOT EXISTS pg_trgm`); err != nil {
		return fmt.Errorf("create extension pg_trgm: %w", err)
	}
	if _, err := execer.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS `+pocSearchIndexName+
		` ON pocs USING gin (search_text gin_trgm_ops)`); err != nil {
		return fmt.Errorf("create index %s: %w", pocSearchIndexName, err)
	}
	return nil
}
