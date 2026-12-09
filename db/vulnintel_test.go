package db

import (
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/vulnintel"
)

// 本文件的用例走真实库（隔离库 artex_test），钉住漏洞情报离线库的存储层：写入的插入 / 更新与保留规则、
// 产品索引随记录替换、KEV / EPSS 回填、同步断点的读写。

// vulnintelTestDB 打开隔离库并清空 vulnintel schema 里的四张表：只有本文件的用例在写，清空后计数才确定。
func vulnintelTestDB(t *testing.T) *DB {
	t.Helper()
	d := openReproDB(t)
	const truncate = `TRUNCATE vulnintel.cves, vulnintel.cve_products, vulnintel.epss, vulnintel.sync_state`
	if _, err := d.Exec(truncate); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(truncate) })
	return d
}

// viRecord 是一条归一后的 CVE：临界分、已分析，产品约束按给的产品键各一条（nvd 来源、1.0 ≤ x < 2.0）。
func viRecord(id, summary string, products ...string) vulnintel.Record {
	rec := vulnintel.Record{
		ID: id, Published: time.Date(2024, 5, 1, 0, 0, 0, 0, time.UTC), LastModified: time.Date(2024, 5, 2, 0, 0, 0, 0, time.UTC),
		Status: "Analyzed", Summary: summary, CVSS31Score: 9.8, CVSS31Severity: "CRITICAL", CVSS2Score: 7.5,
		CWE: []string{"CWE-79"}, Refs: []vulnintel.Ref{{URL: "https://example.com/a", Tags: []string{"Vendor Advisory"}}},
	}
	for _, p := range products {
		rec.Constraints = append(rec.Constraints, vulnintel.Constraint{
			Source: "nvd", VendorKey: "vendor " + p, ProductKey: p, CPEURI: "cpe:2.3:a:vendor:" + p,
			Rules: []vulnintel.Rule{{Affected: true, Op: "range", Start: "1.0", StartIncl: true, End: "2.0"}},
		})
	}
	return rec
}

func viProductKeys(t *testing.T, d *DB, cveID string) []string {
	t.Helper()
	rows, err := d.Query(`SELECT product_key FROM vulnintel.cve_products WHERE cve_id = $1 ORDER BY product_key`, cveID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	keys := []string{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	return keys
}

func viFirstSeen(t *testing.T, d *DB, cveID string) time.Time {
	t.Helper()
	var at time.Time
	if err := d.QueryRow(`SELECT first_seen_at FROM vulnintel.cves WHERE id = $1`, cveID).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

// viJSON 把 jsonb 列读回来的文本解成通用值：jsonb 会重排键、加空格，不能按原文比。
func viJSON(t *testing.T, raw []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("不是合法 JSON：%s: %v", raw, err)
	}
	return v
}

// TestUpsertCVEsInsertsThenUpdates：第一遍全是新插入并返回编号；再写一遍是更新——描述跟着变、first_seen_at
// 不动、不返回编号；产品索引随记录整体替换（换了个产品，旧的行不在了）。
func TestUpsertCVEsInsertsThenUpdates(t *testing.T) {
	d := vulnintelTestDB(t)
	ctx := t.Context()

	ids, err := d.UpsertCVEs(ctx, []vulnintel.Record{viRecord("CVE-2024-0001", "first", "grafana", "nginx"), viRecord("CVE-2024-0002", "other")})
	if err != nil || !slices.Equal(ids, []string{"CVE-2024-0001", "CVE-2024-0002"}) {
		t.Fatalf("第一遍应全是新插入：ids=%v err=%v", ids, err)
	}
	got, err := d.GetCVE(ctx, "CVE-2024-0001")
	if err != nil || got == nil {
		t.Fatalf("GetCVE: %v %v", got, err)
	}
	if got.Summary != "first" || got.CVSS31Score != 9.8 || got.KEV || got.EPSS != 0 || !slices.Equal(got.CWE, []string{"CWE-79"}) ||
		len(got.Refs) != 1 || got.Refs[0].URL != "https://example.com/a" || len(got.Constraints) != 2 || got.Constraints[1].ProductKey != "nginx" {
		t.Fatalf("读回来的字段不对：%+v", got)
	}
	if keys := viProductKeys(t, d, "CVE-2024-0001"); !slices.Equal(keys, []string{"grafana", "nginx"}) {
		t.Fatalf("产品索引 = %v, want [grafana nginx]", keys)
	}
	firstSeen := viFirstSeen(t, d, "CVE-2024-0001")

	ids, err = d.UpsertCVEs(ctx, []vulnintel.Record{viRecord("CVE-2024-0001", "second", "nginx"), viRecord("CVE-2024-0002", "other")})
	if err != nil || len(ids) != 0 {
		t.Fatalf("第二遍应当没有新插入：ids=%v err=%v", ids, err)
	}
	if got, err = d.GetCVE(ctx, "CVE-2024-0001"); err != nil || got.Summary != "second" {
		t.Fatalf("描述应当跟着更新：%+v %v", got, err)
	}
	if keys := viProductKeys(t, d, "CVE-2024-0001"); !slices.Equal(keys, []string{"nginx"}) {
		t.Fatalf("产品索引应随记录整体替换，得到 %v", keys)
	}
	if at := viFirstSeen(t, d, "CVE-2024-0001"); !at.Equal(firstSeen) {
		t.Fatalf("first_seen_at 应当保留：%s → %s", firstSeen, at)
	}
	if ids, err := d.UpsertCVEs(ctx, nil); err != nil || ids == nil || len(ids) != 0 {
		t.Fatalf("空批应当什么都不做、返回空切片：%v %v", ids, err)
	}
	if got, err := d.GetCVE(ctx, "CVE-2999-9999"); err != nil || got != nil {
		t.Fatalf("没有这一条应当返回 (nil, nil)：%v %v", got, err)
	}
}

// TestKEVAndEPSSAreLibraryOwned：kev 与 kev_* 由 KEV 目录回填（它是权威），NVD 记录再来一遍也不覆盖；
// ApplyKEV 只把「原来不是 KEV、这次在目录里的」当新进的；EPSS 整张表整体替换，空批不动表。
func TestKEVAndEPSSAreLibraryOwned(t *testing.T) {
	d := vulnintelTestDB(t)
	ctx := t.Context()

	nvdKEV := viRecord("CVE-2024-0001", "nvd says kev")
	nvdKEV.KEVAdded, nvdKEV.KEVName = "2024-05-02", "NVD name"
	if _, err := d.UpsertCVEs(ctx, []vulnintel.Record{nvdKEV, viRecord("CVE-2024-0002", "plain")}); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.GetCVE(ctx, "CVE-2024-0001"); !got.KEV || got.KEVAdded != "2024-05-02" || got.KEVName != "NVD name" {
		t.Fatalf("新插入的行应当带上 NVD 自带的 KEV 字段：%+v", got)
	}

	catalog := []vulnintel.KEVEntry{{CVE: "CVE-2024-0002", Vendor: "Acme", Product: "Widget", Name: "Catalog name",
		DateAdded: "2024-06-01", DueDate: "2024-06-22", RequiredAction: "Fix it", KnownRansomware: "Known"}}
	newly, err := d.ApplyKEV(ctx, catalog)
	if err != nil || !slices.Equal(newly, []string{"CVE-2024-0002"}) {
		t.Fatalf("第一次回填应当报出新进 KEV 的那一条：newly=%v err=%v", newly, err)
	}
	if got, _ := d.GetCVE(ctx, "CVE-2024-0002"); !got.KEV || got.KEVAdded != "2024-06-01" || got.KEVDue != "2024-06-22" ||
		got.KEVName != "Catalog name" || got.KEVRequiredAction != "Fix it" || got.KEVRansomware != "Known" {
		t.Fatalf("目录回填的字段不对：%+v", got)
	}
	if newly, err = d.ApplyKEV(ctx, catalog); err != nil || len(newly) != 0 || newly == nil {
		t.Fatalf("再回填一遍不该再有新进的：newly=%v err=%v", newly, err)
	}
	if newly, err = d.ApplyKEV(ctx, nil); err != nil || len(newly) != 0 {
		t.Fatalf("空目录应当什么都不做：%v %v", newly, err)
	}

	// NVD 记录再来一遍：第 2 条这次带上了 NVD 自己的 KEV 字段、第 1 条这回没带——库里的都不动（只能从假变真）。
	again := viRecord("CVE-2024-0002", "plain again")
	again.KEVAdded, again.KEVName = "2024-06-03", "NVD name 2"
	if _, err := d.UpsertCVEs(ctx, []vulnintel.Record{again, viRecord("CVE-2024-0001", "no kev here")}); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.GetCVE(ctx, "CVE-2024-0002"); !got.KEV || got.KEVName != "Catalog name" || got.KEVAdded != "2024-06-01" {
		t.Fatalf("NVD 的更新不该覆盖目录回填的 KEV 字段：%+v", got)
	}
	if got, _ := d.GetCVE(ctx, "CVE-2024-0001"); !got.KEV || got.KEVName != "NVD name" {
		t.Fatalf("已有行的 KEV 字段以库里为准：%+v", got)
	}

	at := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	rows := []vulnintel.EPSSRow{
		{CVE: "CVE-2024-0001", Score: 0.9, Percentile: 0.99},
		{CVE: "CVE-2024-9999", Score: 0.5, Percentile: 0.5}, // 库里没有这条：照样进 epss 表
		{CVE: "CVE-2024-9999", Score: 0.7, Percentile: 0.7}, // 重复行不报错，留先来的那条
	}
	if err := d.ApplyEPSS(ctx, rows, at); err != nil {
		t.Fatalf("ApplyEPSS: %v", err)
	}
	var dup float64
	if err := d.QueryRow(`SELECT score FROM vulnintel.epss WHERE cve_id = 'CVE-2024-9999'`).Scan(&dup); err != nil || dup != 0.5 {
		t.Fatalf("同一编号出现两次应当留先来的那条：score=%v err=%v", dup, err)
	}
	if got, _ := d.GetCVE(ctx, "CVE-2024-0001"); got.EPSS != 0.9 || got.EPSSPercentile != 0.99 {
		t.Fatalf("EPSS 分数没读到：%+v", got)
	}
	if got, _ := d.GetCVE(ctx, "CVE-2024-0002"); got.EPSS != 0 {
		t.Fatalf("没有分数的应当是 0：%+v", got)
	}
	counts, err := d.CVECounts(ctx)
	if err != nil || counts.Total != 2 || counts.KEV != 2 || counts.EPSSRows != 2 || counts.EPSSAt == nil || !counts.EPSSAt.Equal(at) {
		t.Fatalf("计数不对：%+v %v", counts, err)
	}
	if err := d.ApplyEPSS(ctx, nil, at.Add(time.Hour)); err != nil {
		t.Fatalf("空批应当什么都不做：%v", err)
	}
	if got, _ := d.GetCVE(ctx, "CVE-2024-0001"); got.EPSS != 0.9 {
		t.Fatalf("空批之后表里的分数应当原样保留：%+v", got)
	}
	// 整体替换：新一期里没有第 1 条，它的分数就没了。
	if err := d.ApplyEPSS(ctx, []vulnintel.EPSSRow{{CVE: "CVE-2024-0002", Score: 0.1, Percentile: 0.2}}, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.GetCVE(ctx, "CVE-2024-0001"); got.EPSS != 0 {
		t.Fatalf("EPSS 应当整体替换，第 1 条的分数应当没了：%+v", got)
	}
	if got, _ := d.GetCVE(ctx, "CVE-2024-0002"); got.EPSS != 0.1 || got.EPSSPercentile != 0.2 {
		t.Fatalf("第 2 条的新分数没读到：%+v", got)
	}
}

// TestApplyEPSSWritesEveryChunk：一期的行数比分块大时分几块写，块与块的交界上不能丢行、也不能重行。
func TestApplyEPSSWritesEveryChunk(t *testing.T) {
	d := vulnintelTestDB(t)
	ctx := t.Context()

	n := 2*epssChunk + 5
	rows := make([]vulnintel.EPSSRow, 0, n)
	for i := range n {
		rows = append(rows, vulnintel.EPSSRow{CVE: "CVE-2024-" + strconv.Itoa(10000+i), Score: float64(i%100) / 100, Percentile: 0.5})
	}
	if err := d.ApplyEPSS(ctx, rows, time.Now()); err != nil {
		t.Fatal(err)
	}
	counts, err := d.CVECounts(ctx)
	if err != nil || counts.EPSSRows != n {
		t.Fatalf("EPSS 表应当正好 %d 行：%+v %v", n, counts, err)
	}
	// 每块的第一行和最后一行都在，分数也对。
	for _, i := range []int{0, epssChunk - 1, epssChunk, n - 1} {
		var score float64
		if err := d.QueryRow(`SELECT score FROM vulnintel.epss WHERE cve_id = $1`, rows[i].CVE).Scan(&score); err != nil || score != rows[i].Score {
			t.Fatalf("第 %d 行的分数不对：score=%v err=%v", i, score, err)
		}
	}
}

// TestSyncStateRoundTrip：每个源一行，写是 upsert；没写过的源返回 (nil, nil)；列表按源名排序。
func TestSyncStateRoundTrip(t *testing.T) {
	d := vulnintelTestDB(t)
	ctx := t.Context()

	if st, err := d.GetSyncState(ctx, "nvd"); err != nil || st != nil {
		t.Fatalf("没写过的源应当 (nil, nil)：%+v %v", st, err)
	}
	success := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	first := SyncState{Source: "nvd", Phase: "full_load", Cursor: json.RawMessage(`{"start":"1999-01-01","index":2000}`),
		Counts: json.RawMessage(`{"pages":1}`), LastSuccessAt: &success}
	if err := d.SetSyncState(ctx, first); err != nil {
		t.Fatal(err)
	}
	wantCursor := map[string]any{"start": "1999-01-01", "index": float64(2000)}
	wantCounts := map[string]any{"pages": float64(1)}
	got, err := d.GetSyncState(ctx, "nvd")
	if err != nil || got == nil || got.Phase != "full_load" || got.Source != "nvd" ||
		!reflect.DeepEqual(viJSON(t, got.Cursor), wantCursor) || !reflect.DeepEqual(viJSON(t, got.Counts), wantCounts) ||
		got.LastSuccessAt == nil || !got.LastSuccessAt.Equal(success) || got.UpdatedAt.IsZero() {
		t.Fatalf("读回来的同步状态不对：%+v %v", got, err)
	}
	second := SyncState{Source: "nvd", Phase: "error", LastError: "boom"}
	if err := d.SetSyncState(ctx, second); err != nil {
		t.Fatal(err)
	}
	if err := d.SetSyncState(ctx, SyncState{Source: "epss", Phase: "idle"}); err != nil {
		t.Fatal(err)
	}
	if got, err = d.GetSyncState(ctx, "nvd"); err != nil || got.Phase != "error" || got.LastError != "boom" ||
		string(got.Cursor) != "{}" || string(got.Counts) != "{}" || got.LastSuccessAt != nil {
		t.Fatalf("第二次写应当整行替换：%+v %v", got, err)
	}
	all, err := d.SyncStates(ctx)
	if err != nil || len(all) != 2 || all[0].Source != "epss" || all[1].Source != "nvd" {
		t.Fatalf("列表应当按源名排序、两行：%+v %v", all, err)
	}
}

// TestUpsertCVEsSkipsRejectedRecord：一页里有一条被 PostgreSQL 确定性拒收的记录（这里用
// NUL 字符——text 列存不了，SQLSTATE 22021）时，其余记录照常落库，坏的那条只记日志跳过，
// 不让整页回滚。否则同步层每轮都从同一个 startIndex 重试、每轮同样失败，NVD 同步永远
// 完不成（见 server/vulnintel_sync.go 的 pullWindow）。
func TestUpsertCVEsSkipsRejectedRecord(t *testing.T) {
	d := vulnintelTestDB(t)
	ctx := t.Context()

	good1 := viRecord("CVE-2024-0011", "good one", "nginx")
	bad := viRecord("CVE-2024-0012", "bad\x00summary")
	good2 := viRecord("CVE-2024-0013", "good two")

	ids, err := d.UpsertCVEs(ctx, []vulnintel.Record{good1, bad, good2})
	if err != nil {
		t.Fatalf("坏记录应被跳过而不是让整页失败：%v", err)
	}
	if !slices.Equal(ids, []string{"CVE-2024-0011", "CVE-2024-0013"}) {
		t.Fatalf("新插入的编号 = %v, want [CVE-2024-0011 CVE-2024-0013]", ids)
	}
	for _, id := range []string{"CVE-2024-0011", "CVE-2024-0013"} {
		if got, err := d.GetCVE(ctx, id); err != nil || got == nil {
			t.Fatalf("%s 应当已落库：%v %v", id, got, err)
		}
	}
	if got, err := d.GetCVE(ctx, "CVE-2024-0012"); err != nil || got != nil {
		t.Fatalf("被拒的那条不该在库里：%v %v", got, err)
	}
	// 好记录的产品索引要跟着写进去（保存点回滚不能把同事务里别的工作一起带走）。
	if keys := viProductKeys(t, d, "CVE-2024-0011"); !slices.Equal(keys, []string{"nginx"}) {
		t.Fatalf("产品索引 = %v, want [nginx]", keys)
	}
}

// TestUpsertCVEsIndexesNormalizedVersionConstraints：NVD 响应里版本约束掺了 NUL（configurations
// 的区间上下沿、affected 的 lessThan / 版本串）时，归一 → 落库整条路都要走得通。约束写进
// cve_products.ranges（jsonb 列），json.Marshal 把 NUL 编成 \u0000 转义、jsonb 明确拒收
// （SQLSTATE 22P05）；那一句 INSERT 在逐条保存点**之外**，失败会让整页回滚、同步层每轮从同一
// startIndex 重试，NVD 同步永远完不成。所以归一阶段必须把约束里的控制字符清掉。
func TestUpsertCVEsIndexesNormalizedVersionConstraints(t *testing.T) {
	d := vulnintelTestDB(t)
	ctx := t.Context()

	page, err := vulnintel.NormalizeNVD([]byte(nvdHostileVersionConstraints))
	if err != nil {
		t.Fatalf("NormalizeNVD: %v", err)
	}
	if len(page.Records) != 1 {
		t.Fatalf("Records = %d, want 1", len(page.Records))
	}
	if _, err := d.UpsertCVEs(ctx, page.Records); err != nil {
		t.Fatalf("版本约束里的控制字符不该让整页失败：%v", err)
	}
	got, err := d.GetCVE(ctx, "CVE-2024-8888")
	if err != nil || got == nil {
		t.Fatalf("GetCVE: %v %v", got, err)
	}
	if len(got.Constraints) == 0 {
		t.Fatal("产品索引应当写进去了（约束读不回来）")
	}
	var sawRange bool
	for _, c := range got.Constraints {
		for _, r := range c.Rules {
			if r.Op == "range" && strings.Contains(r.Start, "1.2") && strings.Contains(r.End, "4.5") {
				sawRange = true
			}
			if strings.ContainsRune(r.Start, 0) || strings.ContainsRune(r.End, 0) || strings.ContainsRune(r.Raw, 0) {
				t.Fatalf("约束里还留着 NUL：%+v", r)
			}
		}
	}
	if !sawRange {
		t.Fatalf("区间约束没读回来：%+v", got.Constraints)
	}
}

// nvdHostileVersionConstraints 是一页版本约束里带 NUL 的 NVD 响应（与 vulnintel 包的
// nvdHostileVersions 同一形态；这里要的是整条「归一 → 落库」路径）。
const nvdHostileVersionConstraints = `{"totalResults": 1, "resultsPerPage": 1, "startIndex": 0, "vulnerabilities": [{"cve": {
  "id": "CVE-2024-8888",
  "published": "2024-05-01T00:00:00.000", "lastModified": "2024-05-02T00:00:00.000",
  "vulnStatus": "Analyzed",
  "descriptions": [{"lang": "en", "value": "version constraints carry control chars"}],
  "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true,
    "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
    "versionStartIncluding": "1.2\u00003", "versionEndExcluding": "4.5\u0001"}]}]}],
  "affected": [{"affectedData": [{"vendor": "acme", "product": "gadget", "versions": [
    {"version": "0", "status": "affected", "lessThan": "9.9\u0000z"},
    {"version": "2.0\u0000a", "status": "affected"}
  ]}]}]
}}]}`
