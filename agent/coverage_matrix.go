package agent

import (
	"encoding/json"
	"sort"

	"github.com/Autumn-27/artex/db"
)

// 覆盖率矩阵（asset × dimension）：回答「哪类资产的哪种打法还没人去看过」。
// 读的时候现算、从不落库——它只是范围内的资产、意图、漏洞三个只读视图的另一种摆法。

// CoverageCounts is one row of the matrix: how many assets sit in each status.
type CoverageCounts struct {
	Total     int `json:"total"`
	Untested  int `json:"untested"`
	Open      int `json:"open"`
	Running   int `json:"running"`
	Done      int `json:"done"`
	ZeroYield int `json:"zero_yield"`
	Finding   int `json:"finding"`
}

// CoverageCell is one asset-type × dimension aggregate.
type CoverageCell struct {
	AssetType string `json:"asset_type"`
	Dimension string `json:"dimension"`
	CoverageCounts
	Samples []string `json:"samples,omitempty"` // 未测资产的几个样本标签
}

// CoverageDimensionSummary is per-dimension coverage across all asset types.
type CoverageDimensionSummary struct {
	Dimension string `json:"dimension"`
	Label     string `json:"label"`
	CoverageCounts
}

// CoverageGap is a ranked untested cell: where a dispatched intent would add the most.
type CoverageGap struct {
	Dimension string   `json:"dimension"`
	Label     string   `json:"label"`
	AssetType string   `json:"asset_type"`
	Untested  int      `json:"untested"`
	Samples   []string `json:"samples,omitempty"`
	Score     float64  `json:"score"`
}

// CoverageMatrix is the single source of truth for "what has been tested by
// asset × dimension" for one task. 未测 is not a verdict: it only says nobody
// has looked yet.
type CoverageMatrix struct {
	Assets         int                        `json:"assets"`
	Tested         int                        `json:"tested"`
	InProgress     int                        `json:"in_progress"`
	UntestedAssets int                        `json:"untested_assets"`
	Findings       int                        `json:"findings"`
	Cells          []CoverageCell             `json:"cells"`
	ByDimension    []CoverageDimensionSummary `json:"by_dimension"`
	TopGaps        []CoverageGap              `json:"top_gaps"`
}

const (
	coverageGapCap    = 8 // 缺口排名最多列几个格子
	coverageSampleCap = 3 // 每个未测格子最多带几个资产标签
)

// assetTypeWeight ranks asset types in the gap score: the closer to where a
// request actually lands, the more an untested cell there matters.
var assetTypeWeight = map[string]float64{
	"service":     3,
	"endpoint":    3,
	"app":         2,
	"subdomain":   2,
	"root_domain": 1,
	"ip":          1,
}

// intentCoverageStatus maps an intent's state to the status of the asset ×
// dimension cell it covers: a finished intent counts as done when it yielded
// something and as zero_yield when it did not.
func intentCoverageStatus(state string, yields int) string {
	switch state {
	case "running":
		return "running"
	case "open", "paused":
		return "open"
	case "done", "blocked", "exhausted", "stopped":
		if yields > 0 {
			return "done"
		}
		return "zero_yield"
	}
	return ""
}

// coverageStatusRank orders cell statuses when several intents share a cell.
// running > open > done > zero_yield: a direction that produced something once
// is more informative than one that never did.
func coverageStatusRank(status string) int {
	switch status {
	case "running":
		return 4
	case "open":
		return 3
	case "done":
		return 2
	case "zero_yield":
		return 1
	}
	return 0
}

type coverageIntentView struct {
	rec       db.CoverageIntentRecord
	dimension string
}

// coverageCellAgg accumulates one asset-type × dimension cell while the assets are walked.
type coverageCellAgg struct {
	CoverageCounts
	samples []string
}

// count adds one asset to the status's bucket.
func (c *coverageCellAgg) count(status string) {
	switch status {
	case "untested":
		c.Untested++
	case "open":
		c.Open++
	case "running":
		c.Running++
	case "done":
		c.Done++
	case "zero_yield":
		c.ZeroYield++
	case "finding":
		c.Finding++
	}
}

// add sums another row into this one.
func (c *CoverageCounts) add(other CoverageCounts) {
	c.Untested += other.Untested
	c.Open += other.Open
	c.Running += other.Running
	c.Done += other.Done
	c.ZeroYield += other.ZeroYield
	c.Finding += other.Finding
}

func cellKey(assetType, dimension string) string { return assetType + "\x00" + dimension }

// coverageIntentDimension is the intent's dimension: explicit in the payload if
// the planner gave one, otherwise inferred from the summary; 未分类 when neither works.
func coverageIntentDimension(payload json.RawMessage) string {
	var p struct {
		Dimension string `json:"dimension"`
		Summary   string `json:"summary"`
		Title     string `json:"title"`
	}
	_ = json.Unmarshal(payload, &p)
	summary := p.Summary
	if summary == "" {
		summary = p.Title
	}
	if d := IntentDimension(p.Dimension, summary); d != "" {
		return d
	}
	return DimOther
}

// coverageFindingDimension is the dimension a finding belongs to, judged by its
// class, name and summary (未分类 when that tells nothing).
func coverageFindingDimension(f db.CoverageFindingRecord) string {
	if d := IntentDimension("", f.Vulnclass+" "+f.Name+" "+f.Summary); d != "" {
		return d
	}
	return DimOther
}

// matrixBuilder walks the assets once, accumulating the asset-type × dimension
// cells; collect then turns them into the sorted lists.
type matrixBuilder struct {
	m     *CoverageMatrix
	order []string
	cells map[string]*coverageCellAgg
}

func newMatrixBuilder(assets []db.CoverageScopeAsset) *matrixBuilder {
	return &matrixBuilder{
		m: &CoverageMatrix{
			Assets: len(assets),
			Cells:  []CoverageCell{}, ByDimension: []CoverageDimensionSummary{}, TopGaps: []CoverageGap{},
		},
		order: DimensionOrder(),
		cells: map[string]*coverageCellAgg{},
	}
}

// addAsset folds one in-scope asset into the asset-level counts and its cells.
func (b *matrixBuilder) addAsset(
	a db.CoverageScopeAsset,
	intents []coverageIntentView,
	findings []db.CoverageFindingRecord,
) {
	terminal, active := false, false
	for _, iv := range intents {
		active = active || iv.rec.State == "running" || iv.rec.State == "open" || iv.rec.State == "paused"
		terminal = terminal || db.IntentIsTerminal(iv.rec.State)
	}
	switch {
	case a.Tested || len(findings) > 0 || terminal:
		b.m.Tested++
	case active:
		b.m.InProgress++
	default:
		b.m.UntestedAssets++
	}

	findingDims := map[string]bool{}
	for _, f := range findings {
		findingDims[coverageFindingDimension(f)] = true
	}
	// 同一格子里几条意图取最好的状态。
	best := map[string]string{}
	for _, iv := range intents {
		status := intentCoverageStatus(iv.rec.State, iv.rec.Yields)
		if coverageStatusRank(status) > coverageStatusRank(best[iv.dimension]) {
			best[iv.dimension] = status
		}
	}
	for _, dim := range b.order {
		agg := b.cells[cellKey(a.Type, dim)]
		if agg == nil {
			agg = &coverageCellAgg{}
			b.cells[cellKey(a.Type, dim)] = agg
		}
		agg.Total++
		status := best[dim]
		if findingDims[dim] {
			status = "finding"
		}
		if status == "" {
			status = "untested"
			if len(agg.samples) < coverageSampleCap {
				agg.samples = append(agg.samples, a.Label)
			}
		}
		agg.count(status)
	}
}

// collect builds the sorted cell list, the per-dimension summary and the ranked gaps.
func (b *matrixBuilder) collect(assets []db.CoverageScopeAsset) *CoverageMatrix {
	types := map[string]bool{}
	for _, a := range assets {
		types[a.Type] = true
	}
	typeList := make([]string, 0, len(types))
	for typ := range types {
		typeList = append(typeList, typ)
	}
	sort.Strings(typeList)

	for _, typ := range typeList {
		for _, dim := range b.order {
			if agg := b.cells[cellKey(typ, dim)]; agg != nil {
				b.m.Cells = append(b.m.Cells, CoverageCell{
					AssetType: typ, Dimension: dim, CoverageCounts: agg.CoverageCounts,
					Samples: append([]string{}, agg.samples...),
				})
			}
		}
	}
	for _, dim := range b.order {
		summary := CoverageDimensionSummary{
			Dimension: dim, Label: DimensionLabel(dim), CoverageCounts: CoverageCounts{Total: len(assets)},
		}
		for _, typ := range typeList {
			if agg := b.cells[cellKey(typ, dim)]; agg != nil {
				summary.add(agg.CoverageCounts)
			}
		}
		b.m.ByDimension = append(b.m.ByDimension, summary)
	}
	for _, typ := range typeList {
		for _, dim := range b.order {
			agg := b.cells[cellKey(typ, dim)]
			// 未分类不进排名：没法给「不知道是什么」的方向派活。
			if agg == nil || agg.Untested == 0 || !IsCoverageDimension(dim) {
				continue
			}
			b.m.TopGaps = append(b.m.TopGaps, CoverageGap{
				Dimension: dim, Label: DimensionLabel(dim), AssetType: typ,
				Untested: agg.Untested, Samples: append([]string{}, agg.samples...),
				Score: float64(agg.Untested) * assetTypeWeight[typ] * DimensionWeight(dim),
			})
		}
	}
	sort.SliceStable(b.m.TopGaps, func(i, j int) bool {
		a, c := b.m.TopGaps[i], b.m.TopGaps[j]
		switch {
		case a.Score != c.Score:
			return a.Score > c.Score
		case a.Untested != c.Untested:
			return a.Untested > c.Untested
		default:
			return a.Dimension < c.Dimension
		}
	})
	if len(b.m.TopGaps) > coverageGapCap {
		b.m.TopGaps = b.m.TopGaps[:coverageGapCap]
	}
	return b.m
}

// BuildCoverageMatrix is pure: assets in scope, intents with anchors and
// yields, findings with assets → per-cell status counts and ranked gaps.
func BuildCoverageMatrix(
	assets []db.CoverageScopeAsset,
	intents []db.CoverageIntentRecord,
	findings []db.CoverageFindingRecord,
) *CoverageMatrix {
	b := newMatrixBuilder(assets)
	b.m.Findings = len(findings)
	if len(assets) == 0 {
		return b.m
	}
	scope := make(map[int64]bool, len(assets))
	for _, a := range assets {
		scope[a.ID] = true
	}
	intentsByAsset := map[int64][]coverageIntentView{}
	for _, it := range intents {
		v := coverageIntentView{rec: it, dimension: coverageIntentDimension(it.Payload)}
		for _, id := range it.AssetIDs {
			if scope[id] {
				intentsByAsset[id] = append(intentsByAsset[id], v)
			}
		}
	}
	findingsByAsset := map[int64][]db.CoverageFindingRecord{}
	for _, f := range findings {
		for _, id := range f.AssetIDs {
			if scope[id] {
				findingsByAsset[id] = append(findingsByAsset[id], f)
			}
		}
	}
	for _, a := range assets {
		b.addAsset(a, intentsByAsset[a.ID], findingsByAsset[a.ID])
	}
	return b.collect(assets)
}

// CoverageMatrixForTask fetches the three sources and builds the matrix. Any
// data-source failure yields nil: coverage is advisory and never blocks a task.
func CoverageMatrixForTask(as *db.AssetStore, ts *db.ExplorationStore, taskID int64) *CoverageMatrix {
	if as == nil || ts == nil || taskID <= 0 {
		return nil
	}
	assets, err := as.ScopeAssetsWithSources(taskID)
	if err != nil {
		return nil
	}
	intents, err := ts.CoverageIntentsForTask(taskID)
	if err != nil {
		return nil
	}
	findings, err := ts.CoverageFindingsForTask(taskID)
	if err != nil {
		return nil
	}
	return BuildCoverageMatrix(assets, intents, findings)
}

// coverageMatrix is the ToolSet-bound convenience wrapper (nil when this
// ToolSet has no task or store).
func (t *ToolSet) coverageMatrix() *CoverageMatrix {
	if t == nil || t.as == nil || t.ts == nil || t.taskID <= 0 {
		return nil
	}
	return CoverageMatrixForTask(t.as, t.ts, t.taskID)
}

// CoverageMatrixOverview is the matrix the way the planner's situation carries
// it: the headline counts, the per-dimension rows and the ranked gaps — no
// per-cell detail (that is the UI's business and would cost tokens every round).
type CoverageMatrixOverview struct {
	Assets         int                        `json:"assets"`
	Tested         int                        `json:"tested"`
	InProgress     int                        `json:"in_progress"`
	UntestedAssets int                        `json:"untested_assets"`
	Findings       int                        `json:"findings"`
	ByDimension    []CoverageDimensionSummary `json:"by_dimension"`
	TopGaps        []CoverageGap              `json:"top_gaps"`
	Note           string                     `json:"note"`
}

// coverageMatrixNote spells out what the statuses mean so nobody reads 未测 as a verdict.
const coverageMatrixNote = "资产 × 维度的测试覆盖：by_dimension 是各维度的状态计数（untested 未测 / open 待跑 / running 在跑 / done 有产出 / zero_yield 跑过但什么都没留下 / finding 有漏洞），top_gaps 是未测最多的格子。未测不等于有漏洞，只说明还没有人去看；零产出的方向再派之前先看 reflections 里的教训。"

// Overview is the planner-facing cut of the matrix.
func (m *CoverageMatrix) Overview() CoverageMatrixOverview {
	return CoverageMatrixOverview{
		Assets:         m.Assets,
		Tested:         m.Tested,
		InProgress:     m.InProgress,
		UntestedAssets: m.UntestedAssets,
		Findings:       m.Findings,
		ByDimension:    m.ByDimension,
		TopGaps:        m.TopGaps,
		Note:           coverageMatrixNote,
	}
}
