package server

import (
	"context"
	"log"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/poc"
)

// 本文件是「retester 复测时先查库」的落点：建复测上下文时按本漏洞的 CVE / 产品 / 漏洞类从本地 PoC 库
// 预查一遍，把条目随上下文一起给 retester（它自己也有 search_poc，可以取全文或换词再查）。
// 预查只带库里的元数据，不替 retester 下结论；查库出错不挡上下文（poc_lookup.error 里写一句固定的
// 话，库的原始错误只进日志）。

// pocLookupFailure 是查库出错时写进 poc_lookup.error 的话。库的原始错误（表名、SQL、驱动报错）只进
// 日志，不随上下文给 retester——与 add_poc / search_poc 同一口径。
const pocLookupFailure = "查本地 PoC 库出错，没有预查结果（详见服务端日志）"

const (
	// 预查的规模上限：一次上下文调用只做十几次小查询、带几条元数据。
	retestPocMaxCVEs     = 5
	retestPocMaxProducts = 8
	retestPocPerTerm     = 3
	retestPocMaxResults  = 8
	// retestPocVulnClassRunes 是漏洞类拿去当检索词时的长度上限（存储层对检索词另有上限，超了整条查询报错）。
	retestPocVulnClassRunes = 200
)

// pocCandidate 是预查出来的一条 PoC 的元数据。不带正文：全文由 retester 用 search_poc(id=…) 取。
type pocCandidate struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	CVE       []string `json:"cve"`
	Product   string   `json:"product"`
	Severity  string   `json:"severity"`
	Category  string   `json:"category"`
	Verified  bool     `json:"verified"`
	MatchedBy string   `json:"matched_by"` // 带出它的最具体的那个检索词：cve:… / product:… / vuln_class:…
}

// pocLookupCount 是一个检索词在库里命中了几条（含没进结果的）。
type pocLookupCount struct {
	Term string `json:"term"`
	Hits int    `json:"hits"`
}

// pocLookup 记这次预查查了什么、结果如何；给模型与排障的人看。
type pocLookup struct {
	CVEs      []string         `json:"cves"`
	Products  []string         `json:"products"`
	VulnClass string           `json:"vuln_class"`
	Counts    []pocLookupCount `json:"counts"`
	Error     string           `json:"error,omitempty"`
}

// leadingCVEs 取文本里出现的前 max 个 CVE 编号。抽取归 poc 包（入库解析用的就是它，两处不各留
// 一套正则），这里只按调用方的规模截断。
func leadingCVEs(max int, texts ...string) []string {
	cves := poc.ExtractCVEs(texts...)
	if len(cves) > max {
		cves = cves[:max]
	}
	return cves
}

// findRetestPocCandidates 按本漏洞的 CVE、关联资产上的产品（指纹归一成产品词，见 poc_product.go）与漏洞类
// 预查本地 PoC 库。CVE 最具体、排最前，其次产品，最后漏洞类；同一条被多个词命中只留一次、记最具体的那个词。
// 只取启用的条目，类别按 ctx 上的档位（没挂档位就不限）。
func findRetestPocCandidates(ctx context.Context, reader pocReader, f *db.DBFinding, technologies []string) ([]pocCandidate, pocLookup) {
	lookup := pocLookup{CVEs: []string{}, Products: []string{}, Counts: []pocLookupCount{}}
	if f == nil {
		return []pocCandidate{}, lookup
	}
	lookup.CVEs = leadingCVEs(retestPocMaxCVEs, f.Name, f.VulnClass, f.Summary, f.Evidence, f.Report)
	products := productTerms(technologies, retestPocMaxProducts)
	for _, term := range products {
		lookup.Products = append(lookup.Products, term.Label)
	}
	lookup.VulnClass = truncateRunes(strings.TrimSpace(f.VulnClass), retestPocVulnClassRunes)

	enabled := true
	categories := pocVisibleCategories(ctx)
	out := []pocCandidate{}
	index := map[int64]int{} // PoC 编号 → 在 out 里的位置
	// add 追加一条候选；已经被更具体的词带出来的不重复加。
	add := func(e *poc.Entry, matchedBy string) {
		if e == nil {
			return
		}
		if _, ok := index[e.ID]; ok {
			return
		}
		if len(out) == retestPocMaxResults {
			return
		}
		index[e.ID] = len(out)
		out = append(out, newPocCandidate(e, matchedBy))
	}
	for _, cve := range lookup.CVEs {
		entries, total, err := reader.SearchPocs(ctx, db.PocFilter{CVE: cve, Categories: categories, Enabled: &enabled, Limit: retestPocPerTerm})
		if err != nil {
			log.Printf("[retest-poc] finding %d 按 cve:%s 查本地 PoC 库出错: %v", f.ID, cve, err)
			lookup.Error = pocLookupFailure
			return out, lookup
		}
		lookup.Counts = append(lookup.Counts, pocLookupCount{Term: "cve:" + cve, Hits: total})
		for _, e := range entries {
			add(e, "cve:"+cve)
		}
	}
	if len(products) > 0 {
		hits, counts, err := lookupProductPocs(ctx, reader, products, retestPocPerTerm)
		if err != nil {
			log.Printf("[retest-poc] finding %d 按产品查本地 PoC 库出错: %v", f.ID, err)
			lookup.Error = pocLookupFailure
			return out, lookup
		}
		lookup.Counts = append(lookup.Counts, counts...)
		for _, hit := range hits {
			for _, e := range hit.Entries {
				add(e, "product:"+hit.Term.Label)
			}
		}
	}
	if lookup.VulnClass != "" {
		entries, total, err := reader.SearchPocs(ctx, db.PocFilter{Query: lookup.VulnClass, Categories: categories, Enabled: &enabled, Limit: retestPocPerTerm})
		if err != nil {
			log.Printf("[retest-poc] finding %d 按 vuln_class:%s 查本地 PoC 库出错: %v", f.ID, lookup.VulnClass, err)
			lookup.Error = pocLookupFailure
			return out, lookup
		}
		lookup.Counts = append(lookup.Counts, pocLookupCount{Term: "vuln_class:" + lookup.VulnClass, Hits: total})
		for _, e := range entries {
			add(e, "vuln_class:"+lookup.VulnClass)
		}
	}
	return out, lookup
}

func newPocCandidate(e *poc.Entry, matchedBy string) pocCandidate {
	cve := e.CVE
	if cve == nil {
		cve = []string{}
	}
	return pocCandidate{
		ID:        e.ID,
		Name:      e.Name,
		CVE:       cve,
		Product:   e.Product,
		Severity:  e.Severity,
		Category:  e.Category,
		Verified:  e.Verified,
		MatchedBy: matchedBy,
	}
}

// retestPocLookup 给一次复测预查本地 PoC 库：先取漏洞关联资产上的产品，再按 CVE / 产品 / 漏洞类查。
// 原任务的档位读不出时不预查——宁可不给候选，也不把该档位看不到的类别漏给 retester；原因只进
// 日志，poc_lookup.error 里留一句固定的话。
func (s *Server) retestPocLookup(ctx context.Context, f *db.DBFinding, profileErr error) ([]pocCandidate, pocLookup) {
	empty := pocLookup{CVEs: []string{}, Products: []string{}, Counts: []pocLookupCount{}}
	findingID := int64(0)
	if f != nil {
		findingID = f.ID
	}
	if profileErr != nil {
		log.Printf("[retest-poc] finding %d 读不到原任务的档位，没有预查本地 PoC 库: %v", findingID, profileErr)
		empty.Error = "读不到原任务的档位，没有预查本地 PoC 库"
		return []pocCandidate{}, empty
	}
	if f == nil {
		return []pocCandidate{}, empty
	}
	var technologies []string
	if len(f.AssetIDs) > 0 {
		assets, err := s.m.pg.Assets().GetByIDs(f.AssetIDs)
		if err != nil {
			log.Printf("[retest-poc] finding %d 读漏洞关联的资产失败: %v", findingID, err)
			empty.Error = "读漏洞关联的资产失败，没有预查本地 PoC 库"
		}
		for _, a := range assets {
			technologies = append(technologies, a.Technologies...)
		}
	}
	candidates, lookup := findRetestPocCandidates(ctx, s.m.pg, f, technologies)
	if lookup.Error == "" {
		lookup.Error = empty.Error
	}
	return candidates, lookup
}

// retestPocNextStep 是给 retester 的下一步提示，随上下文一起返回：老库里可编辑的提示词不会自动更新，
// 所以「先查库」的口径放在工具返回里，模型每次读上下文都能看到。
func retestPocNextStep(candidates []pocCandidate) string {
	if len(candidates) == 0 {
		return "本地 PoC 库没有预查到与本漏洞相关的条目（查了哪些词见 poc_lookup）：按原证据里的 PoC 做最小验证；需要别的 PoC 时可以自己用 search_poc 换词再查。"
	}
	return "poc_candidates 是按本漏洞的 CVE / 产品 / 漏洞类从本地 PoC 库预查出的条目：先用 search_poc(id=编号) 取全文，按库里的验证步骤做最小、针对性的验证；与本次漏洞对不上的不要硬套，按原证据复测。"
}
