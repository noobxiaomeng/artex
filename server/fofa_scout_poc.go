package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/poc"
)

// 本文件是「fofa_scout 的指纹 → 产品直接喂 search_poc」的落点：路由给 fofa_scout 的测绘意图收尾时，
// 把它登记的资产上的产品逐个查一遍本地 PoC 库，结果写成一条挂在意图下的事实（intent --yields--> fact），
// 赶在唤醒 planner 之前写好。做成确定性的代码而不是靠模型自觉：专属 slot 目前实际按普通 worker 的
// 提示词与工具绑定执行（agent/worker.go 写死 "worker"），给 fofa_scout 绑 search_poc、在它的提示词里
// 写纪律，要等那个缺陷修了才生效。

const (
	// scoutPocMaxProducts 是一次收尾最多查多少个产品词（按出现它的资产数排前面的优先）；两个预查共用。
	scoutPocMaxProducts = 20
	// scoutPocPerProduct 是每个产品词在事实里最多列几条。
	scoutPocPerProduct = 3
	// scoutPocMarker 是「测绘产品的本地 PoC」这条事实 payload 里的标记（记来源意图），也是「已经写过」的判据。
	scoutPocMarker = "poc_link"
)

// scoutRouted 报告一条意图是不是路由给 fofa_scout 的（add_intent 的 agent 参数落在 payload.agent）。
func scoutRouted(intent *db.Node) bool {
	if intent == nil || intent.Kind != db.KindIntent {
		return false
	}
	var payload struct {
		Agent string `json:"agent"`
	}
	if json.Unmarshal(intent.Payload, &payload) != nil {
		return false
	}
	return payload.Agent == FofaScoutAgentKey
}

// scoutProducts 是两个预查共用的前置：只管路由给 fofa_scout 的意图；这条意图下已经写过带 marker 的事实、
// 或资产上没有产品词，都返回 ok=false（调用方直接返回）。读库出错只记日志、同样返回 ok=false，不影响意图收尾。
// what 是这次预查的名字，只进日志。
func (e *Engine) scoutProducts(t *Task, intent *db.Node, marker, what string) (terms []productTerm, ok bool) {
	if !scoutRouted(intent) {
		return nil, false
	}
	linked, err := scoutFactLinked(t.Store, intent.ID, marker)
	if err != nil {
		log.Printf("[fofa_scout] task %s 意图 #%d 判断是否已预查过%s失败，本次不预查: %v", t.ID, intent.ID, what, err)
		return nil, false
	}
	if linked {
		return nil, false
	}
	technologies, err := t.Store.TechnologiesByNode(intent.ID, 0)
	if err != nil {
		log.Printf("[fofa_scout] task %s 意图 #%d 读资产指纹失败，没有预查%s: %v", t.ID, intent.ID, what, err)
		return nil, false
	}
	return productTerms(technologies, scoutPocMaxProducts), true
}

// scoutWriteFact 把预查结果写成一条挂在意图下的事实（intent --yields--> fact）并发一条文字活动；
// 写不进去只记日志，不影响意图收尾。what 是这类事实的名字，只进日志。
func scoutWriteFact(t *Task, intent *db.Node, payload map[string]any, emit func(db.Activity), what string) {
	id, err := t.Store.AddNode(db.KindFact, payload, 5, "confirmed", FofaScoutAgentKey, nil)
	if err != nil {
		log.Printf("[fofa_scout] task %s 意图 #%d 写「%s」事实失败: %v", t.ID, intent.ID, what, err)
		return
	}
	if err := t.Store.Link(intent.ID, db.RelYields, id); err != nil {
		log.Printf("[fofa_scout] task %s 意图 #%d 关联事实 #%d 失败: %v", t.ID, intent.ID, id, err)
	}
	if emit != nil {
		summary, _ := payload["summary"].(string)
		detail, _ := payload["detail"].(string)
		emit(db.Activity{Kind: "text", Summary: summary, Detail: detail})
	}
}

// linkScoutPocs 给路由给 fofa_scout 的意图预查本地 PoC 库（全没命中也写一条否定事实，省得后面反复查）。
// 已经写过的不重复写；资产上没有产品词、或读库出错时只记日志，不影响意图收尾。
func (e *Engine) linkScoutPocs(ctx context.Context, t *Task, intent *db.Node, emit func(db.Activity)) {
	terms, ok := e.scoutProducts(t, intent, scoutPocMarker, "本地 PoC 库")
	if !ok || len(terms) == 0 {
		return
	}
	hits, _, err := lookupProductPocs(ctx, e.m.pg, terms, scoutPocPerProduct)
	if err != nil {
		log.Printf("[fofa_scout] task %s 意图 #%d 预查本地 PoC 库失败: %v", t.ID, intent.ID, err)
		return
	}
	payload := scoutPocFact(hits)
	payload[scoutPocMarker] = map[string]any{"intent_id": intent.ID, "version": 1}
	scoutWriteFact(t, intent, payload, emit, "测绘产品的本地 PoC")
}

// scoutFactLinked 报告这条意图下有没有已经写过的、payload 里带某个标记的事实（两个预查各用自己的标记）。
func scoutFactLinked(store *db.ExplorationStore, intentID int64, marker string) (bool, error) {
	ids, err := store.FactsYielded(intentID)
	if err != nil || len(ids) == 0 {
		return false, err
	}
	nodes, err := store.NodesByIDs(ids)
	if err != nil {
		return false, err
	}
	for _, n := range nodes {
		var payload map[string]json.RawMessage
		if json.Unmarshal(n.Payload, &payload) == nil {
			if _, ok := payload[marker]; ok {
				return true, nil
			}
		}
	}
	return false, nil
}

// scoutPocFact 把查库结果写成事实的 payload（与 record_fact 同形：summary / detail / evidence / confidence）。
// 摘要自足——planner 的唤醒提示里只带事实编号，要点开才看得到正文；全文由模型自己用 search_poc(id=编号) 取。
func scoutPocFact(hits []productHit) map[string]any {
	productLines, hitSummaries, misses := []string{}, []string{}, []string{}
	hitCount := 0
	for _, hit := range hits {
		if len(hit.Entries) == 0 {
			misses = append(misses, hit.Term.Label)
			continue
		}
		refs := make([]string, 0, len(hit.Entries))
		productLines = append(productLines, hit.Term.Label)
		for _, e := range hit.Entries {
			refs = append(refs, "#"+strconv.FormatInt(e.ID, 10))
			productLines = append(productLines, "- #"+strconv.FormatInt(e.ID, 10)+" "+scoutPocLine(e))
		}
		hitCount += len(hit.Entries)
		hitSummaries = append(hitSummaries, fmt.Sprintf("%s %d 条（%s）", hit.Term.Label, len(hit.Entries), strings.Join(refs, "、")))
	}
	searched := make([]string, 0, len(hits))
	for _, hit := range hits {
		searched = append(searched, hit.Term.Label)
	}
	summary, detail := "", ""
	switch {
	case hitCount == 0:
		summary = fmt.Sprintf("本地 PoC 库没有这批测绘产品的 PoC（%d 个产品：%s）", len(misses), strings.Join(misses, "、"))
		detail = "查过的产品：" + strings.Join(searched, "、") +
			"\n本地库里都没有对应条目；需要 PoC 时改走联网检索或自行编写（add_poc），不必再查本地库。"
	default:
		summary = "测绘产品的本地 PoC：" + strings.Join(hitSummaries, "；")
		detail = "按资产指纹逐个产品检索本地 PoC 库的结果（全文用 search_poc(id=编号) 取）：\n" + strings.Join(productLines, "\n")
		if len(misses) > 0 {
			summary += "；本地库没有 PoC 的产品：" + strings.Join(misses, "、")
			detail += "\n本地库没有 PoC 的产品：" + strings.Join(misses, "、")
		}
	}
	return map[string]any{
		"summary":    summary,
		"detail":     detail,
		"evidence":   fmt.Sprintf("按这条意图登记的资产指纹逐个产品词检索本地 PoC 库（%d 个产品、%d 条命中）；只取启用的、本档位可见的类别，每个产品最多 %d 条。", len(hits), hitCount, scoutPocPerProduct),
		"confidence": "observed",
	}
}

// scoutPocLine 是事实里一条 PoC 的一行：名称与库里的元数据。
func scoutPocLine(e *poc.Entry) string {
	notes := []string{}
	if cve := strings.Join(e.CVE, "、"); cve != "" {
		notes = append(notes, "CVE："+cve)
	}
	if e.Category != "" {
		notes = append(notes, "类别 "+e.Category)
	}
	if e.Verified {
		notes = append(notes, "已验证")
	}
	if len(notes) == 0 {
		return e.Name
	}
	return e.Name + "（" + strings.Join(notes, "；") + "）"
}
