package server

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/poc"
)

// 本文件是「资产指纹 → 产品词 → 本地 PoC 库」共用的检索口径：fofa_scout 的测绘意图收尾时查
// （fofa_scout_poc.go），retester 建复测上下文时也查（finding_retest_poc.go）。
// 资产指纹（assets.technologies）带版本号、大小写和分隔符都不统一（"Tomcat 8.5.38"、
// "Apache-Tomcat"、"nginx/1.25.3"），PoC 库的产品名又是另一套写法（nuclei 模板取 cpe 的产品段，
// 如 "tomcat"、"spring_boot"；手工录入的是自由文本），整串拿去 LIKE 命中不了——所以两边都拆成词元再比。

const (
	// productTokenMinRunes 是词元的最短长度：短于它的（"js"、"ui"）与下面的泛词都不拿去检索。
	productTokenMinRunes = 3
	// productFetchLimit 是每个词元一次最多取回多少条：库里按更新时间排序，取回来还要再按词元规则筛一遍，
	// 多取一些，免得相关的条目被后来筛掉的挤出局。
	productFetchLimit = 12
	// productMaxTokens 是一次预查最多发多少次检索（各产品词的词元去重后计数）。
	productMaxTokens = 30
)

// productGenericTokens 是指纹里常见、但不指明产品的词。
var productGenericTokens = map[string]bool{
	"spa": true, "ssr": true, "static": true, "default": true, "page": true, "gateway": true, "api": true,
	"ui": true, "cdn": true, "cloud": true, "web": true, "www": true, "server": true, "html": true, "version": true,
}

// productTerm 是一个拿去检索本地 PoC 库的产品词。
type productTerm struct {
	Label  string   // 归一后的产品名，给人和模型看（"tomcat"、"spring boot"）
	Tokens []string // 小写词元，每个都查一次库
}

// productHit 是一个产品词在本地 PoC 库里命中的条目。
type productHit struct {
	Term    productTerm
	Entries []*poc.Entry
}

// productTokens 把一段文本拆成小写词元：字母 / 数字连在一起算一个词，其余都当分隔符；去掉结尾的
// 版本数字（"vue2" → "vue"）、纯数字（"8.5.38"）、短词和泛词，重复的只留一个。
// 指纹与 PoC 的产品名用同一个函数拆，两边才比得上。
func productTokens(s string) []string {
	tokens := []string{}
	seen := map[string]bool{}
	var b strings.Builder
	flush := func() {
		if b.Len() == 0 {
			return
		}
		token := strings.ToLower(strings.TrimRight(b.String(), "0123456789"))
		b.Reset()
		if utf8.RuneCountInString(token) < productTokenMinRunes || productGenericTokens[token] || seen[token] {
			return
		}
		seen[token] = true
		tokens = append(tokens, token)
	}
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			continue
		}
		flush()
	}
	flush()
	return tokens
}

// productTerms 把资产指纹归一成产品词，最多 max 个、按出现的先后。同一个词元集合只留一个
// （"nginx"、"Nginx"、"nginx/1.25.3" 并成一个）；词元是另一个的超集时也并掉——
// "Apache-Tomcat" 并入 "Tomcat"，因为「产品名包含这个词元」判命中比「包含全部词元」准。
func productTerms(technologies []string, max int) []productTerm {
	all := []productTerm{}
	for _, technology := range technologies {
		if tokens := productTokens(technology); len(tokens) > 0 {
			all = append(all, productTerm{Label: strings.Join(tokens, " "), Tokens: tokens})
		}
	}
	out := []productTerm{}
	for i, a := range all {
		redundant := false
		for j, b := range all {
			switch {
			case i > j && slices.Equal(a.Tokens, b.Tokens): // 词元完全相同：留最先出现的那个
				redundant = true
			case len(a.Tokens) > len(b.Tokens) && containsAll(a.Tokens, b.Tokens): // a 是 b 的超集：留词元更少的 b
				redundant = true
			}
			if redundant {
				break
			}
		}
		if redundant {
			continue
		}
		out = append(out, a)
		if len(out) == max {
			break
		}
	}
	return out
}

// containsAll 报告 set 是否包含 subset 的全部元素。
func containsAll(set, subset []string) bool {
	for _, s := range subset {
		if !slices.Contains(set, s) {
			return false
		}
	}
	return true
}

// productMatches 报告 PoC 的 product 算不算命中产品词：两边都拆成词元，要有交集，且任何一边是另一边
// 的子集——"tomcat" 命中带厂商前缀的 "apache tomcat"，手工录入的 "Apache Tomcat" 也命中 "tomcat"；
// "apache_airflow" 与 "apache tomcat" 各有对方没有的词元，不算；"javascript" 只是 "java" 的子串，也不算。
func productMatches(term productTerm, product string) bool {
	tokens := productTokens(product)
	if len(tokens) == 0 {
		return false
	}
	overlaps := slices.ContainsFunc(term.Tokens, func(t string) bool { return slices.Contains(tokens, t) })
	return overlaps && (containsAll(term.Tokens, tokens) || containsAll(tokens, term.Tokens))
}

// lookupProductPocs 逐词元查本地 PoC 库（只取启用的、档位可见的类别），把命中归到各产品词下，每个
// 产品词最多 perTerm 条。返回的产品词与入参同序，没有命中的 Entries 为空；counts 记每个词元查到几条
// （含后面被词元规则筛掉的）。任何一次查库出错都整体报错，不返回半截结果。
func lookupProductPocs(ctx context.Context, reader pocReader, terms []productTerm, perTerm int) ([]productHit, []pocLookupCount, error) {
	var tokens []string
	seen := map[string]bool{}
	for _, term := range terms {
		for _, token := range term.Tokens {
			if seen[token] {
				continue
			}
			seen[token] = true
			if len(tokens) == productMaxTokens {
				break
			}
			tokens = append(tokens, token)
		}
	}
	enabled := true
	categories := pocVisibleCategories(ctx)
	byToken := map[string][]*poc.Entry{}
	counts := []pocLookupCount{}
	for _, token := range tokens {
		entries, total, err := reader.SearchPocs(ctx, db.PocFilter{
			Product: token, Categories: categories, Enabled: &enabled, Limit: productFetchLimit,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("按产品词 %s 查本地 PoC 库出错: %w", token, err)
		}
		byToken[token] = entries
		counts = append(counts, pocLookupCount{Term: "product:" + token, Hits: total})
	}
	hits := make([]productHit, 0, len(terms))
	for _, term := range terms {
		hit := productHit{Term: term, Entries: []*poc.Entry{}}
		added := map[int64]bool{}
		for _, token := range term.Tokens {
			if len(hit.Entries) == perTerm {
				break
			}
			for _, e := range byToken[token] {
				if e == nil || added[e.ID] || !productMatches(term, e.Product) {
					continue
				}
				added[e.ID] = true
				hit.Entries = append(hit.Entries, e)
				if len(hit.Entries) == perTerm {
					break
				}
			}
		}
		hits = append(hits, hit)
	}
	return hits, counts, nil
}
