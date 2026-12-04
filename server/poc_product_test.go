package server

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unicode"

	"github.com/Autumn-27/artex/poc"
)

// 本文件的用例钉住「资产指纹 → 产品词 → 本地 PoC 库」的匹配口径：fofa_scout 的测绘意图收尾时查、
// retester 建复测上下文时也查，两边共用同一套。资产指纹带版本号、大小写与分隔符都不统一
// （"Tomcat 8.5.38"、"Apache-Tomcat"、"nginx/1.25.3"），PoC 库的产品名又是另一套写法
// （nuclei 模板取 cpe 的产品段，如 "tomcat"、"spring_boot"），整串拿去比命中不了。

func productLabels(terms []productTerm) []string {
	out := make([]string, 0, len(terms))
	for _, tm := range terms {
		out = append(out, tm.Label)
	}
	return out
}

func TestProductTerms(t *testing.T) {
	cases := []struct {
		name  string
		techs []string
		want  []string
	}{
		{
			name:  "带版本号的指纹只留产品名",
			techs: []string{"Tomcat 8.5.38", "nginx/1.25.3", "Jetty 9.4.31.v20200723"},
			want:  []string{"tomcat", "nginx", "jetty"},
		},
		{name: "大小写不同的并成一个", techs: []string{"nginx", "Nginx", "openresty", "OpenResty"}, want: []string{"nginx", "openresty"}},
		{name: "带厂商前缀的指纹按词元拆开", techs: []string{"Apache-Tomcat"}, want: []string{"apache tomcat"}},
		{name: "词元结尾的版本数字去掉", techs: []string{"Vue2", "PHP8", "Spring5"}, want: []string{"vue", "php", "spring"}},
		{
			name:  "泛词、短词、纯数字都不算产品",
			techs: []string{"static 404 upstream", "SPA", "Node.js", "JSON API gateway", "SRS 4.0.85(Leo)"},
			want:  []string{"upstream", "node", "json", "srs leo"},
		},
		{name: "中文与以数字开头的产品名保留", techs: []string{"通达OA", "3CX"}, want: []string{"通达oa", "3cx"}},
		{
			name:  "同一个小写词元的指纹并成一个（带版本的并入不带的）",
			techs: []string{"Tomcat", "Tomcat 8.5.38", "tomcat"},
			want:  []string{"tomcat"},
		},
		{
			name:  "词元是另一个的子集时只留子集那个，与出现先后无关",
			techs: []string{"Apache-Tomcat", "Tomcat", "F5-BIG-IP"},
			want:  []string{"tomcat", "big"},
		},
		{name: "空串与只剩泛词的不出产品词", techs: []string{"", "  ", "SPA", "jQuery"}, want: []string{"jquery"}},
		{name: "按出现的先后", techs: []string{"Spring Boot", "Redis"}, want: []string{"spring boot", "redis"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := productTerms(c.techs, 50)
			if !reflect.DeepEqual(productLabels(got), c.want) {
				t.Fatalf("productTerms(%q) = %q，期望 %q", c.techs, productLabels(got), c.want)
			}
			for _, tm := range got {
				if len(tm.Tokens) == 0 || strings.Join(tm.Tokens, " ") != tm.Label {
					t.Errorf("产品词的展示名应是词元用空格连起来：%+v", tm)
				}
				for _, tok := range tm.Tokens {
					if tok != strings.ToLower(tok) || strings.ContainsFunc(tok, func(r rune) bool {
						return !unicode.IsLetter(r) && !unicode.IsDigit(r)
					}) {
						t.Errorf("词元应是小写的字母数字串：%q", tok)
					}
				}
			}
		})
	}
}

func TestProductTermsLimit(t *testing.T) {
	techs := []string{"alpha", "beta", "gamma", "delta"}
	if got := productLabels(productTerms(techs, 2)); !reflect.DeepEqual(got, []string{"alpha", "beta"}) {
		t.Fatalf("最多 2 个产品词时 = %q，期望 [alpha beta]", got)
	}
	if got := productTerms(nil, 8); got == nil || len(got) != 0 {
		t.Fatalf("没有指纹时应返回空切片，得到 %#v", got)
	}
}

func TestProductMatches(t *testing.T) {
	term := func(tokens ...string) productTerm {
		return productTerm{Label: strings.Join(tokens, " "), Tokens: tokens}
	}
	cases := []struct {
		name    string
		product string
		term    productTerm
		want    bool
	}{
		{name: "词元相同", product: "tomcat", term: term("tomcat"), want: true},
		{name: "大小写与分隔符无关", product: "Spring_Boot", term: term("spring", "boot"), want: true},
		{name: "产品名是指纹词元的一部分（Spring 命中 Spring Boot）", product: "spring", term: term("spring", "boot"), want: true},
		{name: "指纹词元是产品名的一部分（带厂商前缀的指纹命中 tomcat）", product: "tomcat", term: term("apache", "tomcat"), want: true},
		{name: "产品名带厂商前缀也命中单个词元的指纹", product: "Apache Tomcat", term: term("tomcat"), want: true},
		{name: "产品名带版本前缀（php8）也命中", product: "PHP8", term: term("php"), want: true},
		{name: "只是子串不算", product: "javascript", term: term("java"), want: false},
		{name: "以数字开头的产品名也按词元比", product: "3CX", term: term("3cx"), want: true},
		{name: "两边各有一个对方没有的词元不算", product: "apache_airflow", term: term("apache", "tomcat"), want: false},
		{name: "没有交集不算", product: "twitter_bootstrap", term: term("spring", "boot"), want: false},
		{name: "产品名只剩泛词不算", product: "SPA", term: term("react"), want: false},
		{name: "产品名为空不算", product: "  ", term: term("tomcat"), want: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := productMatches(c.term, c.product); got != c.want {
				t.Fatalf("productMatches(%q, %q) = %v，期望 %v", c.term.Label, c.product, got, c.want)
			}
		})
	}
}

func TestLookupProductPocs(t *testing.T) {
	entry := func(id int64, product string) *poc.Entry {
		e := pocTestEntry(id, "正文")
		e.Product = product
		return e
	}
	hitIDs := func(hits []productHit) [][]int64 {
		out := [][]int64{}
		for _, h := range hits {
			ids := []int64{}
			for _, e := range h.Entries {
				ids = append(ids, e.ID)
			}
			out = append(out, ids)
		}
		return out
	}
	hitTerms := func(hits []productHit) []productTerm {
		out := make([]productTerm, 0, len(hits))
		for _, h := range hits {
			out = append(out, h.Term)
		}
		return out
	}
	terms := productTerms([]string{"Apache-Tomcat", "Spring Boot"}, 8)
	if len(terms) != 2 {
		t.Fatalf("前置不成立：应有 2 个产品词，得到 %q", productLabels(terms))
	}
	full := func() *termPocReader {
		return &termPocReader{byProduct: map[string][]*poc.Entry{
			"apache": {entry(1, "apache_airflow"), entry(2, "tomcat")},
			"tomcat": {entry(2, "tomcat"), entry(3, "Apache Tomcat"), entry(4, "tomcat")},
			"spring": {entry(5, "spring_boot"), entry(6, "spring"), entry(7, "twitter_bootstrap")},
			"boot":   {entry(7, "twitter_bootstrap")},
		}}
	}

	t.Run("每个词元查一次库；按词元规则归到各产品词下，与两边都对不上的不列", func(t *testing.T) {
		hits, counts, err := lookupProductPocs(t.Context(), full(), terms, 3)
		if err != nil {
			t.Fatal(err)
		}
		if want := [][]int64{{2, 3, 4}, {5, 6}}; !reflect.DeepEqual(hitIDs(hits), want) {
			t.Fatalf("各产品词的命中 = %v，期望 %v", hitIDs(hits), want)
		}
		if !reflect.DeepEqual(productLabels(hitTerms(hits)), productLabels(terms)) {
			t.Fatalf("返回的产品词应与入参同序：%q", productLabels(hitTerms(hits)))
		}
		if want := []pocLookupCount{
			{Term: "product:apache", Hits: 2}, {Term: "product:tomcat", Hits: 3}, {Term: "product:spring", Hits: 3}, {Term: "product:boot", Hits: 1},
		}; !reflect.DeepEqual(counts, want) {
			t.Fatalf("每个词元查到几条 = %+v，期望 %+v", counts, want)
		}
	})

	t.Run("每个产品词最多取 perTerm 条", func(t *testing.T) {
		hits, _, err := lookupProductPocs(t.Context(), full(), terms, 2)
		if err != nil {
			t.Fatal(err)
		}
		if want := [][]int64{{2, 3}, {5, 6}}; !reflect.DeepEqual(hitIDs(hits), want) {
			t.Fatalf("perTerm=2 时 = %v，期望 %v", hitIDs(hits), want)
		}
	})

	t.Run("只取启用的、档位可见的类别；每次最多取回 productFetchLimit 条、不带正文", func(t *testing.T) {
		reader := full()
		if _, _, err := lookupProductPocs(pocProfileCtx(t, "src"), reader, terms, 3); err != nil {
			t.Fatal(err)
		}
		if len(reader.filters) != 4 {
			t.Fatalf("应查 4 次（apache、tomcat、spring、boot），实际 %d 次", len(reader.filters))
		}
		for _, fl := range reader.filters {
			if fl.Enabled == nil || !*fl.Enabled {
				t.Errorf("应只取启用的条目：Enabled=%v", fl.Enabled)
			}
			if !reflect.DeepEqual(fl.Categories, []string{"", "recon", "verify"}) {
				t.Errorf("SRC 档应只看得到 未分类 / recon / verify：Categories=%v", fl.Categories)
			}
			if fl.Limit != productFetchLimit || fl.WithContent || fl.CVE != "" || fl.Query != "" {
				t.Errorf("只按产品词元查、每次取回 %d 条、不带正文： %+v", productFetchLimit, fl)
			}
		}
	})

	t.Run("出现在多个产品词里的词元只查一次", func(t *testing.T) {
		reader := full()
		pair := productTerms([]string{"Apache-Tomcat", "Tomcat-Manager"}, 8)
		if len(pair) != 2 {
			t.Fatalf("前置不成立：应有 2 个产品词，得到 %q", productLabels(pair))
		}
		hits, _, err := lookupProductPocs(t.Context(), reader, pair, 3)
		if err != nil {
			t.Fatal(err)
		}
		if len(reader.filters) != 3 {
			t.Fatalf("应查 3 次（apache、tomcat、manager），实际 %d 次", len(reader.filters))
		}
		// tomcat 的结果两个产品词共用：第二个产品词靠它命中（"Apache Tomcat" 多出一个
		// tomcat-manager 没有的词元，不算它的）。
		if want := [][]int64{{2, 3, 4}, {2, 4}}; !reflect.DeepEqual(hitIDs(hits), want) {
			t.Fatalf("各产品词的命中 = %v，期望 %v", hitIDs(hits), want)
		}
	})

	t.Run("一次最多查 productMaxTokens 个词元", func(t *testing.T) {
		techs := make([]string, 0, 20)
		for i := range 20 {
			techs = append(techs, fmt.Sprintf("p%02done p%02dtwo", i, i))
		}
		many := productTerms(techs, 20)
		if len(many) != 20 || len(many[0].Tokens) != 2 {
			t.Fatalf("前置不成立：应有 20 个产品词、每个 2 个词元，得到 %q", productLabels(many))
		}
		reader := &termPocReader{byProduct: map[string][]*poc.Entry{}}
		for _, tok := range []string{"p00one", "p00two"} {
			reader.byProduct[tok] = []*poc.Entry{entry(9, "p00one")}
		}
		hits, counts, err := lookupProductPocs(t.Context(), reader, many, 3)
		if err != nil {
			t.Fatal(err)
		}
		if len(reader.filters) != productMaxTokens {
			t.Fatalf("40 个词元只应查 %d 次，实际 %d 次", productMaxTokens, len(reader.filters))
		}
		if len(counts) != productMaxTokens || len(hits) != 20 {
			t.Fatalf("词元计数 %d、产品词 %d，期望 %d / 20", len(counts), len(hits), productMaxTokens)
		}
		// 排在前面的产品词照常有结果；词元没轮到查的（最后 5 个）没有。
		if ids := hitIDs(hits); !reflect.DeepEqual(ids[0], []int64{9}) || len(ids[19]) != 0 {
			t.Fatalf("首个产品词应命中 [9]、末个应没有：%v … %v", ids[0], ids[19])
		}
	})

	t.Run("没有产品词时不查库", func(t *testing.T) {
		reader := full()
		hits, counts, err := lookupProductPocs(t.Context(), reader, nil, 3)
		if err != nil || len(reader.filters) != 0 || len(counts) != 0 {
			t.Fatalf("没有产品词不该查库：err=%v filters=%d counts=%d", err, len(reader.filters), len(counts))
		}
		if hits == nil || len(hits) != 0 {
			t.Fatalf("没有产品词应返回空切片，得到 %#v", hits)
		}
	})

	t.Run("查库出错就报错，不返回半截结果", func(t *testing.T) {
		hits, counts, err := lookupProductPocs(t.Context(), &termPocReader{err: errors.New("boom")}, terms, 3)
		if err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatalf("应把查库的错误报出来：err=%v", err)
		}
		if hits != nil || counts != nil {
			t.Fatalf("出错时不该带回半截结果：hits=%v counts=%v", hits, counts)
		}
	})
}
