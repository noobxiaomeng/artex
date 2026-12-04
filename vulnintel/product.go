package vulnintel

import (
	"regexp"
	"strings"
)

var (
	nonAlnumRE = regexp.MustCompile(`[^a-z0-9]+`)
	spacesRE   = regexp.MustCompile(`\s+`)
)

// ProductKey 把产品名归一成比较用的键：小写，非字母数字折成空格，并空格、去首尾。CPE 的 spring_boot、
// CNA 的 Spring Boot、指纹里的 Spring-Boot 都成 spring boot。
func ProductKey(s string) string {
	return strings.TrimSpace(spacesRE.ReplaceAllString(nonAlnumRE.ReplaceAllString(strings.ToLower(s), " "), " "))
}

// ProductTokens 是产品键按空白切开的词元；空串给空的切片。
func ProductTokens(key string) []string {
	if key == "" {
		return []string{}
	}
	return strings.Fields(key)
}

// ProductMatches 报告两组词元是不是同一个产品：一组是另一组的子集就算（tomcat ⊂ apache tomcat），
// 各有对方没有的词不算（apache airflow 与 apache tomcat）、子串不算（java 与 javascript）。空的永远不算。
func ProductMatches(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	return tokensSubset(a, b) || tokensSubset(b, a)
}

func tokensSubset(sub, super []string) bool {
	set := make(map[string]bool, len(super))
	for _, t := range super {
		set[t] = true
	}
	for _, t := range sub {
		if !set[t] {
			return false
		}
	}
	return true
}

// CandidateKeys 是拿一个指纹词去库里反查时要试的产品键：它自己，加上别名表里的正式名（httpd →
// apache http server）。空词给空的切片。
func CandidateKeys(term string) []string {
	keys := []string{}
	key := ProductKey(term)
	if key == "" {
		return keys
	}
	keys = append(keys, key)
	if alias, ok := aliases[key]; ok && alias != key {
		keys = append(keys, alias)
	}
	return keys
}

// SplitProductVersion 把一段目标文字拆成产品键与版本："Tomcat 8.5.38" → ("tomcat", "8.5.38")、
// "nginx/1.25.3" → ("nginx", "1.25.3")。版本的取法与 VersionOf 一致（至少一段点号分开的数字；光一个数字、
// 年份不算）；取到后从原文里挖掉，剩下的归一成产品键（挖剩下的空格、斜杠由 ProductKey 折掉）。挖掉后什么都
// 不剩的（只给了一个版本），产品键是空串；没取到版本的，整段都是产品键。
func SplitProductVersion(s string) (string, version string) {
	loc := versionOfRE.FindStringSubmatchIndex(s)
	if loc == nil {
		return ProductKey(s), ""
	}
	// 第 2 组是版本前面的 v，第 3 组是版本本身；挖的时候从 v 起挖。版本末尾多带的 . 或 - 与 VersionOf 一样去掉。
	version = strings.TrimRight(s[loc[6]:loc[7]], ".-")
	start := loc[6]
	if loc[5] > loc[4] {
		start = loc[4]
	}
	return ProductKey(s[:start] + " " + s[loc[6]+len(version):]), version
}
