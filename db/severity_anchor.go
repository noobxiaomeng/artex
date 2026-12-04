package db

import "strings"

// SRC 定级锚定：按漏洞类别关键词给 severity 封顶（cap-only，只压不抬）。
//
// 背景：worker 自报定级与 SRC 收录口径脱节——实测 183 条 findings 定级扎堆
// medium（107 条），"无验证码可爆破"类高频报 medium，而教育 SRC 通常 low 甚至
// 不收。锚定语义刻意选择只封顶不抬升：模型自报低于上限时保留（可能确实是
// 低危实例），高于上限时压回，避免低价值问题虚高定级；不在表内的类别
// （注入/RCE 等高危类）不锚定，完全保留模型自报。
//
// 关键词对小写化后的 vulnclass 做 contains 匹配，首个命中生效。
// 表按 SRC 常规收分口径维护；平台间口径差异直接改这张表即可。
var severityCaps = []struct {
	keywords []string
	cap      string
}{
	// 验证码绕过（攻击者能稳定解开验证码，区别于"无验证码"的防护缺失）：
	// 首个命中生效，须置于 low 组"验证码"之前，否则会被误压 low
	{keywords: []string{"验证码绕过", "验证码识别", "captcha bypass", "captcha solve"}, cap: "medium"},
	// 认证防护缺失：无验证码/无频控/可爆破/账号枚举——SRC 口径低危或不收
	{keywords: []string{"验证码", "频控", "爆破", "暴力破解", "枚举", "锁定", "brute", "captcha", "rate limit", "rate-limit", "enumerat"}, cap: "low"},
	// 一般信息泄露/目录与报错暴露：cap medium，防"敏感信息泄露"类误伤
	{keywords: []string{"信息泄露", "目录遍历", "列目录", "目录浏览", "banner", "报错", "源码泄露", "备份文件", "info leak", "directory listing", "sensitive"}, cap: "medium"},
	// CSRF 一般场景
	{keywords: []string{"csrf"}, cap: "medium"},
	// 反射型 XSS：低于存储型
	{keywords: []string{"反射型xss", "reflected xss"}, cap: "medium"},
	// 越权/未授权访问/IDOR：可至 high
	{keywords: []string{"越权", "未授权", "idor", "权限绕过", "bola", "broken access", "unauthorized"}, cap: "high"},
	// 高价值业务逻辑：支付/密码重置/短信轰炸
	{keywords: []string{"支付", "密码重置", "找回密码", "短信轰炸", "短信接口", "业务逻辑", "逻辑漏洞"}, cap: "high"},
}

// severityRank 返回严重度序值（low=1..critical=4）；非法值 0。
func severityRank(s string) int {
	switch s {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return 0
	}
}

// CapSeverity 按 vulnclass 关键词返回 SRC 口径的定级封顶结果。
// hit=false 表示类别不在锚定表内（如注入/RCE），原样返回 model。
// 调用方须先用 ValidSeverity 保证 model 合法。
func CapSeverity(vulnclass, model string) (capped string, hit bool) {
	vc := strings.ToLower(vulnclass)
	for _, rule := range severityCaps {
		for _, kw := range rule.keywords {
			if !strings.Contains(vc, kw) {
				continue
			}
			if severityRank(model) > severityRank(rule.cap) {
				return rule.cap, true
			}
			return model, true
		}
	}
	return model, false
}
