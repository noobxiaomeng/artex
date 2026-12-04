package server

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// IntakeFindingInput 是收录裁决的 finding 侧输入快照：只含裁决需要的字段，
// 不携带任何 Server/DB 状态——离线 eval 可以直接从历史 finding 构造后重放。
type IntakeFindingInput struct {
	VulnClass    string
	Severity     string
	Name         string
	Summary      string
	Evidence     string
	TrafficCount int
}

// intakeLLMCaller 注入单次 LLM 调用（system/user → 原始输出文本）。
// 裁决逻辑不关心 provider/stream 的细节，生产实现包装 streamCollectTextMax。
type intakeLLMCaller func(ctx context.Context, system, user string) (string, error)

// EvaluateFindingIntake 是 SRC 收录裁决的纯函数核心：给定收录规则与 finding
// 字段，产出 verdict（eligible/rejected/needs_review）+ 一句话依据。
// 不碰 DB、不碰 Server 状态；LLM 通过 callLLM 注入，可被单测/离线 eval 复用。
// 规则为空时直接返回 unevaluated，不烧 LLM（无收录标准无法裁决）。
func EvaluateFindingIntake(ctx context.Context, rules string, f IntakeFindingInput, callLLM intakeLLMCaller) (string, string, error) {
	if strings.TrimSpace(rules) == "" {
		return db.IntakeUnevaluated, "未配置 SRC 收录规则，无法裁决", nil
	}
	system := intakeSystemPrompt()
	user := intakeUserPrompt(rules, f)
	// 思考型模型（GLM/kimi）思考段会吃满预算导致正文为空（实测批量裁决
	// ~60% 空 JSON）：空正文重试一次；调用错误不重试，由调用方决定去留。
	text, err := callLLM(ctx, system, user)
	if err != nil {
		return "", "", err
	}
	if strings.TrimSpace(text) == "" {
		text, err = callLLM(ctx, system, user)
		if err != nil {
			return "", "", err
		}
	}
	return parseIntakeVerdict(text)
}

// intakeParseError 标记"LLM 有输出但不可用"（非 JSON / 非法状态）。
// 调用方据此落 needs_review（用户可见、可重试）；LLM 通道错误则不是本类型，
// 保留 unevaluated 交给扫尾/钩子重试——两种失败的处置语义不同。
type intakeParseError struct {
	raw string
	err error
}

func (e *intakeParseError) Error() string { return e.err.Error() }

// parseIntakeVerdict 把 LLM 原始输出解析为合法 verdict + reason。
// 非法状态/非 JSON 一律报 intakeParseError，由调用方落 needs_review 供人工重试。
func parseIntakeVerdict(text string) (string, string, error) {
	var out struct {
		IntakeStatus string `json:"intake_status"`
		Reason       string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(extractJSONObject(text)), &out); err != nil {
		return "", "", &intakeParseError{raw: text, err: fmt.Errorf("裁决输出不是合法 JSON: %w", err)}
	}
	switch out.IntakeStatus {
	case db.IntakeEligible, db.IntakeRejected, db.IntakeNeedsReview:
	default:
		return "", "", &intakeParseError{raw: text, err: fmt.Errorf("裁决返回非法状态 %q", out.IntakeStatus)}
	}
	return out.IntakeStatus, out.Reason, nil
}

// fpCandidateKeywords 是假点候选登记的启发式特征词（小写匹配）：来源是裁决
// system prompt 的 rejected 典型例 + 假点库 11 类高频模式。命中即认为理由
// "属假点模式"，登记候选进人工 review 队列。
var fpCandidateKeywords = []string{
	"反射", "reflect", "内网", "版本", "默认页", "默认错误页", "错误页",
	"cors", "跳转", "重定向", "redirect", "枚举", "公开数据", "公开信息",
	"无敏感数据", "敏感数据不足", "未展示敏感",
	// 以下几类与 system prompt 的 rejected 典型例同步补入（2026-11-30 对照查漏）。
	"安全头", "安全响应头", "基线", "点击劫持", "clickjacking", "jsonp",
	"拒绝服务", "慢速", "slowloris", "压测", "流量放大",
}

// fpCandidatePatterns 是不适合做子串匹配的几类：dos 要按整词匹配（免得命中别的词里
// 连着的这三个字母），self-XSS 的写法有空格 / 连字符两种。
var fpCandidatePatterns = []*regexp.Regexp{
	regexp.MustCompile(`\bdos\b`),
	regexp.MustCompile(`self[- ]?xss`),
}

// fpCandidatePattern 判断 intake rejected 的理由是否属"假点模式"。
// 宁多勿少：队列有人工 review 兜底，误报只多一行待审；漏报则判例永久丢失。
func fpCandidatePattern(reason string) bool {
	r := strings.ToLower(reason)
	for _, kw := range fpCandidateKeywords {
		if strings.Contains(r, kw) {
			return true
		}
	}
	for _, re := range fpCandidatePatterns {
		if re.MatchString(r) {
			return true
		}
	}
	return false
}

// intakeSystemPrompt 是裁决的判定口径（评审员角色 + 三态定义）。
// rejected 的典型例与 fpCandidateKeywords / fpCandidatePatterns 保持同步：加一类典型例，
// 就在特征词里加一类，否则这类判例进不了假点库。
func intakeSystemPrompt() string {
	return "你是 SRC 漏洞收录审核员。给定某 SRC 平台的收录规则和一条 agent 上报的漏洞，" +
		"判定这条漏洞是否满足收录标准、值得提交。只输出 JSON（不要 Markdown 代码块）：\n" +
		`{"intake_status":"eligible|rejected|needs_review","reason":"一句话依据，引用具体规则条款"}` +
		"\n判定口径：\n" +
		"- eligible：证据支持漏洞成立，影响满足收录标准，且不命中任何不收录条款。\n" +
		"- rejected：命中平台明确不收录的类别/情形，或影响不足（如：无严重影响的反射型XSS或只能打到自己的 self-XSS、" +
		"纯版本/指纹/内网地址/默认错误页泄露、无敏感数据证明的CORS配置、未返回敏感数据的JSONP劫持、" +
		"仅缺安全响应头或 Cookie 属性（X-Frame-Options、CSP、HSTS、HttpOnly 等）及点击劫持类基线问题、" +
		"需二次交互的URL跳转、账户枚举、公开数据未授权、拒绝服务/压测/流量放大类；平台规则明确收录的除外）。\n" +
		"- needs_review：证据不足以判断（如声称有敏感数据但证据未展示、影响链缺关键环节）。\n" +
		"拿不准一律 needs_review，不要为凑数给 eligible。只输出 JSON。"
}

// intakeUserPrompt 拼装评审输入：规则原文 + finding 摘要 + 证据（超长截断）。
func intakeUserPrompt(rules string, f IntakeFindingInput) string {
	var ub strings.Builder
	fmt.Fprintf(&ub, "【SRC 收录规则】\n%s\n\n", rules)
	fmt.Fprintf(&ub, "【上报漏洞】类别=%s 严重度=%s 名称=%s\n", f.VulnClass, f.Severity, f.Name)
	fmt.Fprintf(&ub, "摘要：%s\n", f.Summary)
	if f.Evidence != "" {
		ev := f.Evidence
		if utf8Len(ev) > 3000 {
			ev = truncateRunes(ev, 3000) + "…（截断）"
		}
		fmt.Fprintf(&ub, "证据：%s\n", ev)
	}
	fmt.Fprintf(&ub, "绑定流量证据条数：%d\n", f.TrafficCount)
	return ub.String()
}
