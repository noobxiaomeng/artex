package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestSweepUnevaluatedIntakeCancelledImmediate 启动扫尾不得阻塞启动：
// ctx 已取消时必须立即返回，且不得触碰 DB（s.m 为 nil，任何访问即 panic）。
func TestSweepUnevaluatedIntakeCancelledImmediate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Server{ctx: ctx} // 故意不装配 Manager
	done := make(chan struct{})
	go func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("已取消 ctx 下扫尾触碰了 nil Manager: %v", r)
			}
			close(done)
		}()
		s.sweepUnevaluatedIntake()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("扫尾在已取消 ctx 下未及时返回，阻塞启动")
	}
}

// fakeIntakeLLM 记录每次调用收到的 system/user prompt，并按脚本回放输出。
type fakeIntakeLLM struct {
	calls  int
	system []string
	user   []string
	script []func() (string, error) // 每次调用的返回；耗尽后复用最后一项
}

func (f *fakeIntakeLLM) call(_ context.Context, system, user string) (string, error) {
	if f.calls < len(f.script) {
		out := f.script[f.calls]
		f.calls++
		f.system = append(f.system, system)
		f.user = append(f.user, user)
		return out()
	}
	last := f.script[len(f.script)-1]
	f.calls++
	f.system = append(f.system, system)
	f.user = append(f.user, user)
	return last()
}

func TestEvaluateFindingIntakeParsesCleanJSON(t *testing.T) {
	fake := &fakeIntakeLLM{script: []func() (string, error){
		func() (string, error) {
			return `{"intake_status":"eligible","reason":"影响满足规则 3.2 条款"}`, nil
		},
	}}
	verdict, reason, err := EvaluateFindingIntake(context.Background(), "收录规则A",
		IntakeFindingInput{VulnClass: "xss", Severity: "high", Name: "反射XSS", Summary: "摘要", Evidence: "证据", TrafficCount: 2},
		fake.call)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if verdict != db.IntakeEligible {
		t.Errorf("verdict = %q, want eligible", verdict)
	}
	if reason != "影响满足规则 3.2 条款" {
		t.Errorf("reason = %q", reason)
	}
	if fake.calls != 1 {
		t.Errorf("LLM calls = %d, want 1", fake.calls)
	}
	// prompt 传参：规则与 finding 字段必须进入 user prompt，判定口径进入 system。
	if !strings.Contains(fake.user[0], "收录规则A") || !strings.Contains(fake.user[0], "反射XSS") ||
		!strings.Contains(fake.user[0], "xss") || !strings.Contains(fake.user[0], "绑定流量证据条数：2") {
		t.Errorf("user prompt 缺少规则/finding 字段: %q", truncateRunes(fake.user[0], 200))
	}
	if !strings.Contains(fake.system[0], "eligible") || !strings.Contains(fake.system[0], "needs_review") {
		t.Errorf("system prompt 缺少判定口径")
	}
}

func TestEvaluateFindingIntakeToleratesFencedOutput(t *testing.T) {
	fake := &fakeIntakeLLM{script: []func() (string, error){
		func() (string, error) {
			return "好的，判定如下：\n```json\n{\"intake_status\":\"rejected\",\"reason\":\"纯版本泄露\"}\n```", nil
		},
	}}
	verdict, reason, err := EvaluateFindingIntake(context.Background(), "规则",
		IntakeFindingInput{VulnClass: "info", Severity: "low", Name: "n", Summary: "s"}, fake.call)
	if err != nil || verdict != db.IntakeRejected || reason != "纯版本泄露" {
		t.Fatalf("got (%q,%q,%v), want rejected/纯版本泄露/nil", verdict, reason, err)
	}
}

func TestEvaluateFindingIntakeRetriesEmptyOutput(t *testing.T) {
	fake := &fakeIntakeLLM{script: []func() (string, error){
		func() (string, error) { return "   ", nil }, // 思考型模型首答空正文
		func() (string, error) { return `{"intake_status":"needs_review","reason":"证据不足"}`, nil },
	}}
	verdict, _, err := EvaluateFindingIntake(context.Background(), "规则",
		IntakeFindingInput{VulnClass: "ssrf", Severity: "high", Name: "n", Summary: "s"}, fake.call)
	if err != nil || verdict != db.IntakeNeedsReview {
		t.Fatalf("got (%q,%v), want needs_review/nil", verdict, err)
	}
	if fake.calls != 2 {
		t.Errorf("LLM calls = %d, want 2 (空正文重试一次)", fake.calls)
	}
}

func TestEvaluateFindingIntakeRejectsInvalidStatus(t *testing.T) {
	fake := &fakeIntakeLLM{script: []func() (string, error){
		func() (string, error) { return `{"intake_status":"maybe","reason":"x"}`, nil },
		func() (string, error) { return `{"intake_status":"maybe","reason":"x"}`, nil },
	}}
	if _, _, err := EvaluateFindingIntake(context.Background(), "规则",
		IntakeFindingInput{VulnClass: "xss", Severity: "low", Name: "n", Summary: "s"}, fake.call); err == nil {
		t.Fatal("非法状态应返回错误")
	}
}

func TestEvaluateFindingIntakeBrokenJSONIsError(t *testing.T) {
	fake := &fakeIntakeLLM{script: []func() (string, error){
		func() (string, error) { return "我认为无法判定", nil },
		func() (string, error) { return "我认为无法判定", nil },
	}}
	if _, _, err := EvaluateFindingIntake(context.Background(), "规则",
		IntakeFindingInput{VulnClass: "xss", Severity: "low", Name: "n", Summary: "s"}, fake.call); err == nil {
		t.Fatal("非 JSON 输出应返回错误（调用方落 needs_review）")
	}
}

func TestEvaluateFindingIntakeLLMErrorNoRetry(t *testing.T) {
	fake := &fakeIntakeLLM{script: []func() (string, error){
		func() (string, error) { return "", errors.New("provider down") },
	}}
	if _, _, err := EvaluateFindingIntake(context.Background(), "规则",
		IntakeFindingInput{VulnClass: "xss", Severity: "low", Name: "n", Summary: "s"}, fake.call); err == nil {
		t.Fatal("LLM 错误应透传")
	}
	if fake.calls != 1 {
		t.Errorf("LLM calls = %d, want 1 (错误不重试)", fake.calls)
	}
}

func TestEvaluateFindingIntakeNoRulesSkipsLLM(t *testing.T) {
	fake := &fakeIntakeLLM{script: []func() (string, error){
		func() (string, error) { t.Fatal("无规则不得调用 LLM"); return "", nil },
	}}
	verdict, _, err := EvaluateFindingIntake(context.Background(), "   ",
		IntakeFindingInput{VulnClass: "xss", Severity: "low", Name: "n", Summary: "s"}, fake.call)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if verdict != db.IntakeUnevaluated {
		t.Errorf("verdict = %q, want unevaluated（无规则不裁决）", verdict)
	}
	if fake.calls != 0 {
		t.Errorf("LLM calls = %d, want 0", fake.calls)
	}
}

func TestEvaluateFindingIntakeTruncatesLongEvidence(t *testing.T) {
	fake := &fakeIntakeLLM{script: []func() (string, error){
		func() (string, error) { return `{"intake_status":"needs_review","reason":"r"}`, nil },
	}}
	long := strings.Repeat("证", 4000)
	_, _, err := EvaluateFindingIntake(context.Background(), "规则",
		IntakeFindingInput{VulnClass: "xss", Severity: "low", Name: "n", Summary: "s", Evidence: long}, fake.call)
	if err != nil {
		t.Fatal(err)
	}
	evStart := strings.Index(fake.user[0], "证据：")
	if evStart < 0 {
		t.Fatal("user prompt 缺证据段")
	}
	got := utf8Len(fake.user[0][evStart:])
	if got > 3100 { // 3000 截断 + 标记与前后文余量
		t.Errorf("证据段长度 = %d runes, want ≤3100（应截断）", got)
	}
	if !strings.Contains(fake.user[0], "（截断）") {
		t.Error("截断标记缺失")
	}
}

// TestShouldRerunIntakeAfterRetest 复测→intake 重跑的决策矩阵：只有
// completed+reproduced+（unevaluated|needs_review）触发；其余组合一律不重跑
// （尤其 not_reproduced——人工路由不得被机器裁决覆盖）。
func TestShouldRerunIntakeAfterRetest(t *testing.T) {
	cases := []struct {
		status, verdict, intake string
		want                    bool
	}{
		{"completed", "reproduced", db.IntakeUnevaluated, true},
		{"completed", "reproduced", db.IntakeNeedsReview, true},
		{"completed", "reproduced", db.IntakeEligible, false},
		{"completed", "reproduced", db.IntakeRejected, false},
		{"completed", "not_reproduced", db.IntakeUnevaluated, false}, // 人工路由，不覆盖
		{"completed", "fixed", db.IntakeNeedsReview, false},
		{"completed", "inconclusive", db.IntakeNeedsReview, false},
		{"failed", "reproduced", db.IntakeNeedsReview, false},
		{"stopped", "reproduced", db.IntakeNeedsReview, false},
	}
	for _, c := range cases {
		if got := shouldRerunIntakeAfterRetest(c.status, c.verdict, c.intake); got != c.want {
			t.Errorf("shouldRerunIntakeAfterRetest(%q,%q,%q) = %v, want %v", c.status, c.verdict, c.intake, got, c.want)
		}
	}
}

// TestFPCandidatePattern 假点模式启发式：rejected 理由命中典型假点类别特征词
// 才登记候选（反射XSS/内网/版本/默认页/CORS/跳转/枚举/公开数据/敏感数据不足）。
// 宁多勿少——队列是人工 review 兜底，误报成本低（多看一行），漏报成本高
// （判例丢失）；真洞被拒的实质性理由（越权/注入类）不应命中。
func TestFPCandidatePattern(t *testing.T) {
	hit := []string{
		"无严重影响的反射型XSS，平台不收录",
		"纯版本信息泄露，无利用价值",
		"内网地址泄露，不属于收录范围",
		"无敏感数据证明的CORS配置",
		"cors misconfig without sensitive data",
		"需二次交互的URL跳转",
		"账户枚举，影响不足",
		"公开数据未授权访问，无实质影响",
		"默认错误页泄露服务器指纹",
		"响应中未展示敏感数据，证据不足",
		"Open Redirect to external site",
		// 与 system prompt 同步补入的几类。
		"仅缺安全响应头（未配置 CSP / HSTS），无实际危害",
		"安全基线问题：点击劫持，无危害证明",
		"self-xss，只能打到自己，平台不收录",
		"Self XSS without chained exploitation",
		"JSONP 劫持未返回敏感数据",
		"拒绝服务类发现，平台不收录",
		"DoS 类，未授权未量化",
	}
	miss := []string{
		"",
		"证据不足以判断是否成立", // needs_review 语义，非假点模式
		"影响面不足：单用户自查功能缺陷",      // 真洞的实质性理由
		"测试范围外资产，不予收录",         // 范围问题非假点
		"越权读取他人订单，但平台规则未提及该功能", // 越权类不应命中
		"payload 回显但未构成注入",     // dos 只按整词匹配，payload 里没有
	}
	for _, s := range hit {
		if !fpCandidatePattern(s) {
			t.Errorf("fpCandidatePattern(%q) = false, want true", s)
		}
	}
	for _, s := range miss {
		if fpCandidatePattern(s) {
			t.Errorf("fpCandidatePattern(%q) = true, want false", s)
		}
	}
}

// system prompt 里 rejected 的每一类典型例，都要能被假点特征词认出来——否则这类判例
// 进不了假点库。拿提示词自己的措辞各写一条理由来验。
func TestIntakePromptRejectedExamplesAreFPKeywords(t *testing.T) {
	prompt := intakeSystemPrompt()
	for _, category := range []string{"self-XSS", "JSONP", "安全响应头", "点击劫持", "拒绝服务", "压测", "流量放大"} {
		if !strings.Contains(prompt, category) {
			t.Errorf("提示词的 rejected 典型例缺 %q", category)
		}
	}
	for _, reason := range []string{
		"只能打到自己的 self-XSS", "未返回敏感数据的 JSONP 劫持", "仅缺安全响应头", "点击劫持类基线问题",
		"拒绝服务类", "压测类发现", "流量放大类",
	} {
		if !fpCandidatePattern(reason) {
			t.Errorf("提示词的这一类典型例特征词认不出：%q", reason)
		}
	}
}
