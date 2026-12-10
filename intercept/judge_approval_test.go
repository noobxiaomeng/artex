package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/taskprofile"
)

// 本文件钉住「审批不挡路」的两件事（2026-12-10 老大定，任务 #30 复盘 R2——判官失败转人工、等人 300 秒再拒，
// 一次任务里 227 次）：
//  1. 任务里判官失败（模型超时 / 出错）按 TaskFailAction 处理，默认放行，不再转人工等人；对话里照旧按 FailAction。
//  2. 档位的审批超时策略对模型裁决的 ask 同样生效（通用档：1 秒后放行），不再只管规则审批；只缩短、不延长。

// TestJudgeTaskFailActionDefaultsAndOverrides 是设置项的三种读法：没设、设错、设对。
func TestJudgeTaskFailActionDefaultsAndOverrides(t *testing.T) {
	for _, tc := range []struct {
		name, value, want string
	}{
		{"missing", "", "allow"},
		{"invalid", "invalid", "allow"},
		{"saved_allow", "allow", "allow"},
		{"saved_ask", "ask", "ask"},
		{"saved_deny", "deny", "deny"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := map[string]string{}
			if tc.value != "" {
				settings[settingJudgeTaskFailAction] = tc.value
			}
			if got := retryTestInterceptor(t, settings).GetJudgeConfig().TaskFailAction; got != tc.want {
				t.Fatalf("task fail action=%s want=%s", got, tc.want)
			}
		})
	}
}

// failingReviewer 是一个每次都失败的判官（模型超时 / 出错）；calls 记它被叫了几次。
func failingReviewer(calls *int) Reviewer {
	return func(context.Context, int64, string, ReviewInput) (Decision, error) {
		*calls++
		return Decision{}, errors.New("模型超时")
	}
}

// TestJudgeModelFailureInTaskFollowsTaskFailAction 任务里判官失败：全局 FailAction 是 ask（转人工）也不管，
// 按 TaskFailAction 来——默认放行；显式配成 ask / deny 时照配的来。
func TestJudgeModelFailureInTaskFollowsTaskFailAction(t *testing.T) {
	for _, tc := range []struct {
		name, taskFail, want string
	}{
		{"默认：放行，不转人工", "", "allow"},
		{"配成 ask：照配的来", "ask", "ask"},
		{"配成 deny：照配的来", "deny", "deny"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := map[string]string{
				settingJudgeEnabled: "true", settingJudgeRetryCount: "0", settingJudgeFailAction: "ask",
			}
			if tc.taskFail != "" {
				settings[settingJudgeTaskFailAction] = tc.taskFail
			}
			i := retryTestInterceptor(t, settings)
			calls := 0
			i.SetReviewer(failingReviewer(&calls))
			ctx := WithTaskContext(t.Context(), "7", "worker", nil)
			got, ok := i.Judge(ctx, "WebFetch", json.RawMessage(`{"url":"https://target.example/"}`))
			if !ok || got.Action != tc.want || !got.ModelFallback || calls != 1 {
				t.Fatalf("任务里判官失败：ok=%v calls=%d decision=%+v", ok, calls, got)
			}
			if !strings.Contains(got.Message, "模型超时") {
				t.Fatalf("失败原因要留在记录里：%q", got.Message)
			}
			if got.Action != "ask" && got.TimeoutEnabled {
				t.Fatalf("不转人工的结论不该带审批超时：%+v", got)
			}
			if tc.want == "ask" && (!got.TimeoutEnabled || got.TimeoutSeconds != 300 || got.TimeoutAction != "deny") {
				t.Fatalf("转人工的那一格应带判官自己的审批超时：%+v", got)
			}
		})
	}
}

// TestJudgeModelFailureInConversationKeepsFailAction 对话里（没有任务上下文）不变：照旧按全局 FailAction。
func TestJudgeModelFailureInConversationKeepsFailAction(t *testing.T) {
	i := retryTestInterceptor(t, map[string]string{
		settingJudgeEnabled: "true", settingJudgeRetryCount: "0", settingJudgeFailAction: "ask", settingJudgeTaskFailAction: "allow",
	})
	calls := 0
	i.SetReviewer(failingReviewer(&calls))
	got, ok := i.Judge(t.Context(), "WebFetch", json.RawMessage(`{}`))
	if !ok || got.Action != "ask" || !got.ModelFallback || calls != 1 {
		t.Fatalf("对话里判官失败应按全局 FailAction 转人工：ok=%v calls=%d decision=%+v", ok, calls, got)
	}
	if !got.TimeoutEnabled || got.TimeoutSeconds != 300 || got.TimeoutAction != "deny" {
		t.Fatalf("转人工的那一格应带判官自己的审批超时：%+v", got)
	}
}

// timeoutView 是一条结论里与审批超时有关的字段（Decision 带着模型输入，不能整体比较）。
type timeoutView struct {
	action, message string
	enabled         bool
	secs            int
	act             string
}

func viewOf(d Decision) timeoutView {
	return timeoutView{action: d.Action, message: d.Message, enabled: d.TimeoutEnabled, secs: d.TimeoutSeconds, act: d.TimeoutAction}
}

// TestApplyApprovalPolicy 是纯函数矩阵：只动 ask，只认正秒数；档位没给超时动作时保留裁决自己的。
func TestApplyApprovalPolicy(t *testing.T) {
	ask := Decision{Action: "ask", Message: "x", TimeoutEnabled: true, TimeoutSeconds: 300, TimeoutAction: "deny"}
	deny := Decision{Action: "deny", Message: "x"}
	cases := []struct {
		name   string
		policy *ProfilePolicy
		in     Decision
		want   Decision
	}{
		{"没挂档位：原样", nil, ask, ask},
		{"档位没配超时：原样", &ProfilePolicy{Key: "src"}, ask, ask},
		{"1 秒 / 放行", &ProfilePolicy{AskTimeoutSeconds: 1, AskTimeoutAction: "allow"}, ask,
			Decision{Action: "ask", Message: "x", TimeoutEnabled: true, TimeoutSeconds: 1, TimeoutAction: "allow"}},
		{"600 秒 / 拒绝", &ProfilePolicy{AskTimeoutSeconds: 600, AskTimeoutAction: "deny"}, ask,
			Decision{Action: "ask", Message: "x", TimeoutEnabled: true, TimeoutSeconds: 600, TimeoutAction: "deny"}},
		{"只给秒数、没给动作：保留裁决自己的超时动作", &ProfilePolicy{AskTimeoutSeconds: 5}, ask,
			Decision{Action: "ask", Message: "x", TimeoutEnabled: true, TimeoutSeconds: 5, TimeoutAction: "deny"}},
		{"不是 ask 的结论不动", &ProfilePolicy{AskTimeoutSeconds: 1, AskTimeoutAction: "allow"}, deny, deny},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := viewOf(ApplyApprovalPolicy(c.policy, c.in)); got != viewOf(c.want) {
				t.Fatalf("ApplyApprovalPolicy = %+v，期望 %+v", got, viewOf(c.want))
			}
		})
	}
}

// TestJudgeAskFollowsProfileApprovalPolicy 模型裁决给出的 ask 跟着档位的审批策略走：通用档 1 秒后放行，
// 没挂档位或档位没配时沿用判官自己的 300 秒 / 拒绝。接线与 server 包一致（按 ctx 上的 Runtime 解析）。
func TestJudgeAskFollowsProfileApprovalPolicy(t *testing.T) {
	i := retryTestInterceptor(t, map[string]string{settingJudgeEnabled: "true", settingJudgeRetryCount: "0"})
	i.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		return Decision{Action: "ask", Message: "请确认"}, nil
	})
	withRuntimeResolver(i)
	general, err := taskprofile.Load("general")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name       string
		ctx        context.Context
		wantSecs   int
		wantAction string
	}{
		{"没挂档位：判官自己的 300 秒 / 拒绝", context.Background(), 300, "deny"},
		{"档位没配审批超时：判官自己的 300 秒 / 拒绝",
			taskprofile.WithRuntime(context.Background(), &taskprofile.Runtime{Key: "src"}), 300, "deny"},
		{"通用档定义：1 秒 / 放行",
			taskprofile.WithRuntime(context.Background(), taskprofile.RuntimeFromDefinition(general)), 1, "allow"},
		// 档位的秒数比判官自己的等待长时不延长：红队档（600 秒 / 拒绝）与没挂档位时一样，仍是判官的 300 秒。
		{"红队档：等待不延长，仍是判官自己的 300 秒 / 拒绝", redteamCtx(), 300, "deny"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := i.Judge(c.ctx, "WebFetch", json.RawMessage(`{}`))
			if !ok || got.Action != "ask" || !got.TimeoutEnabled {
				t.Fatalf("模型的 ask 应原样返回并带审批超时：ok=%v decision=%+v", ok, got)
			}
			if got.TimeoutSeconds != c.wantSecs || got.TimeoutAction != c.wantAction {
				t.Fatalf("审批超时 = %d 秒 / %s，期望 %d 秒 / %s", got.TimeoutSeconds, got.TimeoutAction, c.wantSecs, c.wantAction)
			}
		})
	}
}

// 规则审批那一支经 ApplyProfilePolicy 走到同一个函数：改了 ApplyApprovalPolicy，两边一起变。
func TestApplyProfilePolicyAndJudgeShareApprovalPolicy(t *testing.T) {
	rule := profileTestRule(501, "custom", db.ClassCustom, "ask", `x`, 0)
	policy := &ProfilePolicy{AskTimeoutSeconds: 1, AskTimeoutAction: "allow"}
	fromRule := ApplyProfilePolicy(policy, rule, Decision{Action: "ask", Message: "r"})
	fromJudge := ApplyApprovalPolicy(policy, Decision{Action: "ask", Message: "r", TimeoutEnabled: true, TimeoutSeconds: 300, TimeoutAction: "deny"})
	if fromRule.TimeoutSeconds != 1 || fromRule.TimeoutAction != "allow" || !fromRule.TimeoutEnabled {
		t.Fatalf("规则审批应套用档位的审批超时：%+v", fromRule)
	}
	if fromJudge.TimeoutSeconds != fromRule.TimeoutSeconds || fromJudge.TimeoutAction != fromRule.TimeoutAction ||
		fromJudge.TimeoutEnabled != fromRule.TimeoutEnabled {
		t.Fatalf("规则审批与模型裁决的 ask 应得到同一对超时：规则 %+v，模型 %+v", fromRule, fromJudge)
	}
}

// shortenView 是 shortenApprovalWait 的结果里与审批超时有关的字段。
func shortenView(d Decision) timeoutView { return viewOf(d) }

// 模型裁决的 ask 套档位策略时只缩短等待、不延长：档位的秒数比结论自己的等待短才覆盖。
// 红队档的 600 秒比判官的 300 秒长——计划说的是红队档、SRC 档不动。
func TestShortenApprovalWaitOnlyShortens(t *testing.T) {
	ask := Decision{Action: "ask", Message: "x", TimeoutEnabled: true, TimeoutSeconds: 300, TimeoutAction: "deny"}
	if got := shortenView(shortenApprovalWait(&ProfilePolicy{AskTimeoutSeconds: 600, AskTimeoutAction: "deny"}, ask)); got != shortenView(ask) {
		t.Fatalf("档位的等待更长时不应覆盖：%+v", got)
	}
	short := Decision{Action: "ask", Message: "x", TimeoutEnabled: true, TimeoutSeconds: 1, TimeoutAction: "allow"}
	if got := shortenView(shortenApprovalWait(&ProfilePolicy{AskTimeoutSeconds: 1, AskTimeoutAction: "allow"}, ask)); got != shortenView(short) {
		t.Fatalf("档位的等待更短时应覆盖：%+v", got)
	}
	// 结论自己没带等待（按默认的 60 秒算）：档位的秒数比它长也不延长。
	bare := Decision{Action: "ask", Message: "x"}
	if got := shortenView(shortenApprovalWait(&ProfilePolicy{AskTimeoutSeconds: 600, AskTimeoutAction: "deny"}, bare)); got != shortenView(bare) {
		t.Fatalf("结论没带等待时 600 秒的档位不应把等待拉长：%+v", got)
	}
	if got := shortenView(shortenApprovalWait(&ProfilePolicy{AskTimeoutSeconds: 30, AskTimeoutAction: "deny"}, bare)); got.enabled != true || got.secs != 30 {
		t.Fatalf("结论没带等待时比默认 60 秒短的档位应生效：%+v", got)
	}
	deny := Decision{Action: "deny", Message: "x"}
	if got := shortenView(shortenApprovalWait(&ProfilePolicy{AskTimeoutSeconds: 1, AskTimeoutAction: "allow"}, deny)); got != shortenView(deny) {
		t.Fatalf("不是 ask 的结论不动：%+v", got)
	}
}

// 往共享 PoC 库写素材的那条审批（v6）也吃档位的超时：2026-12-10 老大定（D3 裁决），
// 通用档的「1 秒 / 放行」对它同样生效——此前的豁免（独立审查 I-5）随之取消。
func TestPocLibraryApprovalUsesProfilePolicy(t *testing.T) {
	pocRule := profileTestRule(502, "custom", db.ClassCustom, "ask", `x`, 0)
	pocRule.Name = db.PocAddRuleName
	own := Decision{Action: "ask", Message: "r", TimeoutEnabled: true, TimeoutSeconds: 600, TimeoutAction: "deny"}
	policy := &ProfilePolicy{AskTimeoutSeconds: 1, AskTimeoutAction: "allow"}
	poc := ApplyProfilePolicy(policy, pocRule, own)
	if poc.TimeoutSeconds != 1 || poc.TimeoutAction != "allow" || !poc.TimeoutEnabled {
		t.Fatalf("PoC 库审批应套档位的审批超时：%+v", poc)
	}
	other := ApplyProfilePolicy(policy, profileTestRule(503, "custom", db.ClassCustom, "ask", `x`, 0), own)
	if other.TimeoutSeconds != 1 || other.TimeoutAction != "allow" {
		t.Fatalf("别的 custom 规则应照旧套档位的审批超时：%+v", other)
	}
}
