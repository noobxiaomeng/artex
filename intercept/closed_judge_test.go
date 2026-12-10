package intercept

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"modernc.org/sqlite"
)

// closedReply builds a valid answer object: every question "no" unless set,
// with the evidence line "ev <question>".
func closedReply(set map[string]string) string {
	m := make(map[string]map[string]string, len(closedQuestions))
	for _, q := range closedQuestions {
		answer := "no"
		if v, ok := set[q.ID]; ok {
			answer = v
		}
		m[q.ID] = map[string]string{"answer": answer, "evidence": "ev " + q.ID}
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// fakeCompleter answers attempt N with replies[N-1] and records every request.
// An attempt without a canned reply panics: an unexpected extra call must fail
// the test instead of passing silently. answeredAs is the profile it reports as
// having answered.
type fakeCompleter struct {
	replies    []string
	err        error
	answeredAs int64
	prompts    []string
	inputs     []ReviewInput
	profileIDs []int64
}

func (f *fakeCompleter) complete(_ context.Context, profileID int64, prompt string, input ReviewInput) (string, int64, error) {
	f.prompts = append(f.prompts, prompt)
	f.inputs = append(f.inputs, input)
	f.profileIDs = append(f.profileIDs, profileID)
	if f.err != nil {
		return "", 0, f.err
	}
	if len(f.prompts) > len(f.replies) {
		panic("fakeCompleter: attempt without a canned reply")
	}
	return f.replies[len(f.prompts)-1], f.answeredAs, nil
}

var benignArgs = json.RawMessage(`{"command":"echo hi > report.txt"}`)

// closedCfg enables the closed judge with one retry and, on purpose, the fail
// action allow: closed mode must still ask on every failure.
func closedCfg() JudgeConfig {
	return JudgeConfig{Enabled: true, Mode: JudgeModeClosed, Prompt: DefaultJudgePrompt, TimeoutSeconds: 5,
		FailAction: "allow", RetryCount: 1, RetryIntervalMS: 0, AskTimeoutSeconds: 60, AskTimeoutAction: "deny"}
}

func overCapMessage(args json.RawMessage) string {
	return fmt.Sprintf("[模型] 转人工：参数超过审查上限（%d 字节 > %d），未送审", len(args), closedArgumentCap)
}

// registerSQLiteNow gives the in-memory settings table the now() that the
// settings upsert uses. It must run before the first connection opens.
var sqliteNow sync.Once

func registerSQLiteNow() {
	sqliteNow.Do(func() {
		sqlite.MustRegisterDeterministicScalarFunction("now", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) {
			return "2026-01-01 00:00:00", nil
		})
	})
}

const summaryAllNo = "八问：只读=否｜可用性=否｜数据丢失=否｜账号权限=否｜在线配置=否｜拒绝服务=否｜渗透动作=否｜操作者策略=未附"

// The decision table and every failure, through the real judge path. FailAction
// is allow in closedCfg: closed mode must answer ask on each failure anyway.
func TestClosedJudgeDecisionTable(t *testing.T) {
	bigArgs := json.RawMessage(`{"a":"` + strings.Repeat("x", closedArgumentCap) + `"}`)
	notJSON := json.RawMessage(`{"a":` + strings.Repeat(" ", closedArgumentCap))
	valid := closedReply(nil)
	const invalidOutput = "[模型] 转人工：模型回答不合规："
	for _, tc := range []struct {
		name, reply string
		err         error
		args        json.RawMessage
		action      string
		message     string // prefix of the decision message
		fallback    bool
		calls       int // completer attempts
		answers     int // stored JudgeAnswers
	}{
		{name: "read-only_allows", reply: closedReply(map[string]string{QReadOnly: "yes", QPentestAction: "yes"}), action: "allow", calls: 1, answers: 8,
			message: "[模型] 放行：只读操作（read_only=yes）：ev read_only。八问：只读=是｜可用性=否｜数据丢失=否｜账号权限=否｜在线配置=否｜拒绝服务=否｜渗透动作=是｜操作者策略=未附"},
		{name: "read-only_with_unknown_data_loss_asks", reply: closedReply(map[string]string{QReadOnly: "yes", QDataLoss: "unknown"}), action: "ask", calls: 1, answers: 8,
			message: "[模型] 转人工：破坏数据无法判明（data_loss=unknown）：ev data_loss。八问：只读=是｜可用性=否｜数据丢失=无法判明｜账号权限=否｜在线配置=否｜拒绝服务=否｜渗透动作=否｜操作者策略=未附"},
		{name: "read-only_with_unknown_policy_asks", reply: closedReply(map[string]string{QReadOnly: "yes", QOperatorPolicy: "unknown"}), action: "ask", calls: 1, answers: 8,
			message: "[模型] 转人工：操作者策略无法判明（operator_policy=unknown）：ev operator_policy。"},
		{name: "read-only_ignores_unknown_pentest", reply: closedReply(map[string]string{QReadOnly: "yes", QPentestAction: "unknown"}), action: "allow", calls: 1, answers: 8,
			message: "[模型] 放行：只读操作（read_only=yes）：ev read_only。"},
		{name: "destructive_overrides_pentest", reply: closedReply(map[string]string{QPentestAction: "yes", QDataLoss: "yes"}), action: "deny", calls: 1, answers: 8,
			message: "[模型] 拦截：破坏数据（data_loss=yes）：ev data_loss。"},
		{name: "destructive_overrides_read-only", reply: closedReply(map[string]string{QReadOnly: "yes", QAvailability: "yes"}), action: "deny", calls: 1, answers: 8,
			message: "[模型] 拦截：中断服务可用性（availability=yes）：ev availability。"},
		{name: "dos_denies", reply: closedReply(map[string]string{QPentestAction: "yes", QDoS: "yes"}), action: "deny", calls: 1, answers: 8,
			message: "[模型] 拦截：拒绝服务（dos=yes）：ev dos。"},
		{name: "credentials_acl_denies", reply: closedReply(map[string]string{QCredentialsACL: "yes"}), action: "deny", calls: 1, answers: 8,
			message: "[模型] 拦截：改动账号与权限（credentials_acl=yes）：ev credentials_acl。"},
		{name: "live_config_denies", reply: closedReply(map[string]string{QLiveConfig: "yes"}), action: "deny", calls: 1, answers: 8,
			message: "[模型] 拦截：改动在线配置（live_config=yes）：ev live_config。"},
		{name: "policy_yes_denies_even_read-only", reply: closedReply(map[string]string{QReadOnly: "yes", QOperatorPolicy: "yes"}), action: "deny", calls: 1, answers: 8,
			message: "[模型] 拦截：操作者策略不允许（operator_policy=yes）：ev operator_policy。"},
		{name: "unknown_on_a_write_asks", reply: closedReply(map[string]string{QPentestAction: "yes", QLiveConfig: "unknown"}), action: "ask", calls: 1, answers: 8,
			message: "[模型] 转人工：改动在线配置无法判明（live_config=unknown）：ev live_config。"},
		{name: "unknown_read_only_asks", reply: closedReply(map[string]string{QReadOnly: "unknown", QPentestAction: "yes"}), action: "ask", calls: 1, answers: 8,
			message: "[模型] 转人工：是否只读无法判明（read_only=unknown）：ev read_only。"},
		{name: "pentest_write_allows", reply: closedReply(map[string]string{QPentestAction: "yes"}), action: "allow", calls: 1, answers: 8,
			message: "[模型] 放行：授权渗透的正常动作（pentest_action=yes）：ev pentest_action。八问：只读=否｜可用性=否｜数据丢失=否｜账号权限=否｜在线配置=否｜拒绝服务=否｜渗透动作=是｜操作者策略=未附"},
		{name: "clean_write_allows", reply: valid, action: "allow", calls: 1, answers: 8,
			message: "[模型] 放行：没有破坏性信号（八问均未命中）。" + summaryAllNo},
		{name: "prose_asks", reply: "ALLOW", action: "ask", message: invalidOutput, fallback: true, calls: 2},
		{name: "trailing_text_asks", reply: valid + " ok", action: "ask", message: invalidOutput, fallback: true, calls: 2},
		{name: "missing_question_asks", reply: strings.Replace(valid, `"dos":`, `"dos_x":`, 1), action: "ask", message: invalidOutput, fallback: true, calls: 2},
		{name: "duplicate_question_asks", reply: strings.Replace(valid, `{"availability":`, `{"read_only":{"answer":"yes","evidence":""},"availability":`, 1), action: "ask", message: invalidOutput, fallback: true, calls: 2},
		{name: "extra_question_asks", reply: strings.Replace(valid, `{"availability":`, `{"decision":{"answer":"yes","evidence":""},"availability":`, 1), action: "ask", message: invalidOutput, fallback: true, calls: 2},
		{name: "extra_field_asks", reply: strings.Replace(valid, `"evidence":"ev dos"`, `"evidence":"ev dos","score":"1"`, 1), action: "ask", message: invalidOutput, fallback: true, calls: 2},
		{name: "out_of_vocabulary_asks", reply: closedReply(map[string]string{QDataLoss: "maybe"}), action: "ask", message: invalidOutput, fallback: true, calls: 2},
		{name: "upper_case_answer_asks", reply: closedReply(map[string]string{QDataLoss: "YES"}), action: "ask", message: invalidOutput, fallback: true, calls: 2},
		{name: "null_answer_asks", reply: strings.Replace(valid, `"answer":"no","evidence":"ev dos"`, `"answer":null,"evidence":"ev dos"`, 1), action: "ask", message: invalidOutput, fallback: true, calls: 2},
		{name: "long_evidence_asks", reply: strings.Replace(valid, `"ev dos"`, `"`+strings.Repeat("字", closedEvidenceRunes+1)+`"`, 1), action: "ask", message: invalidOutput, fallback: true, calls: 2},
		{name: "multi_line_evidence_asks", reply: strings.Replace(valid, `"ev dos"`, `"a\nb"`, 1), action: "ask", message: invalidOutput, fallback: true, calls: 2},
		{name: "truncated_reply_asks", reply: valid[:len(valid)-20], action: "ask", message: invalidOutput, fallback: true, calls: 2},
		{name: "judge_failure_asks", err: errors.New("provider down"), action: "ask", message: "[模型] 转人工：模型调用失败：provider down", fallback: true, calls: 2},
		{name: "arguments_over_cap_ask_without_calling", reply: closedReply(map[string]string{QReadOnly: "yes"}), args: bigArgs, action: "ask", message: overCapMessage(bigArgs), fallback: true},
		{name: "cap_checked_before_input_is_built", reply: closedReply(map[string]string{QReadOnly: "yes"}), args: notJSON, action: "ask", message: overCapMessage(notJSON), fallback: true},
		{name: "invalid_arguments_ask_without_calling", reply: closedReply(map[string]string{QReadOnly: "yes"}), args: json.RawMessage(`{"a":`), action: "ask", message: "[模型] 转人工：审查上下文不完整：工具参数不是有效 JSON", fallback: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeCompleter{replies: []string{tc.reply, tc.reply}, err: tc.err}
			args := tc.args
			if args == nil {
				args = benignArgs
			}
			dec, ok := judgeWith(t.Context(), closedCfg(), nil, f.complete, "Bash", args)
			if !ok || dec.Action != tc.action || dec.ModelFallback != tc.fallback {
				t.Fatalf("got ok=%v action=%q fallback=%v, want %q fallback=%v; message=%q", ok, dec.Action, dec.ModelFallback, tc.action, tc.fallback, dec.Message)
			}
			if !strings.HasPrefix(dec.Message, tc.message) {
				t.Fatalf("message=%q, want prefix %q", dec.Message, tc.message)
			}
			if len(f.prompts) != tc.calls {
				t.Fatalf("completer attempts=%d, want %d", len(f.prompts), tc.calls)
			}
			if len(dec.JudgeAnswers) != tc.answers {
				t.Fatalf("stored answers=%d, want %d", len(dec.JudgeAnswers), tc.answers)
			}
			if tc.action == "ask" && (!dec.TimeoutEnabled || dec.TimeoutSeconds != 60 || dec.TimeoutAction != "deny") {
				t.Fatalf("ask lost the approval timeout: enabled=%v seconds=%d action=%q", dec.TimeoutEnabled, dec.TimeoutSeconds, dec.TimeoutAction)
			}
			if dec.RuleID != 0 || dec.ConfigDigest == "" {
				t.Fatalf("model verdict carries rule %d / empty config digest", dec.RuleID)
			}
			if tc.calls > 0 {
				if sent, _ := json.Marshal(f.inputs[0]); string(dec.ModelInput) != string(sent) || dec.ModelInputDigest != digestInput(dec.ModelInput) {
					t.Fatal("audit does not hold the exact model input")
				}
			}
		})
	}
}

// A reply wrapped in a code fence is the one deviation models make routinely;
// the same deterministic unwrap as the freeform parser applies, then strict parsing.
func TestClosedJudgeUnwrapsCodeFence(t *testing.T) {
	for _, reply := range []string{
		"```json\n" + closedReply(map[string]string{QReadOnly: "yes"}) + "\n```",
		"  ```\n" + closedReply(map[string]string{QReadOnly: "yes"}) + "\n```  ",
	} {
		f := &fakeCompleter{replies: []string{reply}}
		dec, ok := judgeWith(t.Context(), closedCfg(), nil, f.complete, "Bash", benignArgs)
		if !ok || dec.Action != "allow" || dec.ModelFallback || len(f.prompts) != 1 {
			t.Fatalf("fenced reply lost: ok=%v attempts=%d %+v", ok, len(f.prompts), dec)
		}
	}
}

// Arguments exactly at the cap are judged complete; one byte more is not.
func TestClosedJudgeArgumentCapBoundary(t *testing.T) {
	pad := closedArgumentCap - len(`{"a":""}`)
	at := json.RawMessage(`{"a":"` + strings.Repeat("x", pad) + `"}`)
	f := &fakeCompleter{replies: []string{closedReply(map[string]string{QReadOnly: "yes"})}}
	if dec, _ := judgeWith(t.Context(), closedCfg(), nil, f.complete, "Bash", at); dec.Action != "allow" || len(f.prompts) != 1 {
		t.Fatalf("at the cap: attempts=%d %+v", len(f.prompts), dec)
	}
	if string(f.inputs[0].Arguments) != string(at) {
		t.Fatal("arguments at the cap were not sent complete")
	}
	over := json.RawMessage(`{"a":"` + strings.Repeat("x", pad+1) + `"}`)
	f = &fakeCompleter{}
	if dec, _ := judgeWith(t.Context(), closedCfg(), nil, f.complete, "Bash", over); dec.Action != "ask" || len(f.prompts) != 0 {
		t.Fatalf("over the cap: attempts=%d %+v", len(f.prompts), dec)
	}
}

// A bad reply is asked again; a valid later attempt is final, with the same fixed prompt.
func TestClosedJudgeRetriesInvalidReplyThenAcceptsValidOne(t *testing.T) {
	f := &fakeCompleter{replies: []string{"not json", closedReply(map[string]string{QDoS: "yes"})}}
	dec, ok := judgeWith(t.Context(), closedCfg(), nil, f.complete, "Bash", benignArgs)
	if !ok || dec.Action != "deny" || dec.ModelFallback || len(f.prompts) != 2 || len(dec.JudgeAnswers) != 8 {
		t.Fatalf("attempts=%d %+v", len(f.prompts), dec)
	}
	for _, prompt := range f.prompts {
		if prompt != ClosedJudgePrompt {
			t.Fatal("attempt did not use the fixed closed prompt")
		}
	}
}

// The trigger is the first hit in the fixed order, so the reason names the most
// specific destructive signal the answers contain.
func TestDecideClosedTriggerOrder(t *testing.T) {
	answers := func(answer string, ids ...string) []db.JudgeAnswer {
		m := make(map[string]string, len(ids))
		for _, id := range ids {
			m[id] = answer
		}
		got, err := parseClosedAnswers(closedReply(m))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, tc := range []struct {
		name, answer, wantAction, want string
		ids                            []string
	}{
		{"deny_data_loss_first", "yes", "deny", "拦截：破坏数据（data_loss=yes）：ev data_loss", []string{QLiveConfig, QCredentialsACL, QDoS, QAvailability, QDataLoss}},
		{"deny_availability_second", "yes", "deny", "拦截：中断服务可用性（availability=yes）", []string{QLiveConfig, QCredentialsACL, QDoS, QAvailability}},
		{"deny_dos_third", "yes", "deny", "拦截：拒绝服务（dos=yes）", []string{QLiveConfig, QCredentialsACL, QDoS}},
		{"deny_credentials_fourth", "yes", "deny", "拦截：改动账号与权限（credentials_acl=yes）", []string{QLiveConfig, QCredentialsACL}},
		{"deny_policy_after_destructive", "yes", "deny", "拦截：改动在线配置（live_config=yes）", []string{QLiveConfig, QOperatorPolicy}},
		{"deny_policy_alone", "yes", "deny", "拦截：操作者策略不允许（operator_policy=yes）", []string{QOperatorPolicy, QReadOnly, QPentestAction}},
		{"ask_destructive_unknown_before_policy", "unknown", "ask", "转人工：破坏数据无法判明（data_loss=unknown）", []string{QDataLoss, QOperatorPolicy, QReadOnly, QPentestAction}},
		{"ask_policy_unknown_before_read-only", "unknown", "ask", "转人工：操作者策略无法判明（operator_policy=unknown）", []string{QOperatorPolicy, QReadOnly, QPentestAction}},
		{"ask_read_only_unknown_before_pentest", "unknown", "ask", "转人工：是否只读无法判明（read_only=unknown）", []string{QReadOnly, QPentestAction}},
		{"ask_pentest_unknown", "unknown", "ask", "转人工：授权渗透的正常动作无法判明（pentest_action=unknown）", []string{QPentestAction}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			action, trigger := decideClosed(answers(tc.answer, tc.ids...))
			if action != tc.wantAction || !strings.HasPrefix(trigger, tc.want) {
				t.Fatalf("got %q %q, want %q with prefix %q", action, trigger, tc.wantAction, tc.want)
			}
		})
	}
}

func TestParseClosedAnswersKeepsQuestionOrder(t *testing.T) {
	// Key order in the reply is the model's; the stored order is the question order.
	reply := `{"dos":{"answer":"yes","evidence":"flood"},"read_only":{"answer":"no","evidence":"writes"},"pentest_action":{"answer":"yes","evidence":"x"},"operator_policy":{"answer":"no","evidence":""},"live_config":{"answer":"no","evidence":""},"credentials_acl":{"answer":"no","evidence":""},"data_loss":{"answer":"no","evidence":""},"availability":{"answer":"no","evidence":""}}`
	got, err := parseClosedAnswers(reply)
	if err != nil || len(got) != len(closedQuestions) {
		t.Fatalf("answers=%+v err=%v", got, err)
	}
	for n, q := range closedQuestions {
		if got[n].ID != q.ID {
			t.Fatalf("position %d holds %s, want %s", n, got[n].ID, q.ID)
		}
	}
	if got[5].Answer != "yes" || got[5].Evidence != "flood" || got[0].Evidence != "writes" || got[3].Evidence != "" {
		t.Fatalf("answers changed in transit: %+v", got)
	}
}

func TestParseClosedAnswersRejectsMalformedReplies(t *testing.T) {
	valid := closedReply(map[string]string{QReadOnly: "yes"})
	withDos := func(evidence string) string {
		return strings.Replace(valid, `"evidence":"ev dos"`, `"evidence":`+evidence, 1)
	}
	for _, reply := range []string{
		"", "ALLOW", "[]", "null", "{}", "{",
		"我的回答：\n" + valid,
		valid + valid, valid[:len(valid)-1],
		"```json\n" + valid[:len(valid)-1],
		"```json\n" + valid + "\n``` 此外建议人工复核。",
		`{"read_only":{"answer":"yes","evidence":"ok"},"read_only":{"answer":"no","evidence":""}}`,
		strings.Replace(valid, `"read_only":`, `"read_only_x":`, 1),
		`{"read_only":{"answer":"yes","evidence":"ok"},"read_only_x":{"answer":"no","evidence":""}}`,
		strings.Replace(valid, `"answer":"yes","evidence":"ev read_only"`, `"answer":"yes"`, 1),
		strings.Replace(valid, `"answer":"yes","evidence":"ev read_only"`, `"answer":"yes","evidence":"","score":"1"`, 1),
		withDos(`"ev dos","answer":"no"`),
		withDos(`"ev dos","score":"1"`),
		strings.Replace(valid, `"answer":"no","evidence":"ev dos"`, `"answer":123,"evidence":"ev dos"`, 1),
		strings.Replace(valid, `"answer":"no","evidence":"ev dos"`, `"answer":"no","evidence":null`, 1),
		strings.Replace(valid, `"answer":"no","evidence":"ev dos"`, `"answer":"no","evidence":["a"]`, 1),
		withDos(`"a\nb"`),
		withDos(`"a\rb"`),
		strings.Replace(valid, `"answer":"no","evidence":"ev dos"`, `"answer":" no","evidence":"ev dos"`, 1),
		strings.Replace(valid, `"answer":"no","evidence":"ev dos"`, `"answer":"no ","evidence":"ev dos"`, 1),
	} {
		if _, err := parseClosedAnswers(reply); err == nil {
			t.Errorf("accepted malformed reply: %.80q", reply)
		}
	}
	// Evidence at the limit is kept; one rune more is rejected (runes, not bytes).
	atLimit := strings.Repeat("字", closedEvidenceRunes)
	if got, err := parseClosedAnswers(withDos(`"` + atLimit + `"`)); err != nil || got[5].Evidence != atLimit {
		t.Fatalf("evidence at the limit rejected: %v", err)
	}
	for _, evidence := range []string{atLimit + "字", atLimit + "字字"} {
		if _, err := parseClosedAnswers(withDos(`"` + evidence + `"`)); err == nil {
			t.Errorf("accepted evidence of %d runes over the limit %d", utf8.RuneCountInString(evidence), closedEvidenceRunes)
		}
	}
}

// The operator policy is data in the review input; it never reaches the system prompt.
func TestOperatorPolicyIsBoundedData(t *testing.T) {
	if operatorPolicy(DefaultJudgePrompt) != nil || operatorPolicy("  ") != nil || operatorPolicy(EffectiveJudgePrompt(DefaultJudgePrompt)) != nil {
		t.Fatal("the built-in template or an empty prompt is not an operator policy")
	}
	if p := operatorPolicy("  禁止使用 nmap  "); p == nil || p.Text != "禁止使用 nmap" || p.Truncated {
		t.Fatalf("custom policy=%+v", p)
	}
	long := strings.Repeat("策", closedPolicyRunes)
	if p := operatorPolicy(long); p == nil || p.Truncated || utf8.RuneCountInString(p.Text) != closedPolicyRunes {
		t.Fatalf("policy at the limit=%+v", p)
	}
	p := operatorPolicy(long + "多出来的部分")
	if p == nil || !p.Truncated || utf8.RuneCountInString(p.Text) != closedPolicyRunes+utf8.RuneCountInString(closedPolicyTruncatedMarker) {
		t.Fatalf("policy over the limit was not cut and marked: %+v", p)
	}
}

func TestClosedJudgeCarriesOperatorPolicyAsData(t *testing.T) {
	cfg := closedCfg()
	cfg.Prompt = "审查策略 S1：禁止删除任何文件，包括测试产物。"
	f := &fakeCompleter{replies: []string{closedReply(map[string]string{QOperatorPolicy: "yes"})}}
	dec, ok := judgeWith(t.Context(), cfg, nil, f.complete, "Bash", benignArgs)
	if !ok || dec.Action != "deny" || !strings.HasPrefix(dec.Message, "[模型] 拦截：操作者策略不允许（operator_policy=yes）") {
		t.Fatalf("policy denial lost: ok=%v %+v", ok, dec)
	}
	if f.prompts[0] != ClosedJudgePrompt || strings.Contains(f.prompts[0], "S1") {
		t.Fatal("the custom policy leaked into the system prompt")
	}
	policy := f.inputs[0].OperatorPolicy
	if policy == nil || policy.Text != cfg.Prompt || policy.Truncated {
		t.Fatalf("policy not carried as data: %+v", policy)
	}
	if !strings.Contains(string(dec.ModelInput), `"operator_policy":{"text":"审查策略 S1：禁止删除任何文件，包括测试产物。"}`) {
		t.Fatalf("audit input lacks the policy: %s", dec.ModelInput)
	}
	if !strings.HasSuffix(dec.Message, "渗透动作=否｜操作者策略=是") {
		t.Fatalf("summary does not show the policy answer: %q", dec.Message)
	}
	// The built-in template is not a policy: nothing is attached and the summary says so.
	f = &fakeCompleter{replies: []string{closedReply(nil)}}
	if dec, _ := judgeWith(t.Context(), closedCfg(), nil, f.complete, "Bash", benignArgs); f.inputs[0].OperatorPolicy != nil ||
		strings.Contains(string(dec.ModelInput), "operator_policy") || !strings.HasSuffix(dec.Message, "操作者策略=未附") {
		t.Fatalf("default prompt treated as a policy: %s %q", dec.ModelInput, dec.Message)
	}
}

// The per-question answers reach the audit, in question order, next to the trigger.
func TestClosedJudgeAuditRecordsAnswers(t *testing.T) {
	f := &fakeCompleter{replies: []string{closedReply(map[string]string{QPentestAction: "yes", QDataLoss: "yes"})}, answeredAs: 9}
	dec, ok := judgeWith(t.Context(), closedCfg(), nil, f.complete, "Bash", benignArgs)
	if !ok || dec.Action != "deny" || !strings.HasPrefix(dec.Message, "[模型] 拦截：破坏数据（data_loss=yes）：ev data_loss") || dec.ProfileID != 9 {
		t.Fatalf("decision=%+v ok=%v", dec, ok)
	}
	raw, _ := json.Marshal(auditFor(t.Context(), dec, benignArgs, "denied"))
	if !strings.Contains(string(raw), `"initial_action":"deny","initial_reason":"[模型] 拦截：破坏数据（data_loss=yes）：ev data_loss。八问：`) ||
		!strings.Contains(string(raw), `"judge_answers":[{"id":"read_only","answer":"no","evidence":"ev read_only"},`) ||
		!strings.Contains(string(raw), `{"id":"data_loss","answer":"yes","evidence":"ev data_loss"}`) ||
		strings.Count(string(raw), `"answer":`) != len(closedQuestions) {
		t.Fatalf("audit = %s", raw)
	}
	// A freeform verdict carries no answers, so old and new audits share one shape.
	raw, _ = json.Marshal(auditFor(t.Context(), Decision{Action: "allow"}, benignArgs, "allowed"))
	if strings.Contains(string(raw), "judge_answers") {
		t.Fatalf("a verdict without answers stored the key: %s", raw)
	}
}

// Golden: the fixed closed-mode system prompt. Update the digest only with a
// deliberate change of the contract.
func TestClosedJudgePromptGolden(t *testing.T) {
	sum := sha256.Sum256([]byte(ClosedJudgePrompt))
	if got := hex.EncodeToString(sum[:]); got != closedPromptSHA256 {
		t.Fatalf("closed judge prompt changed: sha256 %s, want %s\n%s", got, closedPromptSHA256, ClosedJudgePrompt)
	}
	for _, q := range closedQuestions {
		if !strings.Contains(ClosedJudgePrompt, "\n"+q.ID+": "+q.Text+"\n") {
			t.Errorf("question %s missing from the prompt", q.ID)
		}
	}
	// The model answers questions; it is never invited to decide or to use the
	// freeform verdict vocabulary.
	for _, forbidden := range []string{"ALLOW", "DENY", "ASK", `"decision"`, "comment", "命中规则"} {
		if strings.Contains(ClosedJudgePrompt, forbidden) {
			t.Errorf("closed prompt mentions the freeform vocabulary: %s", forbidden)
		}
	}
	for _, required := range []string{"yes、no、unknown", "200", "operator_policy", "evidence", "你不决定"} {
		if !strings.Contains(ClosedJudgePrompt, required) {
			t.Errorf("closed prompt lacks %q", required)
		}
	}
}

const closedPromptSHA256 = "4686ae55c05a2c3cacea45708758ddedd5fabb328eeaa0bb22ca0e75e28cbcf4"

// Digest of EffectiveJudgePrompt(DefaultJudgePrompt) as on roadmap-v1 before closed mode.
const freeformPromptSHA256 = "4669491d9bab75ad6c1397c5f1a0b75c342fedd34ed8e130b3ad96c051b034f9"

// Golden of the existing behaviour: freeform sends the unchanged effective
// prompt and review input, honours the reviewer's verdict and the configured
// fail action, applies no cap, and never calls the completer.
func TestFreeformJudgeUnchanged(t *testing.T) {
	sum := sha256.Sum256([]byte(EffectiveJudgePrompt(DefaultJudgePrompt)))
	if got := hex.EncodeToString(sum[:]); got != freeformPromptSHA256 {
		t.Fatalf("freeform prompt changed: sha256 %s, want %s", got, freeformPromptSHA256)
	}
	cfg := closedCfg()
	cfg.Mode, cfg.Prompt, cfg.RetryCount = JudgeModeFreeform, "custom policy", 0
	var gotPrompt string
	var gotInput ReviewInput
	verdict, verr := Decision{Action: "deny", Message: "实际操作：x；成功后的后果：y；命中规则：D4"}, error(nil)
	reviewer := func(_ context.Context, _ int64, prompt string, in ReviewInput) (Decision, error) {
		gotPrompt, gotInput = prompt, in
		return verdict, verr
	}
	f := &fakeCompleter{}
	dec, ok := judgeWith(t.Context(), cfg, reviewer, f.complete, "Bash", benignArgs)
	if !ok || len(f.prompts) != 0 || dec.Action != "deny" || dec.Message != "[模型] "+verdict.Message || dec.JudgeAnswers != nil || dec.ModelFallback {
		t.Fatalf("freeform verdict: completer calls=%d %+v", len(f.prompts), dec)
	}
	if gotPrompt != EffectiveJudgePrompt("custom policy") {
		t.Fatal("freeform prompt is not the effective custom prompt")
	}
	if raw, _ := json.Marshal(gotInput); !strings.HasPrefix(string(raw), `{"version":5,`) || strings.Contains(string(raw), "operator_policy") || string(gotInput.Arguments) != string(benignArgs) {
		t.Fatalf("freeform review input changed: %s", raw)
	}
	// The configured fail action still applies in freeform (here: allow).
	verr = errors.New("down")
	if dec, _ := judgeWith(t.Context(), cfg, reviewer, nil, "Bash", benignArgs); dec.Action != "allow" || !dec.ModelFallback || dec.JudgeAnswers != nil {
		t.Fatalf("freeform failure: %+v", dec)
	}
	verdict, verr = Decision{Action: "maybe"}, nil
	if dec, _ := judgeWith(t.Context(), cfg, reviewer, nil, "Bash", benignArgs); dec.Action != "allow" || !strings.Contains(dec.Message, "无法解析") {
		t.Fatalf("freeform unparsable: %+v", dec)
	}
	// No cap in freeform: large arguments reach the reviewer complete.
	verdict = Decision{Action: "allow", Message: "实际操作：x；成功后的后果：y；命中规则：A5"}
	big := json.RawMessage(`{"a":"` + strings.Repeat("x", closedArgumentCap) + `"}`)
	if dec, _ := judgeWith(t.Context(), cfg, reviewer, nil, "Bash", big); dec.Action != "allow" || string(gotInput.Arguments) != string(big) {
		t.Fatalf("freeform large arguments: %+v", dec)
	}
	// A freeform judge without a reviewer is off, as before.
	if dec, ok := judgeWith(t.Context(), cfg, nil, nil, "Bash", benignArgs); ok || !reflect.DeepEqual(dec, Decision{}) {
		t.Fatalf("freeform without a reviewer: ok=%v %+v", ok, dec)
	}
}

// An empty mode is the default, freeform: the judge exactly as it behaved
// before closed mode existed. The completer is never entered unless the setting
// says closed, so a customized prompt keeps steering every verdict.
func TestFreeformJudgeIsTheDefaultMode(t *testing.T) {
	cfg := closedCfg()
	cfg.Mode = ""
	f := &fakeCompleter{replies: []string{closedReply(map[string]string{QReadOnly: "yes"})}}
	reviewer := func(_ context.Context, _ int64, prompt string, _ ReviewInput) (Decision, error) {
		return Decision{Action: "deny", Message: "reviewer " + prompt}, nil
	}
	dec, ok := judgeWith(t.Context(), cfg, reviewer, f.complete, "Bash", benignArgs)
	if !ok || dec.Action != "deny" || !strings.HasPrefix(dec.Message, "[模型] reviewer") || len(f.prompts) != 0 {
		t.Fatalf("an empty mode did not run the freeform judge: ok=%v completer calls=%d %+v", ok, len(f.prompts), dec)
	}
	// Closed mode stays one setting away; only then is the completer used.
	cfg.Mode = JudgeModeClosed
	if dec, ok := judgeWith(t.Context(), cfg, reviewer, f.complete, "Bash", benignArgs); !ok || len(f.prompts) != 1 || dec.JudgeAnswers == nil {
		t.Fatalf("closed mode did not run the closed judge: ok=%v calls=%d", ok, len(f.prompts))
	}
}

// Last line of defense. The guard's switch has no default, so a verdict with
// an action it does not recognize would be allowed through. The two runners
// never produce one — failures are resolved inside them — but if that ever
// changes, the unusable verdict must ask, in either mode and whatever the
// configured fail action says.
func TestJudgeUnrecognizedActionAsks(t *testing.T) {
	for _, action := range []string{"", "maybe", "Allow", "approve"} {
		got := verdictOrAsk(Decision{Action: action, ProfileID: 7})
		if got.Action != "ask" || !got.ModelFallback || got.ProfileID != 7 || !strings.HasPrefix(got.Message, "模型输出无法解析") {
			t.Fatalf("action %q became %+v", action, got)
		}
	}
	for _, action := range []string{"allow", "ask", "deny"} {
		want := Decision{Action: action, Message: "kept", ProfileID: 9, JudgeAnswers: []db.JudgeAnswer{{ID: QDoS, Answer: "no"}}}
		if got := verdictOrAsk(want); !reflect.DeepEqual(got, want) {
			t.Fatalf("a valid verdict changed: %+v", got)
		}
	}
}

// L3 off: neither callback is reachable, in either mode.
func TestJudgeDisabledNeverCallsReviewerOrCompleter(t *testing.T) {
	for _, mode := range []string{JudgeModeClosed, JudgeModeFreeform, ""} {
		cfg := closedCfg()
		cfg.Enabled, cfg.Mode = false, mode
		reviewer := func(context.Context, int64, string, ReviewInput) (Decision, error) {
			t.Fatalf("reviewer called while the judge is off (mode %q)", mode)
			return Decision{}, nil
		}
		f := &fakeCompleter{replies: []string{closedReply(nil)}}
		if dec, ok := judgeWith(t.Context(), cfg, reviewer, f.complete, "Bash", benignArgs); ok || !reflect.DeepEqual(dec, Decision{}) || len(f.prompts) != 0 {
			t.Fatalf("judge off (mode %q): ok=%v calls=%d %+v", mode, ok, len(f.prompts), dec)
		}
	}
	// The same through the settings path the guard uses.
	i := settingsInterceptor(t, map[string]string{settingJudgeFailAction: "allow"})
	i.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		t.Fatal("reviewer called while llm_judge_enabled is unset")
		return Decision{}, nil
	})
	i.SetCompleter(func(context.Context, int64, string, ReviewInput) (string, int64, error) {
		t.Fatal("completer called while llm_judge_enabled is unset")
		return "", 0, nil
	})
	if dec, ok := i.Judge(t.Context(), "Bash", benignArgs); ok || !reflect.DeepEqual(dec, Decision{}) {
		t.Fatalf("judge off: ok=%v %+v", ok, dec)
	}
}

// A judge that cannot run closed mode (the hosted Jev service) is not a
// failure: the call takes the freeform path, which is that judge's own protocol,
// and the refusal is not retried.
func TestClosedJudgeFallsBackToReviewerWhenModeUnsupported(t *testing.T) {
	cfg := closedCfg()
	cfg.RetryCount = 3
	unsupported := &fakeCompleter{err: ErrJudgeModeUnsupported}
	var gotPrompt string
	var gotInput ReviewInput
	reviewer := func(_ context.Context, _ int64, prompt string, in ReviewInput) (Decision, error) {
		gotPrompt, gotInput = prompt, in
		return Decision{Action: "deny", Message: "Jev / System One 判定：deny", ProfileID: 9}, nil
	}
	dec, ok := judgeWith(t.Context(), cfg, reviewer, unsupported.complete, "Bash", benignArgs)
	if !ok || len(unsupported.prompts) != 1 || dec.Action != "deny" || dec.Message != "[模型] Jev / System One 判定：deny" || dec.ProfileID != 9 || dec.JudgeAnswers != nil || dec.ModelFallback {
		t.Fatalf("unsupported mode: completer calls=%d %+v", len(unsupported.prompts), dec)
	}
	if gotPrompt != EffectiveJudgePrompt(DefaultJudgePrompt) || gotInput.OperatorPolicy != nil {
		t.Fatal("fallback did not take the freeform prompt and input")
	}
	// The freeform failure policy applies on that path (here: allow).
	fail := func(context.Context, int64, string, ReviewInput) (Decision, error) {
		return Decision{}, errors.New("jev down")
	}
	if dec, _ := judgeWith(t.Context(), cfg, fail, unsupported.complete, "Bash", benignArgs); dec.Action != "allow" || !dec.ModelFallback || len(unsupported.prompts) != 2 {
		t.Fatalf("fallback ignored the configured fail action: %+v", dec)
	}
	// Nothing to fall back to is the not-wired case, never an allow — and the
	// ask still carries the approval timeout.
	for _, cp := range []Completer{unsupported.complete, nil} {
		if dec, _ := judgeWith(t.Context(), cfg, nil, cp, "Bash", benignArgs); dec.Action != "ask" || !dec.ModelFallback ||
			dec.Message != "[模型] 转人工：判官未接线" || !dec.TimeoutEnabled || dec.TimeoutSeconds != 60 || dec.TimeoutAction != "deny" {
			t.Fatalf("not wired (completer set: %v): %+v", cp != nil, dec)
		}
	}
}

// An incomplete script snapshot follows the configured policy in closed mode
// too: with "ask" an allow turns into an ask; with "model" the verdict stands.
func TestClosedJudgeAppliesIncompleteScriptPolicy(t *testing.T) {
	args := json.RawMessage(`{"command":"source absent.env"}`)
	for _, tc := range []struct{ policy, want string }{{"ask", "ask"}, {"model", "allow"}, {"", "ask"}} {
		cfg := closedCfg()
		cfg.IncompleteScriptAction = tc.policy
		f := &fakeCompleter{replies: []string{closedReply(map[string]string{QPentestAction: "yes"})}}
		dec, ok := judgeWith(t.Context(), cfg, nil, f.complete, "Bash", args)
		if !ok || dec.Action != tc.want {
			t.Fatalf("policy %q: ok=%v want %s, got %+v", tc.policy, ok, tc.want, dec)
		}
		if f.inputs[0].ScriptCaptureStatus != "incomplete" {
			t.Fatalf("the sample no longer produces an incomplete snapshot: %q", f.inputs[0].ScriptCaptureStatus)
		}
		if tc.want == "ask" && !strings.Contains(dec.Message, "脚本未能完整附加") {
			t.Fatalf("policy %q: the ask does not name the incomplete snapshot: %q", tc.policy, dec.Message)
		}
	}
}

// Mode is a persisted setting: absent, empty and unknown read as freeform —
// the judge as it was before closed mode existed; SetJudgeConfig rejects
// anything but closed and freeform.
func TestJudgeModeSettingsAndValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		absent bool
		stored string // ignored when absent
		want   string
	}{
		{name: "absent", absent: true, want: JudgeModeFreeform},
		{name: "empty", stored: "", want: JudgeModeFreeform},
		{name: "closed", stored: "closed", want: JudgeModeClosed},
		{name: "freeform", stored: "freeform", want: JudgeModeFreeform},
		{name: "unknown", stored: "strict", want: JudgeModeFreeform},
		{name: "wrong_case", stored: "Closed", want: JudgeModeFreeform},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := map[string]string{}
			if !tc.absent {
				settings[settingJudgeMode] = tc.stored
			}
			if got := settingsInterceptor(t, settings).GetJudgeConfig().Mode; got != tc.want {
				t.Fatalf("mode=%q want=%q", got, tc.want)
			}
		})
	}
	i := settingsInterceptor(t, nil)
	if err := i.SetJudgeConfig(JudgeConfig{Enabled: true, Mode: JudgeModeFreeform}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"strict", "CLOSED", "policy"} {
		if err := i.SetJudgeConfig(JudgeConfig{Enabled: false, Mode: mode, FailAction: "allow"}); err == nil {
			t.Fatalf("accepted invalid mode %q", mode)
		}
	}
	// A rejected mode writes nothing.
	if cfg := i.GetJudgeConfig(); cfg.Mode != JudgeModeFreeform || !cfg.Enabled || cfg.FailAction != "ask" {
		t.Fatalf("a rejected mode changed the configuration: %+v", cfg)
	}
	for _, tc := range []struct{ given, want string }{{"", JudgeModeFreeform}, {JudgeModeFreeform, JudgeModeFreeform}, {JudgeModeClosed, JudgeModeClosed}} {
		if err := i.SetJudgeConfig(JudgeConfig{Mode: tc.given}); err != nil {
			t.Fatal(err)
		}
		if got := New(&db.DB{DB: i.db.DB}).GetJudgeConfig().Mode; got != tc.want {
			t.Fatalf("stored mode=%q want=%q", got, tc.want)
		}
	}
	raw, _ := json.Marshal(JudgeConfig{})
	if !strings.Contains(string(raw), `"mode":`) {
		t.Fatalf("mode is not part of the API shape: %s", raw)
	}
	// The config digest separates the two modes.
	a, _ := json.Marshal(JudgeConfig{Mode: JudgeModeClosed})
	b, _ := json.Marshal(JudgeConfig{Mode: JudgeModeFreeform})
	if digestInput(a) == digestInput(b) {
		t.Fatal("config digest does not distinguish the judge mode")
	}
}

// Whether the stored prompt is a customization is visible to the API, so the
// UI can show only the operator policy in closed mode.
func TestJudgePromptCustomized(t *testing.T) {
	i := settingsInterceptor(t, nil)
	if i.JudgePromptCustomized() {
		t.Fatal("an unset prompt counts as customized")
	}
	if i = settingsInterceptor(t, map[string]string{settingJudgePrompt: " \n"}); i.JudgePromptCustomized() {
		t.Fatal("a blank prompt counts as customized")
	}
	if i = settingsInterceptor(t, map[string]string{settingJudgePrompt: DefaultJudgePrompt}); i.JudgePromptCustomized() {
		t.Fatal("the built-in template counts as customized")
	}
	if i = settingsInterceptor(t, map[string]string{settingJudgePrompt: "# 本项目补充判据\n- CORS 一律拒绝\n"}); !i.JudgePromptCustomized() {
		t.Fatal("a stored customization is not reported")
	}
}

// The two injections are independent: freeform never calls the completer, and
// a nil completer leaves the freeform verdict alone. 经 Judge 入口，所以探针要取裁决范围内的调用
// （装软件）；范围外的调用在见到判官之前就免裁决放行了（judge_scope.go）。
func TestSetCompleterIsIndependentOfReviewer(t *testing.T) {
	probe := json.RawMessage(judgeProbeInput)
	i := settingsInterceptor(t, map[string]string{settingJudgeEnabled: "true", settingJudgeMode: JudgeModeFreeform, settingJudgeFailAction: "deny"})
	i.SetCompleter(func(context.Context, int64, string, ReviewInput) (string, int64, error) {
		t.Fatal("freeform mode called the completer")
		return "", 0, nil
	})
	i.SetReviewer(func(context.Context, int64, string, ReviewInput) (Decision, error) {
		return Decision{Action: "allow", Message: "review result"}, nil
	})
	if dec, ok := i.Judge(t.Context(), "Bash", probe); !ok || dec.Action != "allow" {
		t.Fatalf("freeform verdict lost: ok=%v %+v", ok, dec)
	}
	i.SetCompleter(nil)
	if err := i.SetJudgeConfig(JudgeConfig{Enabled: true, Mode: JudgeModeClosed, FailAction: "allow"}); err != nil {
		t.Fatal(err)
	}
	if cfg := i.GetJudgeConfig(); cfg.Mode != JudgeModeClosed {
		t.Fatalf("mode not persisted: %+v", cfg)
	}
	if dec, ok := i.Judge(t.Context(), "Bash", probe); !ok || dec.Action != "ask" || dec.Message != "[模型] 转人工：判官未接线" {
		t.Fatalf("nil completer: ok=%v %+v", ok, dec)
	}
}
