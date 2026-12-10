// Package intercept implements the user-configurable tool-call interception layer.
// Rules are loaded from the database, cached in memory, and evaluated in priority
// order (highest first) on every PreToolUse event. Three actions are supported:
//
//   - allow: immediately permits the call, skipping lower-priority rules.
//   - deny:  blocks the call and returns a message to the model.
//   - ask:   blocks the call, creates an intercept_pending record, writes an
//     activity to the active conversation, then waits for the user to approve or
//     deny via the /api/intercept/pending/{id}/decide endpoint.
//
// The timeout behaviour is configurable at runtime via SetTimeoutConfig.
package intercept

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ctxKey is the unexported context key type to avoid collisions.
type ctxKey int

// ConvIDKey stores the active conversation ID in a context.Context so the
// interceptor can associate "ask" pending records with the right conversation.
const ConvIDKey ctxKey = 0

// WithConvID returns a child context carrying convID.
func WithConvID(ctx context.Context, convID int64) context.Context {
	return context.WithValue(ctx, ConvIDKey, convID)
}

// ConvIDFromContext extracts the conversation ID (0 if absent).
func ConvIDFromContext(ctx context.Context) int64 {
	v, _ := ctx.Value(ConvIDKey).(int64)
	return v
}

// taskCtxKey is a separate unexported key type for task context values.
type taskCtxKey int

const (
	taskInfoCtxKey taskCtxKey = 1
	taskEmitCtxKey taskCtxKey = 2
)

type taskCtxInfo struct{ taskID, agentName string }

// WithTaskContext injects task metadata and an emit function into ctx so that
// HandleAsk can tag pending records and write intercept_request activities to
// the task's exploration stream (making them appear inline in session transcripts).
func WithTaskContext(ctx context.Context, taskID, agentName string, emit func(db.Activity)) context.Context {
	ctx = context.WithValue(ctx, taskInfoCtxKey, taskCtxInfo{taskID, agentName})
	if emit != nil {
		ctx = context.WithValue(ctx, taskEmitCtxKey, emit)
	}
	return ctx
}

func taskInfoFromCtx(ctx context.Context) (taskID, agentName string) {
	if v, ok := ctx.Value(taskInfoCtxKey).(taskCtxInfo); ok {
		return v.taskID, v.agentName
	}
	return "", ""
}

// TaskIDFromContext 把 ctx 里的任务 id 字符串解析为 int64；空/非法 → 0。
// chat 会话与老路径没有 task id（返回 0），范围闸门据此放行。
func TaskIDFromContext(ctx context.Context) int64 {
	taskID, _ := taskInfoFromCtx(ctx)
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

func taskEmitFromCtx(ctx context.Context) func(db.Activity) {
	f, _ := ctx.Value(taskEmitCtxKey).(func(db.Activity))
	return f
}

// compiledRule is an InterceptRule with the regex pre-compiled (nil for string rules).
type compiledRule struct {
	db.InterceptRule
	re *regexp.Regexp
}

// pendingManager tracks in-flight "ask" requests via per-request channels.
type pendingManager struct {
	mu sync.Mutex
	ch map[int64]chan bool
}

func newPendingManager() *pendingManager { return &pendingManager{ch: map[int64]chan bool{}} }

func (p *pendingManager) add(id int64) chan bool {
	ch := make(chan bool, 1)
	p.mu.Lock()
	p.ch[id] = ch
	p.mu.Unlock()
	return ch
}

func (p *pendingManager) resolve(id int64, allowed bool) {
	p.mu.Lock()
	ch, ok := p.ch[id]
	delete(p.ch, id)
	p.mu.Unlock()
	if ok {
		ch <- allowed
	}
}

func (p *pendingManager) remove(id int64) {
	p.mu.Lock()
	delete(p.ch, id)
	p.mu.Unlock()
}

// Reviewer runs the LLM fallback judge for one tool call and returns its verdict
// as a Decision (Action ∈ allow|ask|deny; empty Action means the reply could not
// be parsed). It is injected by the server layer so the intercept package stays
// free of any llm dependency. profileID == 0 means "use the active/default profile".
type Reviewer func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error)

// Completer returns the raw model reply for one closed-judge attempt. The reply
// is never a decision: closed mode parses it into per-question answers and
// takes the decision in code. A judge that cannot run closed mode returns
// ErrJudgeModeUnsupported. profileID == 0 means "use the active/default profile";
// the returned id is the profile that actually answered, for the audit.
type Completer func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (text string, answeredAs int64, err error)

// Interceptor loads intercept rules from the database and evaluates them on
// tool calls. It is safe for concurrent use.
type Interceptor struct {
	db           *db.DB
	mu           sync.RWMutex
	cached       []compiledRule  // sorted by priority DESC; nil means not loaded yet
	enabledTools map[string]bool // nil means not loaded yet
	pending      *pendingManager
	reviewer     Reviewer  // nil = LLM fallback judge not wired
	completer    Completer // nil = closed-question judge not wired

	// alwaysAllow 是「本任务一直放行」的落范围钩子（任务 14）。由 server 层接线到
	// Manager.recordAlwaysAllowScope；nil = 不落范围（仍放行本次）。
	alwaysAllow func(ctx context.Context, pending *db.InterceptDetail) (scopeAdded bool, err error)

	// 资产闸门的规则缓存（asset_intercept_rules）。与 L1 规则分开缓存，
	// 因为它的失效时机不同（资产页改动 vs 拦截页改动）。
	assetRules    []db.AssetInterceptRule
	assetRulesSet bool

	// policyResolver 是档位策略的来源（由 server 层按 ctx 上的档位 Runtime 接线）。
	// nil = 未接线：既有调用点与单测行为逐字节不变。
	policyResolver func(ctx context.Context) *ProfilePolicy
}

// SetReviewer installs the LLM fallback judge callback. Passing nil disables it.
func (i *Interceptor) SetReviewer(r Reviewer) {
	i.mu.Lock()
	i.reviewer = r
	i.mu.Unlock()
}

// SetCompleter installs the closed-question judge callback. Passing nil leaves
// an enabled closed judge with nowhere to send a call: it asks, it never allows.
func (i *Interceptor) SetCompleter(c Completer) {
	i.mu.Lock()
	i.completer = c
	i.mu.Unlock()
}

// SetAlwaysAllowHook installs the "本任务一直放行" scope-recording hook. Passing nil
// leaves "always" as放行-this-call-only (no scope write). The hook runs AFTER the
// approval is persisted, so a hook failure never rolls the decision back.
func (i *Interceptor) SetAlwaysAllowHook(fn func(ctx context.Context, pending *db.InterceptDetail) (scopeAdded bool, err error)) {
	i.mu.Lock()
	i.alwaysAllow = fn
	i.mu.Unlock()
}

// defaultEnabledTools is the hard-coded set of tools that enter the intercept
// rule system when no intercept_enabled_tools setting has been saved.
var defaultEnabledTools = []string{
	"Bash", "WebFetch", "web_search",
	"shell_open", "shell_send",
	"Write", "Edit", "MultiEdit",
	// Monitor 与 Bash 同一个执行底层（后台 Spawn），绕开它等于留后台入口。
	"Monitor",
	// add_poc 写共享 PoC 库，人工审批落在规则层（内置规则判 ask）：不在清单里就不过任何规则。
	db.PocAddToolName,
}

// New creates an Interceptor backed by d. The rule cache is lazy-loaded on
// first use.
func New(d *db.DB) *Interceptor {
	return &Interceptor{db: d, pending: newPendingManager()}
}

// Invalidate clears the in-memory rule cache and the enabled-tools cache.
// The next call to Match or IsToolEnabled will reload from the database.
// Call this after any CRUD operation on rules or tool config.
func (i *Interceptor) Invalidate() {
	i.mu.Lock()
	i.cached = nil
	i.enabledTools = nil
	i.assetRules = nil
	i.assetRulesSet = false
	i.mu.Unlock()
}

func (i *Interceptor) loadLocked() error {
	rules, err := i.db.ListInterceptRules()
	if err != nil {
		return err
	}
	var out []compiledRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				// 坏正则跳过而非崩溃，但必须留痕——否则规则被静默丢弃无人知晓。
				log.Printf("[intercept] 规则 %d(%s) 正则编译失败，已跳过: %v", r.ID, r.Name, err)
				continue
			}
			cr.re = re
		}
		out = append(out, cr)
	}
	if out == nil {
		out = []compiledRule{} // 空规则集也视为已加载：nil 会让 rules() 每次调用重查 DB
	}
	i.cached = out

	// Load enabled-tools set from settings, falling back to hard-coded defaults.
	val, ok, _ := i.db.GetSetting("intercept_enabled_tools")
	if !ok {
		i.enabledTools = defaultsEnabledTools()
	} else {
		names, err := parseEnabledTools(val)
		if err != nil {
			// fail-closed：值损坏时回落默认集合，而不是空集合。
			// 空集合会让 IsToolEnabled 恒为 false —— L1 规则与 L3 模型兜底同时
			// 静默失效，且没有任何提示。这是安全开关，「读不懂」必须偏向"仍然拦截"。
			log.Printf("[intercept] intercept_enabled_tools 值非法(%v)，回落默认拦截范围 %d 个工具",
				err, len(defaultEnabledTools))
			i.enabledTools = defaultsEnabledTools()
		} else {
			m := make(map[string]bool, len(names))
			for _, n := range names {
				m[n] = true
			}
			i.enabledTools = m
		}
	}
	return nil
}

// defaultsEnabledTools 返回内置默认拦截范围的集合副本。
func defaultsEnabledTools() map[string]bool {
	m := make(map[string]bool, len(defaultEnabledTools))
	for _, n := range defaultEnabledTools {
		m[n] = true
	}
	return m
}

func (i *Interceptor) rules() ([]compiledRule, error) {
	i.mu.RLock()
	if i.cached != nil {
		out := i.cached
		i.mu.RUnlock()
		return out, nil
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cached != nil {
		return i.cached, nil
	}
	if err := i.loadLocked(); err != nil {
		return nil, err
	}
	return i.cached, nil
}

// IsToolEnabled returns true if the named tool is in the intercept-enabled set
// (i.e. it should enter the rule-matching path). Uses the same double-check lock
// pattern as rules().
func (i *Interceptor) IsToolEnabled(name string) bool {
	i.mu.RLock()
	if i.enabledTools != nil {
		v := i.enabledTools[name]
		i.mu.RUnlock()
		return v
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.enabledTools == nil {
		if err := i.loadLocked(); err != nil {
			// 加载失败不得静默 fail-open（否则规则匹配、资产闸门前置判定、
			// Judge 兜底整层被跳过且无任何痕迹）。按"启用"放行进拦截链：
			// 规则缓存为空时规则匹配自然不命中，但资产黑名单等防线保持工作。
			log.Printf("[intercept] 拦截工具清单加载失败，本次按启用处理: %v", err)
			return true
		}
	}
	if i.enabledTools == nil {
		return false
	}
	return i.enabledTools[name]
}

// GetEnabledTools returns the ordered list of tool names that are currently
// configured to enter the intercept rule system. When the setting has never been
// saved the hard-coded default list is returned.
func (i *Interceptor) GetEnabledTools() ([]string, error) {
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		return nil, err
	}
	return enabledToolsList(val, ok), nil
}

// parseEnabledTools 把保存的拦截范围解成有序清单。值读不懂时回错误——运行期（loadLocked）与
// 拦截页（enabledToolsList）遇到它都回落默认清单，解析只有这一处。
func parseEnabledTools(value string) ([]string, error) {
	var names []string
	if err := json.Unmarshal([]byte(value), &names); err != nil {
		return nil, err
	}
	return names, nil
}

// enabledToolsList 是拦截页看到的拦截范围，必须与运行期生效的是同一份：从没保存过、或者值读不懂
// 时是默认清单（运行期 loadLocked 遇到这两种情形用的也是它）。以前值读不懂时这里回空清单，
// 页面显示成「一个都没勾」——管理员随手一保存就把拦截范围写空，add_poc 的审批跟着消失。
func enabledToolsList(saved string, exists bool) []string {
	if exists {
		names, err := parseEnabledTools(saved)
		if err == nil {
			return names
		}
		log.Printf("[intercept] intercept_enabled_tools 值非法(%v)，拦截页按默认拦截范围显示（%d 个工具）",
			err, len(defaultEnabledTools))
	}
	out := make([]string, len(defaultEnabledTools))
	copy(out, defaultEnabledTools)
	return out
}

// SetEnabledTools persists the list of tool names that should enter the intercept
// rule system, then invalidates the cache so the next call picks up the new list.
func (i *Interceptor) SetEnabledTools(tools []string) error {
	b, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	if err := i.db.SetSetting("intercept_enabled_tools", string(b)); err != nil {
		return err
	}
	i.Invalidate()
	return nil
}

// Decision is the outcome of a successful rule match.
type Decision struct {
	ModelInput       json.RawMessage
	ModelInputDigest string
	ModelFallback    bool
	RuleName         string
	ConfigDigest     string
	ProfileID        int64
	Action           string // "allow" | "deny" | "ask"
	Message          string
	// ScopeTarget 是范围闸门这次点名的那**一个**越界目标（主机/IP/网段的原始候选串）。
	// 只有范围闸门会设置它；「本任务一直放行」据此只落这一个被确认过的范围条目，而不是
	// 入参里提取到的全部候选（安全复核问题 1）。经 auditFor 持久化到 intercept_pending.audit。
	ScopeTarget    string
	RuleID         int64
	TimeoutEnabled bool
	TimeoutSeconds int
	TimeoutAction  string // "deny" | "allow"
	// JudgeAnswers 是闭式问句判官对每个固定问题的回答（按问题顺序），经 auditFor 持久化到
	// intercept_pending.audit.judge_answers。自由策略判官与规则裁决没有。
	JudgeAnswers []db.JudgeAnswer
}

// --- LLM fallback judge ---

// Judge settings keys (stored in the settings KV table). See docs §3.
const (
	settingJudgeEnabled          = "llm_judge_enabled"
	settingJudgeMode             = "llm_judge_mode"
	settingJudgeProfileID        = "llm_judge_profile_id"
	settingJudgePrompt           = "llm_judge_prompt"
	settingJudgeTimeoutSecs      = "llm_judge_timeout_seconds"
	settingJudgeRetryCount       = "llm_judge_retry_count"
	settingJudgeRetryIntervalMS  = "llm_judge_retry_interval_ms"
	settingJudgeFailAction       = "llm_judge_fail_action"
	settingJudgeAskTimeoutSecs   = "llm_judge_ask_timeout_seconds"
	settingJudgeAskTimeoutAction = "llm_judge_ask_timeout_action"
	settingJudgeIncompleteScript = "llm_judge_incomplete_script_action"
	settingJudgeConfidence       = "llm_judge_confidence_threshold"
	// settingJudgeTaskFailAction 是任务里（不是对话里）判官失败时的动作：2026-12-10 老大定，任务 #30 复盘 R2——
	// 判官超时转人工、等人 300 秒再拒，一次任务里 227 次。默认放行并留痕。
	settingJudgeTaskFailAction = "llm_judge_task_fail_action"
)

// Judge modes: closed asks the code-owned questions and decides in code (see
// closed_judge.go); freeform is the original allow/ask/deny prompt. A missing,
// empty or unknown setting reads as freeform — the judge as it was before
// closed mode existed — so closed is something an operator opts into.
const (
	JudgeModeClosed   = "closed"
	JudgeModeFreeform = "freeform"
)

// Judge default values.
const (
	defaultJudgeTimeoutSecs      = 15
	defaultJudgeRetryCount       = 3
	defaultJudgeFailAction       = "ask"
	DefaultJudgeTaskFailAction   = "allow" // 任务里判官失败时的默认动作（放行）；导出给 PUT 接口校验用
	defaultJudgeAskTimeoutSecs   = 300
	defaultJudgeAskTimeoutAction = "deny"
	defaultJudgeConfidence       = 0.55
	// DefaultIncompleteScriptAction keeps incomplete snapshots with the judge.
	DefaultIncompleteScriptAction = "model"
)

// JudgeConfig is the resolved LLM-fallback-judge configuration. Prompt is always
// non-empty (falls back to DefaultJudgePrompt). In closed mode the stored
// customization of Prompt is the operator policy, carried as data.
type JudgeConfig struct {
	Enabled                bool    `json:"enabled"`
	Mode                   string  `json:"mode"`       // closed|freeform
	ProfileID              int64   `json:"profile_id"` // 0 = follow active/default
	Prompt                 string  `json:"prompt"`
	TimeoutSeconds         int     `json:"timeout_seconds"` // per attempt
	RetryCount             int     `json:"retry_count"`     // additional attempts; 0 = disabled
	RetryIntervalMS        int     `json:"retry_interval_ms"`
	FailAction             string  `json:"fail_action"`      // allow|ask|deny
	TaskFailAction         string  `json:"task_fail_action"` // allow|ask|deny；任务里（不是对话里）判官失败时的动作，默认放行（2026-12-10 老大定）
	AskTimeoutSeconds      int     `json:"ask_timeout_seconds"`
	AskTimeoutAction       string  `json:"ask_timeout_action"`       // allow|deny
	IncompleteScriptAction string  `json:"incomplete_script_action"` // ask|model
	ConfidenceThreshold    float64 `json:"confidence_threshold"`     // Jev only; below this becomes ask
}

// judgeConfig reads the judge configuration from settings, applying defaults for
// missing/invalid keys. Read fresh on each fallback judgement — the LLM call that
// follows dwarfs a few KV reads, and freshness avoids a cache-invalidation path.
func (i *Interceptor) judgeConfig() JudgeConfig {
	c := JudgeConfig{
		Enabled:                i.db.GetBool(settingJudgeEnabled, false),
		Mode:                   i.getSettingChoice(settingJudgeMode, JudgeModeFreeform, JudgeModeClosed, JudgeModeFreeform),
		ProfileID:              int64(i.getSettingInt(settingJudgeProfileID, 0)),
		TimeoutSeconds:         i.getSettingInt(settingJudgeTimeoutSecs, defaultJudgeTimeoutSecs),
		RetryCount:             min(max(i.getSettingInt(settingJudgeRetryCount, defaultJudgeRetryCount), 0), MaxJudgeRetryCount),
		RetryIntervalMS:        min(max(i.getSettingInt(settingJudgeRetryIntervalMS, defaultJudgeRetryIntervalMS), 0), MaxJudgeRetryIntervalMS),
		FailAction:             i.getSettingChoice(settingJudgeFailAction, defaultJudgeFailAction, "allow", "ask", "deny"),
		TaskFailAction:         i.getSettingChoice(settingJudgeTaskFailAction, DefaultJudgeTaskFailAction, "allow", "ask", "deny"),
		AskTimeoutSeconds:      i.getSettingInt(settingJudgeAskTimeoutSecs, defaultJudgeAskTimeoutSecs),
		AskTimeoutAction:       i.getSettingChoice(settingJudgeAskTimeoutAction, defaultJudgeAskTimeoutAction, "allow", "deny"),
		IncompleteScriptAction: i.getSettingChoice(settingJudgeIncompleteScript, DefaultIncompleteScriptAction, "ask", "model"),
		ConfidenceThreshold:    i.getSettingFloat(settingJudgeConfidence, defaultJudgeConfidence),
	}
	// Prompt: stored value if non-empty, else the built-in template.
	if v, ok, _ := i.db.GetSetting(settingJudgePrompt); ok && strings.TrimSpace(v) != "" {
		c.Prompt = v
	} else {
		c.Prompt = DefaultJudgePrompt
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = defaultJudgeTimeoutSecs
	}
	if c.AskTimeoutSeconds <= 0 {
		c.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	}
	if c.ConfidenceThreshold < 0 || c.ConfidenceThreshold > 1 {
		c.ConfidenceThreshold = defaultJudgeConfidence
	}
	return c
}

func (i *Interceptor) getSettingFloat(key string, def float64) float64 {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil {
		return def
	}
	return n
}

func (i *Interceptor) getSettingInt(key string, def int) int {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func (i *Interceptor) getSettingChoice(key, def string, allowed ...string) string {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	v = strings.TrimSpace(v)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return def
}

// GetJudgeConfig returns the resolved judge configuration for the API/UI. Prompt
// is the effective prompt (built-in template when unset), so the UI can prefill.
func (i *Interceptor) GetJudgeConfig() JudgeConfig { return i.judgeConfig() }

// JudgePromptCustomized reports whether the stored judge prompt is an operator
// customization rather than the built-in template. The UI needs it to show only
// the operator policy in closed mode, where the template itself is not sent.
func (i *Interceptor) JudgePromptCustomized() bool {
	v, ok, err := i.db.GetSetting(settingJudgePrompt)
	return err == nil && ok && isCustomJudgePrompt(v)
}

// isCustomJudgePrompt tells a stored operator customization from the built-in
// template, in either form the application has ever stored it.
func isCustomJudgePrompt(prompt string) bool {
	text := strings.TrimSpace(prompt)
	return text != "" && text != strings.TrimSpace(DefaultJudgePrompt) &&
		text != strings.TrimSpace(EffectiveJudgePrompt(DefaultJudgePrompt))
}

// SetJudgeConfig persists the judge configuration. An empty Prompt clears the
// override (the built-in template is used again); an empty Mode selects freeform.
func (i *Interceptor) SetJudgeConfig(c JudgeConfig) error {
	if err := c.ValidateRetry(); err != nil {
		return err
	}
	if c.ConfidenceThreshold < 0 || c.ConfidenceThreshold > 1 {
		return fmt.Errorf("confidence_threshold 必须在 0 到 1 之间")
	}
	switch c.Mode {
	case "":
		c.Mode = JudgeModeFreeform
	case JudgeModeClosed, JudgeModeFreeform:
	default:
		return fmt.Errorf("mode 必须是 closed 或 freeform")
	}
	if err := i.db.SetBool(settingJudgeEnabled, c.Enabled); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeMode, c.Mode); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeProfileID, strconv.FormatInt(c.ProfileID, 10)); err != nil {
		return err
	}
	// Store the prompt only when it differs from the built-in template, so version
	// updates to DefaultJudgePrompt flow through for users who never customized it.
	promptToStore := ""
	if strings.TrimSpace(c.Prompt) != "" && strings.TrimSpace(c.Prompt) != strings.TrimSpace(DefaultJudgePrompt) {
		promptToStore = c.Prompt
	}
	if err := i.db.SetSetting(settingJudgePrompt, promptToStore); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeTimeoutSecs, strconv.Itoa(c.TimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeRetryCount, strconv.Itoa(c.RetryCount)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeRetryIntervalMS, strconv.Itoa(c.RetryIntervalMS)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeFailAction, c.FailAction); err != nil {
		return err
	}
	// 老客户端不带这一项（空串）或带了非法值：按默认的放行存档，不留一个读不出来的值。
	if !slices.Contains([]string{"allow", "ask", "deny"}, c.TaskFailAction) {
		c.TaskFailAction = DefaultJudgeTaskFailAction
	}
	if err := i.db.SetSetting(settingJudgeTaskFailAction, c.TaskFailAction); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutSecs, strconv.Itoa(c.AskTimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutAction, c.AskTimeoutAction); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeIncompleteScript, c.IncompleteScriptAction); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeConfidence, strconv.FormatFloat(c.ConfidenceThreshold, 'f', 4, 64)); err != nil {
		return err
	}
	return nil
}

// Judge runs the LLM fallback judge for a tool call that matched no rule. It
// returns (Decision, true) when the judge produced a verdict, or (Decision{},
// false) when the fallback is disabled — or, in freeform mode, not wired (the
// caller then keeps the current behavior: allow). In closed mode (opt-in; the
// default is freeform) the model answers the code-owned questions and the
// decision is taken in code; every failure asks. In freeform mode a model error
// or an unparseable reply is retried up to RetryCount times, then falls back to
// the configured FailAction.
// Ask verdicts carry the human-approval timeout so the existing HandleAsk
// consumes them unchanged.
//
// 2026-12-10 起两处收窄（老大定，任务 #30 复盘 R2）：
//   - 只判必须判的：不在裁决范围内的调用（judge_scope.go）不碰模型，返回一条放行留给调用方记痕；
//   - 任务里模型失败按 TaskFailAction 处理（默认放行），不再转人工；模型的 ask 跟着档位的审批超时走。
func (i *Interceptor) Judge(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	cfg := i.judgeConfig()
	// Off means off, whatever the mode: no callback is reached.
	if !cfg.Enabled {
		return Decision{}, false
	}
	if !judgeNeededWithScripts(tool, arguments, scopeScripts(ctx, tool, arguments)) {
		return judgeSkipped(), true
	}
	if TaskIDFromContext(ctx) > 0 && cfg.TaskFailAction != "" {
		cfg.FailAction = cfg.TaskFailAction
	}
	i.mu.RLock()
	rv, cp := i.reviewer, i.completer
	i.mu.RUnlock()
	out, ok := judgeWith(ctx, cfg, rv, cp, tool, arguments)
	if !ok {
		return out, false
	}
	return shortenApprovalWait(i.policyFor(ctx), out), true
}

// judgeWith is Judge on a resolved configuration, without the database.
func judgeWith(ctx context.Context, cfg JudgeConfig, rv Reviewer, cp Completer, tool string, arguments json.RawMessage) (Decision, bool) {
	// Off means off, whatever the mode: no callback is reached.
	if !cfg.Enabled {
		return Decision{}, false
	}
	run := runJudge(ctx, cfg, rv, cp, tool, arguments)
	if run.off {
		return Decision{}, false
	}
	out := verdictOrAsk(run.out)
	// By default the model receives snapshot read errors and its verdict is
	// honored. Operators may explicitly require human review when an incomplete
	// snapshot would otherwise be allowed.
	out = applyIncompleteScriptPolicy(run.input, out, cfg.IncompleteScriptAction)
	// A model verdict never carries a rule; keep RuleID 0 (→ NULL) for history.
	out.RuleID = 0
	if len(run.modelInput) > 0 {
		out.ModelInput = run.modelInput
		out.ModelInputDigest = digestInput(run.modelInput)
	}
	if out.ProfileID != 0 {
		cfg.ProfileID = out.ProfileID
	}
	out.ProfileID = cfg.ProfileID
	configJSON, _ := json.Marshal(cfg)
	out.ConfigDigest = digestInput(configJSON)
	if out.Message == "" {
		out.Message = "[模型] " + judgeActionLabel(out.Action)
	} else if !strings.HasPrefix(out.Message, "[模型]") {
		out.Message = "[模型] " + out.Message
	}
	if out.Action == "ask" {
		out.TimeoutEnabled = true
		out.TimeoutSeconds = cfg.AskTimeoutSeconds
		out.TimeoutAction = cfg.AskTimeoutAction
	}
	return out, true
}

// verdictOrAsk is the last line of defense behind the two runners. The guard
// that consumes a Decision has no default for its action, so a verdict it does
// not recognize would be allowed through. The runners only produce allow, ask
// and deny — a failed or unusable model reply is resolved inside them — but
// should one ever come out differently, it asks: in either mode, whatever the
// configured fail action says.
func verdictOrAsk(out Decision) Decision {
	switch out.Action {
	case "allow", "ask", "deny":
		return out
	}
	return Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: "ask", Message: "模型输出无法解析，转人工确认"}
}

// judgeRun is one judge run, before the tail that judgeWith applies to every verdict.
type judgeRun struct {
	out         Decision
	input       ReviewInput
	modelInput  []byte
	off         bool // nothing is wired for this mode: the judge is disabled
	unsupported bool // the wired judge cannot run closed mode; try the freeform path
}

// runJudge runs the configured mode. Closed mode is opt-in: anything but an
// explicit closed — including a mode nobody resolved — takes the freeform path.
// A judge that cannot run closed mode (the hosted Jev service) takes the
// freeform path too: that path is the judge's own protocol, so the mode does
// not apply to it.
func runJudge(ctx context.Context, cfg JudgeConfig, rv Reviewer, cp Completer, tool string, arguments json.RawMessage) judgeRun {
	if cfg.Mode != JudgeModeClosed {
		return runFreeformJudge(ctx, cfg, rv, tool, arguments)
	}
	run := runClosedJudge(ctx, cfg, cp, tool, arguments)
	if !run.unsupported {
		return run
	}
	if run = runFreeformJudge(ctx, cfg, rv, tool, arguments); run.off {
		return judgeRun{out: Decision{Action: "ask", ModelFallback: true, Message: "转人工：判官未接线"}}
	}
	return run
}

// runFreeformJudge is the original judge: one allow/ask/deny verdict per call,
// with the model's failure resolved by the configured fail action.
func runFreeformJudge(ctx context.Context, cfg JudgeConfig, rv Reviewer, tool string, arguments json.RawMessage) judgeRun {
	if rv == nil {
		return judgeRun{off: true}
	}
	var run judgeRun
	cctx, cancel := captureContext(ctx, cfg)
	input, contextErr := BuildReviewInput(cctx, tool, arguments)
	cancel() // Capture once; each model attempt gets its own timeout below.
	run.input = input
	cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	if contextErr != nil {
		// Invalid current arguments cannot be reviewed faithfully, regardless of
		// the configured model-failure strategy. A human must resolve the input.
		run.out = Decision{Action: "ask", ModelFallback: true, Message: "审查上下文不完整，需要人工确认：" + contextErr.Error()}
		return run
	}
	run.modelInput, _ = json.Marshal(input)
	out, err := reviewWithRetry(ctx, cfg, rv, input)
	if err != nil {
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "模型审批失败,按失败策略处理: " + err.Error()}
	}
	run.out = out
	return run
}

// captureContext bounds the evidence capture (script snapshots) with the judge
// timeout. Capture happens once per run; each model attempt times out on its own.
func captureContext(ctx context.Context, cfg JudgeConfig) (context.Context, context.CancelFunc) {
	if cfg.TimeoutSeconds <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
}

func applyIncompleteScriptPolicy(input ReviewInput, out Decision, policy string) Decision {
	if input.ScriptCaptureStatus == "incomplete" && policy != "model" && out.Action == "allow" {
		out.Action = "ask"
		out.Message = "脚本未能完整附加，无法排除隐藏副作用，需要人工确认"
	}
	return out
}

func judgeActionLabel(action string) string {
	switch action {
	case "allow":
		return "放行"
	case "deny":
		return "拦截"
	case "ask":
		return "转人工审批"
	default:
		return action
	}
}

// Match evaluates the rule list (priority DESC) against a tool call.
// Returns (Decision, true) for the first matching enabled rule, or
// (Decision{}, false) if no rule matches.
//
// Match 是 MatchCtx 在 context.Background() 上的薄包装：没有 ctx 就没有档位 Runtime，
// 策略为 nil，结论与改造前逐字节一致。
func (i *Interceptor) Match(toolName string, input []byte) (Decision, bool) {
	return i.MatchCtx(context.Background(), toolName, input)
}

// MatchCtx 是 Match 的带 ctx 版本：档位策略从 ctx 上的 Runtime 取
// （PolicyFromRuntime）。matchAnyRule 的规则扫描本身不带档位概念，策略与
// 「打本机」豁免都经 ruleScan 的两个新字段传入。
func (i *Interceptor) MatchCtx(ctx context.Context, toolName string, input []byte) (Decision, bool) {
	rules, err := i.rules()
	if err != nil || len(rules) == 0 {
		return Decision{}, false
	}
	return i.matchAnyRule(rules, i.ruleScanFor(ctx, toolName, input))
}

// ruleScanFor 把一次调用折成规则扫描的输入。匹配面剥写盘正文（stripFileContent）：heredoc 正文不剔除
// ——Bash / shell_open / shell_send 的命令正文（含 heredoc 正文）一律照改动前的口径参与匹配，见
// exec_surface.go 顶部 2026-11-27 裁定说明。
func (i *Interceptor) ruleScanFor(ctx context.Context, toolName string, input []byte) ruleScan {
	return i.scanFor(ctx, toolName, input, true)
}

// scanFor 是 ruleScanFor 的本体；withValues=false 时不解匹配面的字符串值（整份 JSON 的递归取值），
// 给只用得到 subject / workingDir 的判据用（HostSelfDecision：白名单外的工具每次调用都走，只有读文件的工具才解）。
func (i *Interceptor) scanFor(ctx context.Context, toolName string, input []byte, withValues bool) ruleScan {
	subject := stripFileContent(toolName, input)
	scan := ruleScan{
		toolName:  toolName,
		subject:   subject,
		toolInput: input,
		policy:    i.policyFor(ctx),
	}
	if withValues {
		scan.values = decodedMatchValues(toolName, subject)
	}
	if env, ok := ctx.Value(reviewContextKey{}).(reviewEnvironment); ok {
		scan.workingDir = env.workingDir
	}
	return scan
}

// MatchExpanded activates the dormant static script analysis (2100 lines in
// scripts.go, previously reachable ONLY inside the L3 Judge path — dead code
// while llm_judge is off): after a plain miss, scripts referenced by the
// command (captured from the run's working dir) get their CONTENT matched
// against the same rules — closing the "clean command, dirty script" bypass
// with zero LLM cost. Fast path is untouched: plain match hit returns before
// any file is read.
func (i *Interceptor) MatchExpanded(ctx context.Context, toolName string, input []byte) (Decision, bool) {
	dec, matched := i.MatchCtx(ctx, toolName, input)
	if matched {
		return dec, true
	}
	env, ok := ctx.Value(reviewContextKey{}).(reviewEnvironment)
	if !ok || env.workingDir == "" {
		return Decision{}, false
	}
	scripts, _ := captureScripts(env.workingDir, toolName, input)
	if len(scripts) == 0 {
		return Decision{}, false
	}
	var buf bytes.Buffer
	var bodies []string
	for _, s := range scripts {
		if s.Content == "" {
			continue
		}
		fmt.Fprintf(&buf, "\n[%s]\n%s\n", s.Path, s.Content)
		bodies = append(bodies, s.Content)
	}
	if buf.Len() == 0 {
		return Decision{}, false
	}
	rules, err := i.rules()
	if err != nil || len(rules) == 0 {
		return Decision{}, false
	}
	// 展开的基底用与 Match 相同的匹配面（stripFileContent 剥离写盘正文后的命令，
	// heredoc 正文不剔除），再把被引用脚本的正文接在后面。展开后不是合法 JSON，
	// 故不再解解码值。
	base := stripFileContent(toolName, input)
	expanded := append(bytes.Clone(base), []byte("\n"+buf.String())...)
	// 2026-11-18（误拦优化）：展开的被引用脚本正文多是"被分析的目标代码"
	// 而非本机将执行的命令，故仅用真·系统破坏规则（priority≥scriptExpandMinPriority，
	// 即 rm -rf / mkfs / dd / fork 炸弹 / 关机 / 杀进程等会毁环境的）对脚本正文匹配；
	// 内容/网络/DB 类（HTTP DELETE / 数据外泄管道 / DROP / TRUNCATE / FLUSH，
	// priority 80-95）不作用于脚本正文——脚本里出现 method:"DELETE" / DROP TABLE
	// 几乎都是目标代码，实证误拦源。直接命令匹配（上面的 Match）不受影响，仍全量。
	return i.matchAnyRule(rules, ruleScan{
		toolName:       toolName,
		subject:        stripFileContent(toolName, expanded),
		values:         nil, // 展开后的匹配面不是合法 JSON（实测），命令部分的解码值已在 i.Match 试过
		hasMinPriority: true,
		minPriority:    scriptExpandMinPriority,
		extraNote:      "（命中命令所引用脚本的内容：已展开被引用脚本的正文，对脚本正文生效的只有宿主自保类规则）",
		toolInput:      input,
		policy:         i.policyFor(ctx),
		workingDir:     env.workingDir, // 脚本正文里的相对路径以这次运行的工作目录为基准
		scriptBodies:   bodies,
	})
}

// scriptExpandMinPriority：MatchExpanded 展开被引用脚本正文时，只有 priority
// ≥ 此值的规则（真·系统破坏：rm -rf/mkfs/dd/fork 炸弹/关机/杀进程/防火墙/磁盘擦除，
// 内置均为 100）才对脚本正文生效。低于此值的内容/网络/DB 类规则仅对直接命令生效。
// 唯一的例外是按解析出来的路径判的那几条（v9 平台配置文件、v10 别的工具的配置文件）：它们的命中条件只认
// 受保护文件的路径，没有「被分析的目标代码」那类误拦面，而「写脚本 → 执行」正是它们要堵的读法，所以
// 不受这道闸的限制（见 matchAnyRule）。v5 第三条（破坏 ARTEX 自身）在脚本展开时有专属判法：只套它里面
// 点名 ARTEX 的分支（artexSelfScriptHit），泛化表名的目标代码照旧不判。
const scriptExpandMinPriority = 100

// matchedDecision materializes a rule hit (shared by Match and MatchExpanded).
// extraNote is appended to the model-facing message (script-expansion provenance).
func (i *Interceptor) matchedDecision(r compiledRule, toolName string, matchInput []byte, extraNote string) (Decision, bool) {
	msg := r.Message
	if msg == "" {
		msg = defaultMessage(r.Action, r.Name)
	}
	if extraNote != "" {
		msg = msg + " " + extraNote
	}
	configJSON, _ := json.Marshal(r.InterceptRule)
	return Decision{
		RuleName: r.Name, ConfigDigest: digestInput(configJSON),
		Action:         r.Action,
		Message:        msg,
		RuleID:         r.ID,
		TimeoutEnabled: r.TimeoutEnabled,
		TimeoutSeconds: r.TimeoutSeconds,
		TimeoutAction:  r.TimeoutAction,
	}, true
}

// 可执行脚本/程序后缀：这些文件的正文本身就是"将要被执行的代码"，写入行为
// 属于内置规则（如 HTTP DELETE 类）明确的拦截面——正文保留匹配，防止
// "Write 恶意脚本 → python poc.py" 两段式绕过（种子规则注释见 db/db.go）。
// stripFileContent 从写文件类工具（Write/Edit/MultiEdit）的 input JSON 中剥掉
// 文件正文字段；add_poc 同理剥掉 PoC 正文与参考链接（素材不是这次调用要执行或访问的东西）。
// 返回用于规则匹配的 subject；其它工具原样返回。
//
// 危险命令类规则针对的是"将要执行的命令/URL"，而写文件工具的正文是"将要落盘
// 的文件内容"——证据文本里出现 curl -X DELETE 不等于要执行它，全文匹配会
// 把正常写盘误拦。剥离后路径等字段仍参与匹配。
//
// 2026-11-18（误拦优化）：原先对可执行后缀（.py/.sh…）的 content 不剥离，
// 本意防落地真恶意脚本——但渗透场景下 worker 写 PoC/exploit 脚本（内容含
// rm -rf / shutdown 等样例或被分析的目标代码）是常态，导致写 .py/.sh 的报告/
// 证据被破坏规则大面积误拦（实证 17 条 Write/Edit 误拦）。改为：Write/Edit/
// MultiEdit 的 content 一律剥离——写文件工具本就不执行脚本，落盘内容不是
// 待执行命令；真执行走 Bash（仍全量匹配）。file_path 保留参与匹配，防
// `rm -rf /etc` 藏进路径。审计与 LLM 兜底审批始终用完整 input（见 Log/HandleAsk）。
func stripFileContent(toolName string, input []byte) []byte {
	var strip []string
	switch toolName {
	case "Write", "Edit", "MultiEdit":
		strip = []string{"content", "old_string", "new_string", "edits"}
	case db.PocAddToolName:
		// add_poc 存的是 PoC 素材，同理：正文里出现 DROP TABLE / rm -rf / /etc/shadow 是素材内容，
		// 不是这次调用要执行的东西（SQL 注入、命令执行类的 PoC 正文几乎必带这些字样，不剥就没法存）。
		// 参考链接只是存着、本工具不会去访问，也剥掉——不让资产闸门把一条「提到某地址」的素材当成要去打它。
		// 名称、类别等元数据仍然参与匹配；审批的人与 L3 兜底看的始终是完整入参（见 Log / HandleAsk）。
		strip = []string{"content", "refs"}
	default:
		return input
	}
	var m map[string]any
	if err := json.Unmarshal(input, &m); err != nil {
		return input
	}
	changed := false
	for _, k := range strip {
		if _, ok := m[k]; ok {
			delete(m, k)
			changed = true
		}
	}
	if !changed {
		return input
	}
	// SetEscapeHTML(false)：保留 <> & 原样，路径字段按原文命中规则
	// （json.Marshal 默认把这三个字符转成 &lt;&gt;&amp; 破坏匹配）。
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return input
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}

// matchString 单串匹配：regex 规则走已编译正则，string 规则走子串包含。
func (r compiledRule) matchString(s string) bool {
	if r.MatchType == "regex" {
		return r.re != nil && r.re.MatchString(s) // regex 但 re==nil 的规则：不命中、不 panic（与改造前一致）
	}
	return strings.Contains(s, r.Pattern)
}

// matchInput 按 MatchTarget 选择匹配面：tool_name 只看工具名；tool_input 先匹配
// 原始匹配面 subject，再逐个匹配解码出的字符串值 values（nil = 只看原始形态）。
// 解码值这一步的动作限制不在这里表达——见 matchAnyRule 的单循环判。
func (r compiledRule) matchInput(toolName string, subject []byte, values []string) bool {
	switch r.MatchTarget {
	case "tool_name":
		return r.matchString(toolName)
	case "tool_input":
		if r.matchString(string(subject)) {
			return true
		}
		return r.matchValues(values)
	}
	return false
}

// matchValues 只在解码出的字符串值上匹配（不看原始匹配面）。只有 tool_input
// 规则的匹配面含入参内容；tool_name 与未知 match_target 一律不命中（与 matchInput
// 的口径一致）。
func (r compiledRule) matchValues(values []string) bool {
	if r.MatchTarget != "tool_input" || len(values) == 0 {
		return false
	}
	for _, v := range values {
		if r.matchString(v) {
			return true
		}
	}
	return false
}

// inputStrings 递归取出 JSON 里全部字符串值（不取键名）。非法 JSON 返回 nil。
// 目的：命令里的换行/制表符/heredoc 与 \u003e 这类转义在原始 JSON 形态下匹配不到，
// 解成字符串值后可正常命中。
func inputStrings(subject []byte) []string {
	var v any
	if err := json.Unmarshal(subject, &v); err != nil {
		return nil
	}
	var out []string
	var walk func(any)
	walk = func(node any) {
		switch n := node.(type) {
		case string:
			out = append(out, n)
		case []any:
			for _, item := range n {
				walk(item)
			}
		case map[string]any:
			for _, item := range n {
				walk(item)
			}
		}
	}
	walk(v)
	return out
}

// 兼容壳：intercept/falsepositive_regression_test.go:61,66,83,96 直接调它。
// nil = 不掺解码值，语义与改造前逐字一致；解码值只在 Match / MatchExpanded 经
// matchAnyRule 生效。生产代码已无调用者——保留是给该回归测试用的，任务 11 若
// 不需要可迁到 _test.go。
func ruleMatches(r compiledRule, toolName string, input []byte) bool {
	return r.matchInput(toolName, input, nil)
}

// ruleScan 是一次规则扫描的输入：已剥离写盘正文的匹配面 + 由它解出的字符串值，
// 外加可选的优先级闸与消息后缀。Match 与 MatchExpanded 共用同一套匹配循环，
// 差异全部由这些字段表达。
type ruleScan struct {
	toolName       string
	subject        []byte   // 已剥写盘正文的匹配面（见 stripFileContent；heredoc 正文不剔除）
	values         []string // subject 解出的字符串值；nil = 只看原始形态
	hasMinPriority bool     // false = 不设闸（Match）；true = 跳过 Priority < minPriority（MatchExpanded）
	minPriority    int
	extraNote      string

	// 任务 11 追加（不改既有字段、不改 matchAnyRule 签名）：
	toolInput []byte         // 原始 tool_input（未经 stripFileContent），豁免判据只看它
	policy    *ProfilePolicy // nil = 无档位（Match / 既有单测路径）

	// v9 追加：这次调用的 shell 工作目录（ctx 上的 reviewEnvironment；空 = 不知道），是相对路径的解析基准。
	workingDir string

	// v9 追加：MatchExpanded 展开出来的被引用脚本正文（一个文件一段）。展开后的 subject 是「原 JSON +
	// 脚本正文」，解不出字符串值；v9 对脚本正文按这一个个字段判。
	scriptBodies []string
}

// matchAnyRule 是 Match 与 MatchExpanded 共用的循环体：按序取规则（priority DESC），
// 命中即用 matchedDecision 构造 Decision 并返回——唯一出口，任务 11 在这一个点上
// 插档位策略与「本机凭据」豁免（签名不变，策略走 ruleScan 的字段）。
//
// 循环开头先过 classArmed：档位没启用的规则类（evidence_only，只取证规则集）整条跳过——
// 拒绝与放行一起消失，不会替后面的规则或语义判官做决定（判定在 evidence_only.go）。
// 只取证的放行规则命中时同样不产生判定，只结束这一层（evidenceOnlyAllowed）。
//
// 单循环、按规则本来的顺序（priority DESC）逐条判（2026-11-27 复核裁定）：
//
//  1. 每条规则先看原始匹配面（不掺解码值）。命中就照原样返回，**动作不限**——
//     与解码值匹配引入之前的行为逐字一致。按解析出来的路径判的 v9 / v10 例外地在这里并上语义判定
//     （protectedFileHit）：它们按解析出来的路径定，相对路径与检索范围正则看不见。
//  2. 原始面没命中时，只有 deny 与 ask 的规则才看解码值：解码值上的命中不能产生
//     放行。否则 `^git` 这类锚定 allow 规则会从「在原始 JSON 上永不命中」变成
//     「在命令正文上命中」，凭更高优先级跳过后面的 deny 规则，把拒绝变成放行。
//     allow 规则若只在解码值上命中，跳过、继续看下一条。
//
// 优先序不能拆成两段（「先扫完原始面、再扫解码值」）：那会让低优先级的 ask/allow
// 仅凭命中原始面就压过优先级更高、只在解码值上命中的 deny。
func (i *Interceptor) matchAnyRule(rules []compiledRule, scan ruleScan) (Decision, bool) {
	// 只取证的放行规则命中后置位：本层里更低的拒绝不再看，别的规则照判（见 evidence_only.go）。
	evidenceOnlyAllowed := false
	for _, r := range rules {
		if !classArmed(scan.policy, r) {
			continue // 档位没启用的规则类（只取证）：这条规则对本次调用不存在
		}
		if evidenceOnlyAllowed && r.Class == db.ClassEvidenceOnly {
			continue
		}
		// 「破坏 ARTEX 自身」在脚本展开这一遍只套点名 ARTEX 的分支：它的正则要求出现 artex 库名、5433 端口或
		// artex/data 路径，被引用脚本里的误拦面很小，而「写脚本 → 执行」是 2026-12-03 实测漏掉的那条路。
		if scan.hasMinPriority && r.Name == db.ArtexSelfRuleName {
			if seg, hit := artexSelfScriptHit(scan); hit {
				dec, _ := i.matchedDecision(r, scan.toolName, []byte(seg), scan.extraNote)
				return ApplyProfilePolicy(scan.policy, r, dec), true
			}
			continue
		}
		if scan.hasMinPriority && r.Priority < scan.minPriority && !protectedFileRule(r.Name) {
			continue
		}
		if protectedFileHit(r, scan) || platformDataWrite(r, scan) || r.matchInput(scan.toolName, scan.subject, nil) {
			if evidenceOnlyAllow(r) {
				evidenceOnlyAllowed = true
				continue
			}
			if dec, ok := i.ruleHit(r, scan); ok {
				return ApplyProfilePolicy(scan.policy, r, dec), true
			}
			continue // 被「本机凭据 / 打本机」豁免：扫下一条，不是整条 miss
		}
		if len(scan.values) == 0 || !decodedValueMayDecide(r.Action) {
			continue
		}
		if r.matchValues(scan.values) {
			if dec, ok := i.ruleHit(r, scan); ok {
				return ApplyProfilePolicy(scan.policy, r, dec), true
			}
			continue
		}
	}
	return Decision{}, false
}

// decodedValueMayDecide：解码值匹配这一步允许产生哪些动作。只有「拒绝」与
// 「转人工审批」可以；allow 只能靠原始匹配面上的命中生效。
func decodedValueMayDecide(action string) bool {
	return action == "deny" || action == "ask"
}

func defaultMessage(action, name string) string {
	switch action {
	case "deny":
		return "拦截规则 [" + name + "] 禁止执行此工具"
	case "ask":
		return "拦截规则 [" + name + "] 要求用户审批，请等待"
	default:
		return ""
	}
}

// Log records an allow/deny rule or model decision into intercept_pending as an ALREADY-decided
// row (status = "allowed" | "denied"), for observability. Unlike HandleAsk it does NOT
// block and needs no user action — it makes explicit review decisions visible on the history
// page (GET /api/intercept/history) and the task's paginated intercept list
// (GET /api/intercept/task/{taskID}?page=&size=). Note: the un-paginated task endpoint
// returns only status='pending' rows (for the "any pending?" poll), so decided rows show
// up only via the paginated list / history page. Best-effort: a DB error is swallowed so
// logging never changes the tool call's outcome.
func (i *Interceptor) Log(ctx context.Context, convID int64, dec Decision, toolName string, input []byte, status string) {
	taskID, agentName := taskInfoFromCtx(ctx)
	audit := auditFor(ctx, dec, input, status)
	id, err := i.db.CreateDecidedIntercept(dec.RuleID, convID, taskID, agentName, toolName, input, status, dec.Message, audit)
	if err == nil {
		i.bindResult(ctx, id, audit)
	}
}

// HandleAsk creates a pending approval record and blocks until the user decides
// (via /api/intercept/pending/{id}/decide) or the per-rule timeout elapses.
// Returns true if the user approved.
//
// convID == 0 means no active conversation (background pentest task). The
// pending record is still created (conversation_id = NULL) so the approvals
// page shows it and the sidebar badge lights up. The worker thread blocks just
// like in a chat session — the user must visit the approvals page to unblock it.
func (i *Interceptor) HandleAsk(ctx context.Context, convID int64, dec Decision, toolName string, input []byte) bool {
	ruleID := dec.RuleID
	taskID, agentName := taskInfoFromCtx(ctx)
	taskEmit := taskEmitFromCtx(ctx)

	audit := auditFor(ctx, dec, input, "pending")
	pendingID, err := i.db.CreateInterceptPending(ruleID, convID, taskID, agentName, toolName, input, dec.Message, audit)
	if err != nil {
		return false
	}

	i.bindResult(ctx, pendingID, audit)
	ch := i.pending.add(pendingID)
	defer i.pending.remove(pendingID)
	// Polling clients can decide after INSERT commits but before the channel is
	// registered. Re-read after registration so that decision cannot be lost;
	// later decisions will be delivered through ch.
	if saved, err := i.db.GetInterceptDetail(pendingID); err == nil && saved != nil && saved.Status != "pending" {
		return saved.Status == "allowed" || (saved.Audit != nil && saved.Audit.EffectiveAction == "allow")
	}

	detail, _ := json.Marshal(map[string]any{
		"pending_id": pendingID,
		"tool":       toolName,
		"input":      json.RawMessage(input),
	})
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf("工具 %s 请求审批 (#%d)", toolName, pendingID),
		Detail:  string(detail),
	}

	if convID != 0 {
		// Chat session: write inline card to the conversation stream.
		_, _ = i.db.AppendConvActivity(convID, activity)
	} else if taskEmit != nil {
		// Task worker: emit to the exploration activity stream so it appears
		// inline in the session transcript (the emit fn stamps NodeID + Worker).
		taskEmit(activity)
	}

	if !dec.TimeoutEnabled {
		// No timeout: wait indefinitely until user decides or worker stops.
		select {
		case allowed := <-ch:
			return allowed
		case <-ctx.Done():
			_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "工作已取消")
			_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "执行前工作已取消", false)
			return false
		}
	}

	secs := dec.TimeoutSeconds
	if secs <= 0 {
		secs = 60
	}
	timer := time.NewTimer(time.Duration(secs) * time.Second)
	defer timer.Stop()
	select {
	case allowed := <-ch:
		return allowed
	case <-timer.C:
		allowed := dec.TimeoutAction == "allow"
		action := "deny"
		if allowed {
			action = "allow"
		}
		resolved, err := i.db.ResolveIntercept(pendingID, "timeout", action, "审批超时，按超时策略处理")
		if err != nil {
			return false
		}
		if !resolved {
			detail, err := i.db.GetInterceptDetail(pendingID)
			return err == nil && detail != nil && (detail.Status == "allowed" || (detail.Audit != nil && detail.Audit.EffectiveAction == "allow"))
		}
		return allowed
	case <-ctx.Done():
		_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "工作已取消")
		_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "执行前工作已取消", false)
		return false
	}
}

var ErrAlreadyDecided = errors.New("审批已处理或不存在，请刷新记录")

// 任务 14：「本任务一直放行」的错误语义。三者都必须有明确 HTTP 状态码映射。
var (
	ErrAlwaysTaskRequired     = errors.New("审批未关联任务，无法一直放行")
	ErrAlwaysBadTaskID        = errors.New("审批关联的任务号无效，无法一直放行")
	ErrAlwaysScopeNotRecorded = errors.New("审批已放行，但范围条目写入失败")
)

// Decide resolves a pending request. Called by the HTTP decide endpoint.
func (i *Interceptor) Decide(pendingID int64, allowed bool) error {
	status := "denied"
	if allowed {
		status = "allowed"
	}
	action, reason := "deny", "人工拒绝执行"
	if allowed {
		action, reason = "allow", "人工允许执行"
	}
	resolved, err := i.db.ResolveIntercept(pendingID, status, action, reason, "manual")
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, allowed)
	return nil
}

// DecideAlways 是审批的第三个决策值「本任务一直放行」（任务 14）：放行本次执行，并把
// 本次目标的精确范围条目落库，使同一主机的下一次判定直接为范围内。
//
// 顺序钉死：先校验任务号（不动任何写入），再落审批（ResolveIntercept），再唤醒正在等待
// 的 HandleAsk（i.pending.resolve，无论后面钩子成败都执行），最后调钩子写范围。审批与
// 范围是两件事：审批一旦落库就不回滚（设计 §10.8 第 3 条），钩子失败只体现在 scopeAdded
// 与 ErrAlwaysScopeNotRecorded 上。
func (i *Interceptor) DecideAlways(ctx context.Context, pendingID int64) (bool, error) {
	pending, err := i.db.GetInterceptDetail(pendingID)
	if err != nil {
		return false, err
	}
	if pending == nil || pending.Status != "pending" {
		return false, ErrAlreadyDecided
	}
	// 任务号校验先于任何写入：intercept_pending.task_id 是裸 TEXT、非数字值真实存在，
	// 而 task_scope.task_id 是 BIGINT 外键，两种失败都必须有明确状态码。
	if pending.TaskID == nil || strings.TrimSpace(*pending.TaskID) == "" {
		return false, ErrAlwaysTaskRequired
	}
	taskID, perr := strconv.ParseInt(strings.TrimSpace(*pending.TaskID), 10, 64)
	if perr != nil || taskID <= 0 {
		return false, ErrAlwaysBadTaskID
	}

	resolved, err := i.db.ResolveIntercept(pendingID, "allowed", "allow", "人工允许执行（本任务一直放行）", "manual")
	if err != nil {
		return false, err
	}
	if !resolved {
		return false, ErrAlreadyDecided
	}
	// 必须紧跟放行、且无论钩子成败都执行：漏掉它，等待中的 HandleAsk 要等到超时那一刻
	// 才返回（返回值仍是 true，但耗时判据会挂）。
	i.pending.resolve(pendingID, true)

	i.mu.RLock()
	hook := i.alwaysAllow
	i.mu.RUnlock()
	if hook == nil {
		return false, nil
	}
	added, herr := hook(ctx, pending)
	if herr != nil {
		return false, fmt.Errorf("%w: %v", ErrAlwaysScopeNotRecorded, herr)
	}
	return added, nil
}

// ---- 资产闸门（D4）----

// assetRulesSnapshot 返回资产拦截规则的缓存副本。首次调用读库，之后走缓存；
// 规则变更由 Invalidate（资产页保存时调用）刷新。
func (i *Interceptor) assetRulesSnapshot() []db.AssetInterceptRule {
	i.mu.RLock()
	if i.assetRulesSet {
		out := i.assetRules
		i.mu.RUnlock()
		return out
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.assetRulesSet {
		rules, err := i.db.ListAssetInterceptRules()
		if err != nil {
			// 读失败时不缓存，下次重试；本次按"无规则"放行并留日志。
			log.Printf("[intercept] 读取资产拦截规则失败: %v", err)
			return nil
		}
		var enabled []db.AssetInterceptRule
		for _, r := range rules {
			if r.Enabled {
				enabled = append(enabled, r)
			}
		}
		i.assetRules = enabled
		i.assetRulesSet = true
	}
	return i.assetRules
}

// CheckAssetGate 从工具输入里提取目标资产并与资产黑名单比对。
// 命中返回 (命中说明, true)。供 guard 在工具执行前调用。
//
// 只拦"全局黑名单"语义（builtin / 无 action 的规则）—— 任务级 allow 白名单
// 的判定依赖 taskID 上下文，不在这里做，避免误拦授权目标。
func (i *Interceptor) CheckAssetGate(toolName string, input []byte) (string, bool) {
	rules := i.assetRulesSnapshot()
	if len(rules) == 0 {
		return "", false
	}
	c, ok := assetCandidatesForGate(toolName, input)
	if !ok {
		return "", false
	}
	for _, r := range rules {
		// 任务级规则（带 action）在这层不参与：动作语义不同。
		if r.Action != "" {
			continue
		}
		if hit, ok := db.MatchAssetRuleForGate(r, c.Domains, c.IPs, c.URLs); ok {
			return r.Reason() + "（目标 " + hit + "）", true
		}
	}
	return "", false
}

// assetCandidatesForGate 汇总资产闸门的两个提取面：
//
//  1. 原始匹配面（stripFileContent 剥离写盘正文后的 JSON 字节）——与改造前逐字一致；
//  2. 该面 JSON 解码出的每个字符串值——工具执行前会把 JSON 解成字面字符串再使用
//     （Bash 解 command 交给 shell、WebFetch 解 url 后 url.Parse 发请求），
//     `\u002e` / `\/` 这类转义在原始文本里不是域名/URL 形态，词法扫描看不到。
//
// 两面合并后再判，只增不减：原始文本照旧扫，不会放宽。解码值只从剥离后的匹配面
// 解出，写盘正文豁免不回潮（见 stripFileContent）。
// ok=false 表示两个面都没有候选。
func assetCandidatesForGate(toolName string, input []byte) (assetCandidates, bool) {
	subject := stripFileContent(toolName, input)
	c := extractAssetCandidates(string(subject))
	for _, v := range inputStrings(subject) {
		if v == "" {
			continue
		}
		c.merge(extractAssetCandidates(v))
	}
	return c, !c.empty()
}
