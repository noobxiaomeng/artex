package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/intercept/jev"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

// judgeWorkerLane is the usage-ledger "worker" label for intercept fallback-judge
// calls, so judge spend can be queried apart from the worker/planner/main lanes.
const judgeWorkerLane = "judge"

// chatGuard returns a guard for chat conversations: the interceptor rules, plus the task's
// scope gate and profile path gate — the same two the task engine's guard gets in taskFromPG.
// 任务级会话（报告整理、漏洞复测、P3 事件触发）装的档位 Runtime 只管装配期的可见性；
// 执行期的这两道闸门也必须在这里，否则同一个红队任务里这些 agent 既不过范围判定，也能
// 直接读被禁技能的文件。两道闸门都按 ctx 上的任务号判（conversationTurnContext 放进去的），
// 不挂任务的会话照旧不判。Called once per applyLLM so a new LLM config always gets a fresh guard.
func (s *Server) chatGuard() *guard.Guard {
	g := guard.NewWithScope(
		s.m.interceptor,
		s.m.scopeSource(),
		scopePolicyForContext(s.m.pg),
		intercept.LocalAddresses,
	)
	g.SetProfilePathSource(newProfilePathSource(s.m.pg, profileSkillRoot(), profileDataRoot()))
	return g
}

// closedJudgeMaxTokens is the output budget of one closed-judge call. Eight
// answers with an evidence line each need more than the freeform verdict's 1024.
const closedJudgeMaxTokens = 4096

// wireInterceptReviewer installs both LLM fallback judges into the interceptor.
// The judges run only on tool calls that matched no rule (see intercept.Judge),
// and each call resolves the configured judge profile (0 → active/default):
//   - Reviewer, freeform mode: a one-shot JSON classification with an
//     explanation for every verdict. Jev profiles always take this path, with
//     their own protocol.
//   - Completer, closed mode: the raw reply to the fixed closed prompt. The
//     interceptor parses it into answers and takes the decision in code.
func (s *Server) wireInterceptReviewer() {
	s.m.interceptor.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		profile, profileID, err := s.judgeProfile(profileID)
		if err != nil {
			return intercept.Decision{ProfileID: profileID}, err
		}
		if profile.Format == "jev" {
			return s.jevReview(ctx, profile, profileID, prompt, input)
		}
		prov, _, ok := s.providerForProfile(profileID)
		if !ok {
			return intercept.Decision{ProfileID: profileID}, fmt.Errorf("裁判模型 profile %d 不可用", profileID)
		}
		// Tag this call's usage as the "judge" lane so the config page can report
		// how much the fallback approval has spent, separate from model profiles.
		ctx = llmrec.WithWorker(ctx, judgeWorkerLane)
		text, err := reviewCompletion(ctx, prov, prompt, input)
		if err != nil {
			return intercept.Decision{ProfileID: profileID}, err
		}
		v := intercept.ParseVerdict(text)
		if v.Action == "" {
			return intercept.Decision{ProfileID: profileID}, fmt.Errorf("模型裁决格式无效，必须包含裁决、实际操作、成功后的后果和命中规则")
		}
		return intercept.Decision{Action: v.Action, Message: v.Reason, ProfileID: profileID}, nil
	})
	s.m.interceptor.SetCompleter(func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (string, int64, error) {
		profile, profileID, err := s.judgeProfile(profileID)
		if err != nil {
			return "", profileID, err
		}
		if profile.Format == "jev" {
			// Jev is a closed-vocabulary judge with its own protocol. It cannot
			// answer the closed questions, which is a property of the judge, not
			// a failure of the call: the interceptor routes the call to the reviewer.
			return "", profileID, intercept.ErrJudgeModeUnsupported
		}
		prov, _, ok := s.providerForProfile(profileID)
		if !ok {
			return "", profileID, fmt.Errorf("裁判模型 profile %d 不可用", profileID)
		}
		ctx = llmrec.WithWorker(ctx, judgeWorkerLane)
		text, err := reviewCompletionMax(ctx, prov, prompt, input, closedJudgeMaxTokens)
		return text, profileID, err
	})
}

// judgeProfile resolves the judge profile for one call: 0 follows the
// active/default profile. The returned id is the profile that will answer.
func (s *Server) judgeProfile(profileID int64) (*db.LLMProfile, int64, error) {
	if profileID == 0 {
		if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
			profileID = p.ID
		}
	}
	if profileID == 0 {
		return nil, 0, fmt.Errorf("未配置可用的裁判模型")
	}
	profile, err := s.m.pg.ProfileByID(profileID)
	if err != nil || profile == nil {
		return nil, profileID, fmt.Errorf("裁判模型 profile %d 不可用", profileID)
	}
	return profile, profileID, nil
}

// jevReview runs one Jev / System One classification and records its usage.
func (s *Server) jevReview(ctx context.Context, profile *db.LLMProfile, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
	if strings.TrimSpace(profile.APIKey) == "" {
		return intercept.Decision{ProfileID: profileID}, fmt.Errorf("Jev 判定模型未设置 API Key")
	}
	ctx = llmrec.WithWorker(ctx, judgeWorkerLane)
	started := time.Now()
	decision, usage, reviewErr := (jev.Config{
		BaseURL: profile.BaseURL, APIKey: profile.APIKey, Model: profile.Model, Proxy: profile.Proxy,
	}).ReviewWithUsage(ctx, input, prompt, s.m.interceptor.GetJudgeConfig().ConfidenceThreshold, profileID)
	s.recordJevJudgeUsage(ctx, profile, usage, started, reviewErr)
	return decision, reviewErr
}

func (s *Server) recordJevJudgeUsage(ctx context.Context, profile *db.LLMProfile, usage jev.Usage, started time.Time, callErr error) {
	if s == nil || s.m == nil || s.m.PG() == nil || profile == nil {
		return
	}
	status := "ok"
	if callErr != nil {
		status = "error"
	}
	model := strings.TrimSpace(profile.Model)
	if model == "" {
		model = jev.DefaultModel
	}
	if err := s.m.PG().InsertLLMUsage(&db.LLMUsage{
		TaskID:       llmrec.TaskIDFrom(ctx),
		Worker:       judgeWorkerLane,
		Model:        model,
		ProfileName:  profile.Name,
		LatencyMs:    int(time.Since(started).Milliseconds()),
		InputTokens:  usage.InputTokens,
		OutputTokens: usage.OutputTokens,
		Status:       status,
	}); err != nil {
		log.Printf("[llmusage] Jev judge insert: %v", err)
	}
}

func reviewCompletion(ctx context.Context, prov llm.Provider, prompt string, input intercept.ReviewInput) (string, error) {
	return reviewCompletionMax(ctx, prov, prompt, input, 0)
}

// reviewCompletionMax is reviewCompletion with an explicit output budget; 0
// keeps the default. The closed judge needs more than the freeform verdict.
func reviewCompletionMax(ctx context.Context, prov llm.Provider, prompt string, input intercept.ReviewInput, maxTokens int) (string, error) {
	user, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	return streamCollectTextMax(ctx, prov, prompt, string(user), maxTokens)
}

// streamCollectTextMax runs a single non-streaming-style completion (thinking off,
// low temperature, bounded output) and returns the concatenated text. maxTokens
// <= 0 keeps the default budget of a freeform verdict (its explanation plus the
// closing JSON delimiters). Long generations — task descriptions, staged plans,
// SRC policy cards, the eight closed-judge evidence lines — pass a larger budget:
// at 1024 a thinking segment eats the budget or the body is cut off, which shows
// up as a successful call whose assembled text is empty.
func streamCollectTextMax(ctx context.Context, prov llm.Provider, system, user string, maxTokens int) (string, error) {
	if maxTokens <= 0 {
		maxTokens = 1024
	}
	temp := 0.0
	req := llm.CompletionRequest{
		System:      []string{system},
		Messages:    []llm.Message{llm.UserText(user)},
		MaxTokens:   maxTokens,
		Temperature: &temp,
		Thinking:    "disabled",
	}
	var sb strings.Builder
	for ev, err := range prov.Stream(ctx, req) {
		if err != nil {
			return "", err
		}
		if ev.Type == llm.SETextDelta {
			sb.WriteString(ev.Text)
		}
	}
	return sb.String(), nil
}

// --- intercept rule CRUD ---

func (s *Server) interceptListRules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rules, err := pg.ListInterceptRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rules == nil {
		rules = []db.InterceptRule{}
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

func (s *Server) interceptCreateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req interceptRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateInterceptRuleReq(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	opt := []string{}
	if req.Class != nil {
		opt = append(opt, *req.Class)
	}
	rule, err := pg.CreateInterceptRule(req.Name, req.MatchTarget, req.MatchType, req.Pattern, req.Action, req.Message, req.Priority, req.Enabled, req.TimeoutEnabled, req.TimeoutSeconds, req.TimeoutAction, opt...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, rule)
}

func (s *Server) interceptUpdateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req interceptRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateInterceptRuleReq(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	opt := []string{}
	if req.Class != nil {
		opt = append(opt, *req.Class)
	}
	rule, err := pg.UpdateInterceptRule(id, req.Name, req.MatchTarget, req.MatchType, req.Pattern, req.Action, req.Message, req.Priority, req.Enabled, req.TimeoutEnabled, req.TimeoutSeconds, req.TimeoutAction, opt...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, rule)
}

func (s *Server) interceptDeleteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	if err := pg.DeleteInterceptRule(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) interceptToggleRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.ToggleInterceptRule(id, req.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": req.Enabled})
}

// --- pending (ask) ---

func (s *Server) interceptListPending(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := strings.TrimSpace(r.URL.Query().Get("task_id"))
	var (
		pending []db.InterceptPending
		err     error
	)
	if taskID != "" {
		pending, err = pg.ListPendingInterceptsByTask(taskID)
	} else {
		pending, err = pg.ListPendingIntercepts()
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if pending == nil {
		pending = []db.InterceptPending{}
	}
	total := len(pending)
	if taskID != "" {
		total, err = pg.CountTaskPendingIntercepts(taskID)
	} else {
		total, err = pg.CountPendingIntercepts()
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"pending": pending, "total": total, "truncated": total > len(pending),
	})
}

func (s *Server) interceptPendingSummary(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if taskID == "" {
		count, err := pg.CountPendingIntercepts()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"count": count})
		return
	}
	summary, err := pg.TaskPendingInterceptSummary(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if summary.AgentNames == nil {
		summary.AgentNames = []string{}
	}
	writeJSON(w, 200, summary)
}

func (s *Server) interceptGetOne(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	p, err := pg.GetInterceptPending(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) interceptListTaskItems(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := r.PathValue("taskID")
	if taskID == "" {
		writeErr(w, 400, "bad task id")
		return
	}
	q := r.URL.Query()
	filter, err := interceptFilterParams(q)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if q.Get("page") == "" && q.Get("size") == "" && filter == (db.InterceptApprovalFilter{}) {
		items, err := pg.ListTaskInterceptsLimit(taskID, 200)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if items == nil {
			items = []db.InterceptApprovalRow{}
		}
		writeJSON(w, 200, map[string]any{"items": items, "total": len(items)})
		return
	}
	page, size := interceptPageParams(q)
	res, err := pg.ListTaskInterceptsPage(taskID, page, size, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeInterceptPage(w, res, page, size)
}

func (s *Server) interceptHistory(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	filter, err := interceptFilterParams(q)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if q.Get("page") == "" && q.Get("size") == "" && filter == (db.InterceptApprovalFilter{}) {
		items, err := pg.ListAllIntercepts(200)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if items == nil {
			items = []db.InterceptApprovalRow{}
		}
		writeJSON(w, 200, map[string]any{"items": items, "total": len(items)})
		return
	}
	page, size := interceptPageParams(q)
	res, err := pg.ListAllInterceptsPage(page, size, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeInterceptPage(w, res, page, size)
}

func writeInterceptPage(w http.ResponseWriter, res db.InterceptApprovalPage, page, size int) {
	items := res.Items
	if items == nil {
		items = []db.InterceptApprovalRow{}
	}
	payload := map[string]any{
		"items":     items,
		"total":     res.Total,
		"has_more":  res.HasMore,
		"page":      page,
		"page_size": size,
	}
	if res.TotalApproximate {
		payload["total_approximate"] = true
	}
	if res.TotalCapped {
		payload["total_capped"] = true
	}
	writeJSON(w, 200, payload)
}

func interceptFilterParams(q url.Values) (db.InterceptApprovalFilter, error) {
	filter := db.InterceptApprovalFilter{
		Status:         q.Get("status"),
		DecisionSource: q.Get("decision_source"),
		Search:         strings.TrimSpace(q.Get("q")),
		CreatedFrom:    q.Get("from"),
		CreatedTo:      q.Get("to"),
	}
	if utf8.RuneCountInString(filter.Search) > 200 {
		return filter, fmt.Errorf("q 不能超过 200 个字符")
	}
	if strings.HasPrefix(filter.Search, "#") {
		id, err := strconv.ParseInt(strings.TrimPrefix(filter.Search, "#"), 10, 64)
		if err != nil || id <= 0 {
			return filter, fmt.Errorf("审批编号必须为 # 后接正整数")
		}
	}
	for name, value := range map[string]string{"from": filter.CreatedFrom, "to": filter.CreatedTo} {
		if value == "" {
			continue
		}
		if _, err := time.Parse("2006-01-02", value); err != nil {
			return filter, fmt.Errorf("%s 必须是 YYYY-MM-DD 日期", name)
		}
	}
	if filter.CreatedFrom != "" && filter.CreatedTo != "" && filter.CreatedFrom > filter.CreatedTo {
		return filter, fmt.Errorf("from 不能晚于 to")
	}
	switch filter.Status {
	case "", "pending", "allowed", "denied", "timeout":
	default:
		return filter, fmt.Errorf("status 必须是 pending、allowed、denied 或 timeout")
	}
	switch filter.DecisionSource {
	case "", "model", "rule", "manual", "unknown":
	default:
		return filter, fmt.Errorf("decision_source 必须是 model、rule、manual 或 unknown")
	}
	return filter, nil
}

func interceptPageParams(q url.Values) (int, int) {
	page := atoiDefault(q.Get("page"), 1)
	size := atoiDefault(q.Get("size"), 20)
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	return page, size
}

func (s *Server) interceptDecide(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	var req struct {
		Decision string `json:"decision"` // "allowed" | "denied" | "always"
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	switch req.Decision {
	case "allowed", "denied":
		if err := s.m.interceptor.Decide(id, req.Decision == "allowed"); err != nil {
			if errors.Is(err, intercept.ErrAlreadyDecided) {
				writeErr(w, 409, err.Error())
				return
			}
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	case "always":
		// context.WithoutCancel：审批已落库，客户端断开不能把范围写入一起取消。
		added, err := s.m.interceptor.DecideAlways(context.WithoutCancel(r.Context()), id)
		if err != nil {
			switch {
			case errors.Is(err, intercept.ErrAlreadyDecided):
				writeErr(w, 409, err.Error())
			case errors.Is(err, intercept.ErrAlwaysTaskRequired), errors.Is(err, intercept.ErrAlwaysBadTaskID):
				writeErr(w, 400, err.Error())
			case errors.Is(err, intercept.ErrAlwaysScopeNotRecorded):
				// 审批已生效（allowed），绝不回 500，否则前端会把成功的审批当失败重试、
				// 第二次直接撞 409。范围写失败只体现在 scope_note。
				log.Printf("[intercept] 一直放行范围写入失败 id=%d: %v", id, err)
				writeJSON(w, 200, map[string]any{"ok": true, "decision": "always", "scope_added": false, "scope_note": err.Error()})
			default:
				writeErr(w, 500, err.Error())
			}
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "decision": "always", "scope_added": added})
	default:
		writeErr(w, 400, "decision 必须是 allowed、denied 或 always")
		return
	}
}

// --- tool-config (全局工具拦截范围) ---

// interceptGetToolConfig returns the list of tool names that are currently
// configured to enter the intercept rule system.
func (s *Server) interceptGetToolConfig(w http.ResponseWriter, r *http.Request) {
	tools, err := s.m.interceptor.GetEnabledTools()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"enabled_tools": tools})
}

// interceptSetToolConfig replaces the list of tool names that should enter
// the intercept rule system.
func (s *Server) interceptSetToolConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnabledTools []string `json:"enabled_tools"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.EnabledTools == nil {
		req.EnabledTools = []string{}
	}
	if err := s.m.interceptor.SetEnabledTools(req.EnabledTools); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// --- LLM fallback judge config (全局模型兜底) ---

// interceptGetJudgeConfig returns the resolved judge configuration. Prompt is the
// effective prompt (built-in template when unset), so the UI can prefill it;
// prompt_customized tells a stored customization from that template.
func (s *Server) interceptGetJudgeConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, judgeConfigResponse{
		JudgeConfig:      s.m.interceptor.GetJudgeConfig(),
		PromptCustomized: s.m.interceptor.JudgePromptCustomized(),
	})
}

// judgeConfigResponse is the judge configuration as the API returns it: the
// stored settings plus the read-only fact of whether the prompt is customized.
type judgeConfigResponse struct {
	intercept.JudgeConfig
	PromptCustomized bool `json:"prompt_customized"`
}

// interceptSetJudgeConfig persists the judge configuration.
func (s *Server) interceptSetJudgeConfig(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if err := decode(r, &raw); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var req intercept.JudgeConfig
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Existing clients omit new fields: use the documented defaults, not every
	// previously persisted value. Only a customized prompt needs preservation.
	customPrompt := ""
	if s.m != nil && s.m.interceptor != nil && s.m.interceptor.JudgePromptCustomized() {
		customPrompt = s.m.interceptor.GetJudgeConfig().Prompt
	}
	req.TimeoutSeconds, req.AskTimeoutSeconds = 15, 300
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if _, present := fields["prompt"]; !present && customPrompt != "" {
		req.Prompt = customPrompt
	}
	if _, present := fields["confidence_threshold"]; !present {
		req.ConfidenceThreshold = 0.55
	} else if req.ConfidenceThreshold < 0 || req.ConfidenceThreshold > 1 {
		writeErr(w, 400, "confidence_threshold 必须在 0 到 1 之间")
		return
	}
	switch req.FailAction {
	case "allow", "ask", "deny":
	default:
		writeErr(w, 400, "fail_action 必须是 allow、ask 或 deny")
		return
	}
	// 任务里判官失败时的动作：老客户端不带这一项，按默认的放行。
	switch req.TaskFailAction {
	case "":
		req.TaskFailAction = intercept.DefaultJudgeTaskFailAction
	case "allow", "ask", "deny":
	default:
		writeErr(w, 400, "task_fail_action 必须是 allow、ask 或 deny")
		return
	}
	// An absent or empty mode selects the default, freeform.
	switch req.Mode {
	case "", intercept.JudgeModeClosed, intercept.JudgeModeFreeform:
	default:
		writeErr(w, 400, "mode 必须是 closed 或 freeform")
		return
	}
	switch req.AskTimeoutAction {
	case "allow", "deny":
	default:
		writeErr(w, 400, "ask_timeout_action 必须是 allow 或 deny")
		return
	}
	switch req.IncompleteScriptAction {
	case "":
		req.IncompleteScriptAction = intercept.DefaultIncompleteScriptAction
	case "ask", "model":
	default:
		writeErr(w, 400, "incomplete_script_action 必须是 ask 或 model")
		return
	}
	if err := req.ValidateRetry(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.TimeoutSeconds == 0 {
		req.TimeoutSeconds = 60
	}
	if req.AskTimeoutSeconds == 0 {
		req.AskTimeoutSeconds = 60
	}
	if req.TimeoutSeconds < 1 || req.TimeoutSeconds > 600 {
		writeErr(w, 400, "timeout_seconds 必须在 1 到 600 之间")
		return
	}
	if req.AskTimeoutSeconds < 1 || req.AskTimeoutSeconds > 86400 {
		writeErr(w, 400, "ask_timeout_seconds 必须在 1 到 86400 之间")
		return
	}
	if req.ProfileID > 0 && s.m != nil && s.m.pg != nil {
		profile, err := s.m.pg.ProfileByID(req.ProfileID)
		if err != nil {
			writeErr(w, 500, "读取裁判模型配置失败")
			return
		}
		if profile == nil || profile.Format == "jev" {
			writeErr(w, 400, "裁判模型 profile 不可用")
			return
		}
	}
	if s.m == nil || s.m.interceptor == nil {
		writeErr(w, 503, "拦截器未就绪")
		return
	}
	if err := s.m.interceptor.SetJudgeConfig(req); err != nil {
		if strings.Contains(err.Error(), "confidence_threshold") {
			writeErr(w, 400, err.Error())
		} else {
			writeErr(w, 500, err.Error())
		}
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// interceptJudgeUsage returns the fallback judge's cumulative token spend plus a
// recent daily series, for the config page. ?days bounds the daily series (default 30).
func (s *Server) interceptJudgeUsage(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeJSON(w, 200, db.JudgeUsage{Daily: []db.JudgeDayUsage{}})
		return
	}
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	usage, err := pg.JudgeUsageStats(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, usage)
}

// --- helpers ---

type interceptRuleReq struct {
	Name           string  `json:"name"`
	Enabled        bool    `json:"enabled"`
	Priority       int     `json:"priority"`
	MatchTarget    string  `json:"match_target"`
	MatchType      string  `json:"match_type"`
	Pattern        string  `json:"pattern"`
	Action         string  `json:"action"`
	Message        string  `json:"message"`
	TimeoutEnabled bool    `json:"timeout_enabled"`
	TimeoutSeconds int     `json:"timeout_seconds"`
	TimeoutAction  string  `json:"timeout_action"`
	Class          *string `json:"class"`
}

func validateInterceptRuleReq(req interceptRuleReq) error {
	if req.Name == "" {
		return fmt.Errorf("name 不能为空")
	}
	switch req.MatchTarget {
	case "tool_name", "tool_input":
	default:
		return fmt.Errorf("match_target 必须是 tool_name 或 tool_input")
	}
	switch req.MatchType {
	case "string", "regex":
	default:
		return fmt.Errorf("match_type 必须是 string 或 regex")
	}
	if req.Pattern == "" {
		return fmt.Errorf("pattern 不能为空")
	}
	switch req.Action {
	case "allow", "deny", "ask":
	default:
		return fmt.Errorf("action 必须是 allow、deny 或 ask")
	}
	if req.MatchType == "regex" {
		if _, err := regexp.Compile(req.Pattern); err != nil {
			return fmt.Errorf("pattern 不是有效正则：%w", err)
		}
	}
	if req.Class != nil && !db.ValidRuleClass(*req.Class) {
		return fmt.Errorf("class 必须是 host_self、target_destructive、data_exfil、custom 或空")
	}
	return nil
}

func (s *Server) interceptDetail(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad approval id")
		return
	}
	detail, err := pg.GetInterceptDetail(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if detail == nil {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, detail)
}

// The navigation endpoint returns only the original call and its paired result.
func (s *Server) interceptExecution(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad approval id")
		return
	}
	target, err := pg.GetInterceptExecution(id)
	if errors.Is(err, db.ErrInterceptTaskDeleted) || errors.Is(err, db.ErrInterceptSessionDeleted) {
		writeErr(w, http.StatusGone, err.Error())
		return
	}
	if errors.Is(err, db.ErrInterceptExecutionUnavailable) {
		writeErr(w, 409, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if target == nil {
		// Conversation deletion cascades approval rows. A stale source link still
		// carries its conversation ID, allowing a precise message without retaining
		// deleted conversations or changing their deletion semantics.
		if convID, parseErr := strconv.ParseInt(r.URL.Query().Get("conversation"), 10, 64); parseErr == nil && convID > 0 {
			conv, getErr := pg.GetConversation(convID)
			if getErr != nil {
				writeErr(w, 500, getErr.Error())
				return
			}
			if conv == nil {
				writeErr(w, http.StatusGone, "对话已被删除")
				return
			}
		}
		writeErr(w, 404, "审批记录已被删除或不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"conversation_id": target.ConversationID, "task_id": target.TaskID, "session": target.Session, "seq": target.Seq, "items": activityDTOs(target.Items)})
}
