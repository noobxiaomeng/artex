package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/skill"
	"github.com/Autumn-27/norma/transcript"
)

type taskAgentBundle struct {
	runtime        *taskLLMRuntime // goal decomposition runtime
	plannerRuntime *taskLLMRuntime
	workerRuntime  *taskLLMRuntime
	mainRuntime    *taskLLMRuntime
	pl             *agent.Planner
	wk             *agent.Worker
	main           *agent.MainAgent
	pinnedWorkers  map[int64]*agent.Worker
	// dedicatedWorkers 缓存专职 agent（如 fofa_scout）的任务内 worker：认领
	// payload.agent 路由意图的 slot 用，提示词/工具/LLM 链按该 agent 的 DB 配置装配。
	dedicatedWorkers map[string]*agent.Worker
}

type llmAuditProfile struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Format string `json:"format"`
	Model  string `json:"model"`
}

type llmTransitionAudit struct {
	Mode     string           `json:"mode"` // automatic | manual | exhausted
	Reason   string           `json:"reason"`
	Previous *llmAuditProfile `json:"previous,omitempty"`
	Next     *llmAuditProfile `json:"next,omitempty"`
}

type llmActivityMetadata struct {
	LLMTransition llmTransitionAudit `json:"llm_transition"`
}

type taskLLMRuntime struct {
	s            *Server
	taskID       string
	agentKey     string
	pinProfileID *int64

	// 全员轮转的轮换位置。rotateN 是自链上次变化以来第几次取链首，rotateRev 是它
	// 对应的 llm_chain_revision；rotateMu 保护这两个字段（同一个 runtime 会被任务的
	// 多个 slot 并发调用）。
	rotateMu  sync.Mutex
	rotateN   uint64
	rotateRev int64
}

type taskLLMError struct {
	taskID         string
	chainExhausted bool
	cause          error
}

func (e *taskLLMError) Error() string {
	if e.chainExhausted {
		return fmt.Sprintf("task %s LLM profile chain exhausted: %v", e.taskID, e.cause)
	}
	return e.cause.Error()
}

func (e *taskLLMError) Unwrap() error { return e.cause }

func isTaskLLMRuntimeError(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target)
}

func isTaskLLMChainExhausted(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target) && target.chainExhausted
}

// isQuotaExhaustedError is intentionally strict. A generic 429, auth error,
// network failure, or 5xx does not rotate providers; the response must explicitly
// identify quota, credits, billing balance, or payment exhaustion.
func isQuotaExhaustedError(err error) bool {
	return err != nil && agent.IsQuotaExhaustedMessage(err.Error())
}

type taskLLMSelection struct {
	task      *Task
	profileID int64
	revision  int64
	provider  llm.Provider
	// retry 是这次选中的配置解析出来的重试参数(profile 覆盖 → 全局策略 → 内置默认)。
	// 同 provider 安全窗口重试按它走,所以换了 profile 就换一套重试节奏。
	retry agent.RetryConfig
	// rotated is true when 全员轮转 picked this profile and it is not the chain
	// cursor — the cursor stays where it is, whatever happens to this profile.
	rotated bool
	// turn is the rotation the profile was picked from, cursor first (全员轮转).
	// nil when this request does not rotate, so there is nobody to fall back to.
	turn []db.TaskLLMProfile
}

type taskLLMStreamHooks struct {
	current    func() (taskLLMSelection, error)
	exhaust    func(taskLLMSelection, error) (db.TaskLLMTransition, error)
	transition func(taskLLMSelection, db.TaskLLMTransition, error)
	// rotatedOut reports a rotated leader that ran out of quota: it leaves the
	// rotation while the cursor stays put, so there is no switch to announce.
	rotatedOut func(taskLLMSelection, db.TaskLLMTransition, error)
	// failover is 全员轮转的「失败仍沿顺序回落」: it returns the member a request
	// continues on after sel failed for a reason worth failing over on. tried
	// holds every member that already failed that way in this request, sel
	// included. ok=false when there is nobody left: the error stays with the
	// caller. Nothing is written — not the cursor, not a status, not an activity.
	failover func(sel taskLLMSelection, cause error, tried []int64) (taskLLMSelection, bool)
}

// current resolves the provider this role runs on. Pinned workers use only their
// assigned profile; legacy task agents use Agent 绑定 → 任务 LLM 配置链 → 全局/环境配置.
// 绑定优先于任务链：某个角色被显式指定了模型，就一直跑在那个模型上；绑定不存在或
// 构建失败时才降级到任务链，任务链为空时再降级到全局配置。
// 返回的 profile id 只有走任务链时才非零 —— streamTaskLLM 以此判断额度错误是否
// 应该推进任务的故障转移状态（绑定/全局路径不改任务链状态，沿用既有语义）。
func (r *taskLLMRuntime) current() (taskLLMSelection, error) {
	if r.pinProfileID != nil {
		// Pinned worker runtimes are exclusive: resolve their profile before
		// touching bindings or the task failover state. A missing or invalid
		// profile is an error, never an invitation to use another model.
		prov, cfg, ok := r.s.providerForProfile(*r.pinProfileID)
		if !ok {
			return taskLLMSelection{}, fmt.Errorf("LLM profile #%d is missing or invalid", *r.pinProfileID)
		}
		t, _ := r.s.m.Task(r.taskID)
		return taskLLMSelection{task: t, provider: prov, retry: cfg.Retry}, nil
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return taskLLMSelection{}, err
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil {
		return taskLLMSelection{}, err
	}
	if pt == nil {
		return taskLLMSelection{}, fmt.Errorf("task %s not found", r.taskID)
	}
	r.s.syncTaskLLMState(pt)
	t, _ := r.s.m.Task(r.taskID)
	sel := taskLLMSelection{task: t, revision: pt.LLMChainRevision}
	if prov, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		sel.provider, sel.retry = prov, cfg.Retry
		return sel, nil
	}
	if len(pt.LLMProfileIDs) > 0 {
		if pt.ActiveLLMProfileID == nil {
			return sel, &taskLLMError{taskID: r.taskID, chainExhausted: true, cause: errors.New("all selected profiles are quota exhausted")}
		}
		sel.profileID = *pt.ActiveLLMProfileID
		if turn, ok := r.s.rotatingChain(pt.ID, pt.ActiveLLMProfileID, len(pt.LLMProfileIDs)); ok {
			// 全员轮转：游标及其之后未耗尽的配置轮流当链首，游标自己不动。
			lead := r.rotateLead(pt.LLMChainRevision, turn)
			sel.rotated = lead.ProfileID != sel.profileID
			sel.profileID = lead.ProfileID
			sel.turn = turn
		}
		prov, cfg, ok := r.s.providerForProfile(sel.profileID)
		if !ok {
			return sel, fmt.Errorf("LLM profile #%d is missing or invalid", sel.profileID)
		}
		sel.provider, sel.retry = prov, cfg.Retry
		return sel, nil
	}
	prov, cfg, ok := r.s.globalProvider()
	if !ok {
		return sel, fmt.Errorf("task %s has no available fallback LLM provider", r.taskID)
	}
	sel.provider, sel.retry = prov, cfg.Retry
	return sel, nil
}

// activeCfg resolves the task's currently-active LLM config, mirroring current()'s
// source precedence (agent binding → active chain profile → global). Read-only and
// best-effort: ok=false when nothing resolves, leaving the per-setting fallback to
// the caller. If failover switches profiles, the change takes effect on the next
// agent run (a fresh Session is built per run in captureRun).
func (r *taskLLMRuntime) activeCfg() (agent.Config, bool) {
	if r.pinProfileID != nil {
		_, cfg, ok := r.s.providerForProfile(*r.pinProfileID)
		return cfg, ok
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return agent.Config{}, false
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		return agent.Config{}, false
	}
	if _, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg, true
	}
	if len(pt.LLMProfileIDs) > 0 && pt.ActiveLLMProfileID != nil {
		if _, cfg, ok := r.s.providerForProfile(*pt.ActiveLLMProfileID); ok {
			return cfg, true
		}
	}
	if _, cfg, ok := r.s.globalProvider(); ok {
		return cfg, true
	}
	return agent.Config{}, false
}

// nonStreaming reports whether the task's currently-active LLM source is set to
// non-streaming. Unresolvable → streaming (false), the safe default. Under
// 全员轮转 the run may be served by any rotating member, so one non-streaming
// member makes the whole run non-streaming.
func (r *taskLLMRuntime) nonStreaming() bool {
	if rotating := r.rotatingConfigs(); len(rotating) > 0 {
		for _, cfg := range rotating {
			if !cfg.Stream {
				return true
			}
		}
		return false
	}
	cfg, ok := r.activeCfg()
	return ok && !cfg.Stream
}

// maxTokens returns the currently-active source's per-reply output cap.
// Unresolvable → 0, i.e. send no cap, matching the pre-setting behaviour. Under
// 全员轮转 the cap is the smallest one any rotating member sets (0 = none set).
func (r *taskLLMRuntime) maxTokens() int {
	if rotating := r.rotatingConfigs(); len(rotating) > 0 {
		minimum := 0
		for _, cfg := range rotating {
			if cfg.MaxTokens > 0 && (minimum == 0 || cfg.MaxTokens < minimum) {
				minimum = cfg.MaxTokens
			}
		}
		return minimum
	}
	cfg, _ := r.activeCfg() // 未解析出配置时是零值 0
	return cfg.MaxTokens
}

// rotatingConfigs returns the configs a rotating run may be served by, or empty
// when this runtime doesn't rotate — a pinned or bound role, the switch off, or
// a single candidate left.
func (r *taskLLMRuntime) rotatingConfigs() []agent.Config {
	if r.pinProfileID != nil {
		return nil
	}
	if r.s == nil || r.s.m == nil || r.s.m.pg == nil {
		return nil
	}
	if _, _, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return nil
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return nil
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		return nil
	}
	turn, ok := r.s.rotatingChain(taskNum, pt.ActiveLLMProfileID, len(pt.LLMProfileIDs))
	if !ok {
		return nil
	}
	configs := make([]agent.Config, 0, len(turn))
	for _, entry := range turn {
		// The cursor is in turn whatever its state, so it may be the one entry
		// without a usable config.
		if _, cfg, ok := r.s.providerForProfile(entry.ProfileID); ok {
			configs = append(configs, cfg)
		}
	}
	return configs
}

func parseTaskID(id string) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid task id %q", id)
	}
	return n, nil
}

// streamHooks builds the failover/exhaustion callbacks shared by Stream and
// Complete: how to read the current profile selection, how to mark it quota
// exhausted, how to emit a failover transition, and where a request continues
// when its leader fails while the rotation is on.
func (r *taskLLMRuntime) streamHooks() taskLLMStreamHooks {
	return taskLLMStreamHooks{
		current: r.current,
		exhaust: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			taskNum, _ := parseTaskID(r.taskID)
			transition, err := r.s.m.pg.MarkTaskLLMProfileQuotaExhaustedAtRevision(taskNum, selection.profileID, selection.revision, cause.Error())
			if err != nil {
				return transition, err
			}
			if !transition.Stale {
				r.restartRotation()
			}
			if pt, getErr := r.s.m.pg.GetTask(taskNum); getErr == nil && pt != nil {
				r.s.syncTaskLLMState(pt)
			}
			return transition, nil
		},
		transition: func(selection taskLLMSelection, transition db.TaskLLMTransition, cause error) {
			r.s.emitTaskLLMTransition(selection.task, transition, cause)
		},
		rotatedOut: func(selection taskLLMSelection, transition db.TaskLLMTransition, cause error) {
			r.s.emitTaskLLMRotatedOut(selection.task, transition, cause)
		},
		failover: r.rotateFailover,
	}
}

// rotatingChain returns the profiles 全员轮转 takes turns leading with, in turn
// order starting at the chain cursor: the cursor itself, then the entries after
// it that have not run out of quota and can still build a provider — a profile
// that cannot serve must never be picked to lead. ok=false when there is nothing
// to rotate — the switch is off, the chain is exhausted, or fewer than two
// entries qualify — and the caller keeps the cursor-only behavior.
func (s *Server) rotatingChain(taskNum int64, cursor *int64, chainLen int) ([]db.TaskLLMProfile, bool) {
	if cursor == nil || chainLen < 2 {
		return nil, false
	}
	if !s.llmRotateOn() {
		return nil, false
	}
	chain, err := s.m.pg.TaskLLMProfiles(taskNum)
	if err != nil {
		log.Printf("[task-llm] task %d 读取 LLM 配置链失败，本次不轮转: %v", taskNum, err)
		return nil, false
	}
	turn := make([]db.TaskLLMProfile, 0, len(chain))
	reachedCursor := false
	for _, entry := range chain {
		if !reachedCursor {
			// The cursor leads first whatever its state, exactly as without rotation.
			if entry.ProfileID != *cursor {
				continue
			}
			reachedCursor = true
		} else {
			_, _, usable := s.providerForProfile(entry.ProfileID)
			if entry.Status != "ready" || !usable {
				continue
			}
		}
		turn = append(turn, entry)
	}
	return turn, len(turn) >= 2
}

// rotateLead picks the entry that leads this request. The turn position restarts
// at the cursor whenever the chain changed since the last pick (the cursor
// advanced, the chain was edited), so the first request after any change is
// served exactly as it would have been without rotation.
func (r *taskLLMRuntime) rotateLead(revision int64, turn []db.TaskLLMProfile) db.TaskLLMProfile {
	r.rotateMu.Lock()
	defer r.rotateMu.Unlock()
	if r.rotateRev != revision {
		r.rotateRev, r.rotateN = revision, 0
	}
	lead := turn[int(r.rotateN%uint64(len(turn)))]
	r.rotateN++
	return lead
}

// restartRotation makes the next pick lead with the cursor again: a profile ran
// out of quota, so the set of candidates changed, and the cursor is where the
// chain says to continue from.
func (r *taskLLMRuntime) restartRotation() {
	r.rotateMu.Lock()
	r.rotateN = 0
	r.rotateMu.Unlock()
}

// rotateFailover carries 全员轮转的「失败仍沿顺序回落」: the request continues on
// the member after the failed one in the turn it started from — wrapping round
// to the cursor — skipping members this request already saw fail and members
// that stopped being usable since. The turn is the one resolved when the request
// started; a member that ran out of quota since answers with a quota error and
// leaves through the regular path.
func (r *taskLLMRuntime) rotateFailover(sel taskLLMSelection, cause error, tried []int64) (taskLLMSelection, bool) {
	at := slices.IndexFunc(sel.turn, func(entry db.TaskLLMProfile) bool { return entry.ProfileID == sel.profileID })
	if at < 0 {
		return sel, false
	}
	for offset := 1; offset < len(sel.turn); offset++ {
		next := sel.turn[(at+offset)%len(sel.turn)]
		if slices.Contains(tried, next.ProfileID) {
			continue
		}
		prov, cfg, ok := r.s.providerForProfile(next.ProfileID)
		if !ok {
			continue
		}
		log.Printf("[task-llm] task %s 全员轮转：配置 #%d 调用失败，沿顺序回落到配置 #%d: %v",
			r.taskID, sel.profileID, next.ProfileID, cause)
		return taskLLMSelection{
			task: sel.task, profileID: next.ProfileID, revision: sel.revision, provider: prov,
			retry: cfg.Retry, rotated: next.ProfileID != sel.turn[0].ProfileID, turn: sel.turn,
		}, true
	}
	return sel, false
}

// worthFailingOver reports whether a failed request should be continued on the
// next rotating member: the request rotates (a pinned, bound, or global selection
// has no turn, so there is nobody to fall back to), the failure is a member
// failure rather than a bad request, a rate limit, or the caller stopping —
// quota takes the failover path instead — and, on a stream, nothing has reached
// the caller yet.
func worthFailingOver(ctx context.Context, hooks taskLLMStreamHooks, sel taskLLMSelection, cause error, committed bool) bool {
	return hooks.failover != nil && !committed &&
		!isQuotaExhaustedError(cause) && llmpool.ShouldFailover(ctx, cause)
}

// fallBack asks the runtime for the member a failed request continues on. The
// failed member joins tried first, so one request never tries it twice — which
// is also what ends the loop once every member failed.
func fallBack(hooks taskLLMStreamHooks, sel taskLLMSelection, cause error, tried *[]int64) (taskLLMSelection, bool) {
	*tried = append(*tried, sel.profileID)
	return hooks.failover(sel, cause, *tried)
}

func (r *taskLLMRuntime) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	ctx = r.budgetCtx(ctx)
	return streamTaskLLM(ctx, r.taskID, req, r.streamHooks())
}

// Complete is the non-streaming counterpart of Stream. A non-streaming call is
// atomic — it never delivers partial output — so every failure is safe to retry
// on the same provider or fail over to the next profile without risking
// duplicated model output or tool execution (the "committed" bookkeeping the
// streaming path needs is unnecessary here).
func (r *taskLLMRuntime) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	ctx = r.budgetCtx(ctx)
	return completeTaskLLM(ctx, r.taskID, req, r.streamHooks())
}

// budgetCtx 把任务的预算用量出口挂到 ctx 上（预算网关的记账，见 engine_budget.go）：任务的每个通道都经
// 这个运行时调模型，挂在这里就是全覆盖。没有引擎（离屏 Server 桩）不挂。
func (r *taskLLMRuntime) budgetCtx(ctx context.Context) context.Context {
	if r.s == nil || r.s.engine == nil {
		return ctx
	}
	return llmrec.WithUsageSink(ctx, r.s.engine.usageSink(r.taskID))
}

func completeTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) (llm.Message, string, llm.Usage, error) {
	tried := []int64{} // 本次请求里已经非额度失败过的轮转成员
	for {
		selection, err := hooks.current()
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		var (
			msg     llm.Message
			sr      string
			usage   llm.Usage
			callErr error
		)
		// 全员轮转的失败回落:非流式调用要么整体成功、要么整体失败,换成员重放不会重复
		// 输出。值得回落的失败沿轮转顺序换下一个成员;没人可换就把错误原样上抛。
		for falling := true; falling; {
			msg, sr, usage, callErr = completeWithRetries(ctx, taskID, selection, req)
			falling = worthFailingOver(ctx, hooks, selection, callErr, false)
			if falling {
				selection, falling = fallBack(hooks, selection, callErr, &tried)
			}
		}
		if callErr == nil {
			return msg, sr, usage, nil
		}
		// profileID=0: 显式链已被清空;非额度错误:透传。二者都不改任务 failover 状态。
		if selection.profileID == 0 || !isQuotaExhaustedError(callErr) {
			return llm.Message{}, "", llm.Usage{}, callErr
		}
		transition, markErr := hooks.exhaust(selection, callErr)
		if markErr != nil {
			return llm.Message{}, "", llm.Usage{}, fmt.Errorf("mark profile quota exhausted after %v: %w", callErr, markErr)
		}
		if transition.Advanced && !transition.Stale && hooks.transition != nil {
			hooks.transition(selection, transition, callErr)
		} else if selection.rotated && !transition.Stale && transition.NextProfileID != nil && hooks.rotatedOut != nil {
			hooks.rotatedOut(selection, transition, callErr)
		}
		if !transition.Stale && transition.NextProfileID == nil {
			return llm.Message{}, "", llm.Usage{}, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: callErr}
		}
		// 没有任何输出交付给调用方,换下一个 profile 重放同一逻辑请求是安全的。
	}
}

// completeWithRetries runs one request on sel. 同 provider 安全窗口重试:非流式调用
// 要么整体成功、要么整体失败,没有中途已交付输出的问题,所以任何瞬时失败都可原样重试。
func completeWithRetries(ctx context.Context, taskID string, sel taskLLMSelection, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	retries, backoffOf := sameProviderRetryPolicy(sel.retry)
	for attempt := 0; ; attempt++ {
		msg, sr, usage, err := sel.provider.Complete(ctx, req)
		if err == nil || ctx.Err() != nil || attempt >= retries || !isRetryableStreamError(err) {
			return msg, sr, usage, err
		}
		backoff := backoffOf(attempt)
		log.Printf("[task-llm] task %s 非流式调用失败,%v 后同 provider 重试 (%d/%d): %v",
			taskID, backoff, attempt+1, retries, err)
		if sleepCtx(ctx, backoff) {
			return msg, sr, usage, err // 退避期间 ctx 取消 → 停止重试
		}
	}
}

func streamTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		tried := []int64{} // 本次请求里已经非额度失败过的轮转成员
		for {
			selection, err := hooks.current()
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			var (
				committed bool
				pending   []llm.StreamEvent
				streamErr error
			)
			// 全员轮转的失败回落:值得回落的失败沿轮转顺序换下一个成员重放本次请求。
			// 已经有输出交付给调用方之后不换(重放会重复模型输出与工具执行);没人可换
			// 就带着已经交付的输出走出循环,交给下方原有的逻辑上抛。
			for falling := true; falling; {
				committed, pending, streamErr = streamWithRetries(ctx, taskID, selection, req, yield)
				falling = worthFailingOver(ctx, hooks, selection, streamErr, committed)
				if falling {
					selection, falling = fallBack(hooks, selection, streamErr, &tried)
				}
			}
			if streamErr == nil {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				return
			}
			// profileID=0 means the explicit chain was cleared while this stable task
			// bundle was still in use. Agent/global fallback errors follow the legacy
			// behavior and never mutate task failover state.
			if selection.profileID == 0 || !isQuotaExhaustedError(streamErr) {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				yield(llm.StreamEvent{}, streamErr)
				return
			}
			transition, markErr := hooks.exhaust(selection, streamErr)
			if markErr != nil {
				cause := fmt.Errorf("mark profile quota exhausted after %v: %w", streamErr, markErr)
				if committed {
					// Output may already have driven tool execution. Report the persistence
					// failure, but classify it as router-handled so the worker does not
					// replay the entire intent and duplicate those side effects.
					yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, cause: cause})
				} else {
					yield(llm.StreamEvent{}, cause)
				}
				return
			}
			if transition.Advanced && !transition.Stale && hooks.transition != nil {
				hooks.transition(selection, transition, streamErr)
			} else if selection.rotated && !transition.Stale && transition.NextProfileID != nil && hooks.rotatedOut != nil {
				hooks.rotatedOut(selection, transition, streamErr)
			}
			if committed || (!transition.Stale && transition.NextProfileID == nil) {
				yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: streamErr})
				return
			}
			// No event reached the caller, so replaying the same logical request on
			// the next profile cannot duplicate model output or tool execution.
		}
	}
}

// streamWithRetries runs one request on sel. 同 provider 安全窗口重试:committed 之前
// (还没向调用方交付任何输出)的瞬时失败可以原样重放,不会重复模型输出或工具执行。
// committed 之后、ctx 取消、或确定性/额度错误则原样返回,交给调用方的透传/故障转移
// 逻辑。pending 是第一个提交事件之前缓冲的事件,冲出还是丢弃由调用方决定;调用方
// 不再消费时按「已提交、无错误」返回,调用方随之退出。
func streamWithRetries(
	ctx context.Context,
	taskID string,
	sel taskLLMSelection,
	req llm.CompletionRequest,
	yield func(llm.StreamEvent, error) bool,
) (committed bool, pending []llm.StreamEvent, streamErr error) {
	retries, backoffOf := sameProviderRetryPolicy(sel.retry)
	for attempt := 0; ; attempt++ {
		committed = false
		pending = nil
		streamErr = nil
		for event, err := range sel.provider.Stream(ctx, req) {
			if err != nil {
				streamErr = err
				break
			}
			if !committed && !streamEventCommitsOutput(event) {
				pending = append(pending, event)
				continue
			}
			if !committed {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return true, nil, nil
					}
				}
				pending = nil
				committed = true
			}
			if !yield(event, nil) {
				return true, nil, nil
			}
		}
		if streamErr != nil && !committed && ctx.Err() == nil &&
			attempt < retries && isRetryableStreamError(streamErr) {
			backoff := backoffOf(attempt)
			log.Printf("[task-llm] task %s 提交前流失败,%v 后同 provider 重试 (%d/%d): %v",
				taskID, backoff, attempt+1, retries, streamErr)
			if sleepCtx(ctx, backoff) {
				break // 退避期间 ctx 取消 → 停止重试
			}
			continue
		}
		break
	}
	return committed, pending, streamErr
}

func streamEventCommitsOutput(event llm.StreamEvent) bool {
	switch event.Type {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEToolInputJSON:
		return event.Text != ""
	case llm.SEToolUseStart, llm.SEMessageDelta, llm.SEMessageStop:
		return true
	default:
		return false
	}
}

// 提交前安全窗口内、对同一 provider 的【默认】重试次数。SDK 的 doStream 只重试建连
// 阶段(拿到 200 之前);流一旦开始,中途断流 / overloaded / 流内 429 等瞬时故障会直接
// 冒泡成 model_error,零重试。只要一个 token 都还没交给调用方(!committed),重放
// 完全相同的请求就不会重复模型输出或工具副作用,因此这里补一层同 provider 退避重试,
// 把这类抖动挡在意图整体重跑之前。可被 LLM 配置的重试覆盖/全局重试策略改写。
const sameProviderStreamRetries = 2

// sameProviderRetryBackoff 是第 attempt 次重试前的【默认】退避(0.5s、1s…,上限 4s),
// 与 SDK 的指数梯度同风格但封顶更小,避免拖住 worker 的收尾/取消响应。
// 以变量形式暴露,便于测试将退避置零。
var sameProviderRetryBackoff = func(attempt int) time.Duration {
	return min(500*time.Millisecond*(1<<attempt), 4*time.Second)
}

// sameProviderRetryPolicy 解析这次调用用哪套同 provider 重试参数:配置里设了次数就
// 用配置的(负数 = 关掉这层重试),设了间隔就把指数退避换成固定间隔,两者都没设时
// 与改可配之前逐字节一致。
func sameProviderRetryPolicy(r agent.RetryConfig) (retries int, backoff func(int) time.Duration) {
	retries, backoff = sameProviderStreamRetries, sameProviderRetryBackoff
	if r.StreamAttempts != 0 {
		retries = max(r.StreamAttempts, 0)
	}
	if r.StreamInterval > 0 {
		d := r.StreamInterval
		backoff = func(int) time.Duration { return d }
	}
	return retries, backoff
}

// isRetryableStreamError 判断「提交前的流失败」是否值得在同一 provider 上重放。
// 瞬时的传输中断 / 供应商过载 / 限流会自行恢复,可安全重试;而以下三类不重试:
//   - 额度耗尽:交给 profile 故障转移处理,别在这里白烧重试
//   - 上下文过长:相同请求重放也没用,交给 harness 的 reactive 压缩兜底
//   - 4xx 确定性拒绝(400/401/403/404/422):到哪个 provider 都一样会失败
func isRetryableStreamError(err error) bool {
	if err == nil {
		return false
	}
	if isQuotaExhaustedError(err) {
		return false
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "too long") || strings.Contains(s, "context length") ||
		strings.Contains(s, "context_length") || strings.Contains(s, "maximum context") ||
		strings.Contains(s, "status 413") {
		return false
	}
	for _, code := range []string{"status 400", "status 401", "status 403", "status 404", "status 422"} {
		if strings.Contains(s, code) {
			return false
		}
	}
	// 其余(传输 reset/EOF/timeout、408/429/5xx、流内 error 事件如 anthropic
	// overloaded_error 等)一律视为瞬时,允许重试。
	return true
}

// CompactionWindow mirrors current()'s precedence so the context window always
// matches the provider the role will actually stream on.
func (r *taskLLMRuntime) CompactionWindow() int {
	if r.pinProfileID != nil {
		if _, cfg, ok := r.s.providerForProfile(*r.pinProfileID); ok {
			return cfg.CompactionWindow()
		}
		return (agent.Config{}).CompactionWindow()
	}
	if _, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg.CompactionWindow()
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	chain, err := r.s.m.pg.TaskLLMProfiles(taskNum)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	if len(chain) == 0 {
		if _, cfg, ok := r.s.globalProvider(); ok {
			return cfg.CompactionWindow()
		}
		return (agent.Config{}).CompactionWindow()
	}
	minimum := 0
	for _, entry := range chain {
		if cfg, ok := r.s.loadProfileConfig(entry.ProfileID); ok {
			window := cfg.CompactionWindow()
			if minimum == 0 || window < minimum {
				minimum = window
			}
		}
	}
	if minimum == 0 {
		return (agent.Config{}).CompactionWindow()
	}
	return minimum
}

// agentBindingProvider resolves the profile a role is explicitly bound to
// (agents.llm_profile_id) — the highest-precedence level for task agents. ok=false
// when the role has no binding or the bound profile no longer builds, so callers
// fall through to the task chain. A bound profile stays exclusive unless
// llm_pool_bind_fallback is on, which is what poolForBinding encodes.
func (s *Server) agentBindingProvider(agentKey string) (llm.Provider, agent.Config, bool) {
	id := s.effectiveProfileForAgent(agentKey, nil)
	if id == nil {
		return nil, agent.Config{}, false
	}
	prov, cfg, ok := s.providerForProfile(*id)
	if !ok {
		return nil, agent.Config{}, false
	}
	return s.poolForBinding(*id, prov, cfg), cfg, true
}

// globalProvider returns the process-wide provider (persisted active profile or
// environment config) — the last resort once a role has neither a binding nor a
// task chain.
func (s *Server) globalProvider() (llm.Provider, agent.Config, bool) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !s.llmOn || s.llmProv == nil {
		return nil, agent.Config{}, false
	}
	return s.llmProv, s.llmCfg, true
}

// taskRuntimeAvailable reports whether every listed role can resolve a provider
// under the runtime precedence in current(): the role's own binding first, then
// the task chain, then global. An exhausted chain is a hard stop for unbound
// roles rather than a silent fall through to global — same as current().
func (s *Server) taskRuntimeAvailable(t *Task, agentKeys ...string) bool {
	if t == nil || len(agentKeys) == 0 {
		return false
	}
	state := t.llmStateSnapshot()
	unboundReady := false
	if len(state.ProfileIDs) > 0 {
		if state.ActiveID != nil {
			_, _, unboundReady = s.providerForProfile(*state.ActiveID)
		}
	} else {
		_, _, unboundReady = s.globalProvider()
	}
	for _, key := range agentKeys {
		if _, _, ok := s.agentBindingProvider(key); ok {
			continue
		}
		if !unboundReady {
			return false
		}
	}
	return true
}

func (s *Server) invalidateTaskAgents() {
	s.taskAgentMu.Lock()
	s.taskAgents = map[string]*taskAgentBundle{}
	s.taskAgentMu.Unlock()
}

// srcModeDiscipline 是任务 mode=src 时追加在收录规则后的纪律段：把"SRC 提交
// 导向"的取舍（低危不写报告、规则红线、深挖高权重）讲清给 worker/planner。
// 叫法与界面一致：档位的名字是「SRC」，不带「模式」二字（老大 2026-12-02 定的口径）。
const srcModeDiscipline = `

【SRC 档纪律（本任务以 SRC 平台提交为导向，并非通用渗透）】
1. 低危（low）观察默认不登记漏洞、不生成报告：用 record_fact 记录（summary 带漏洞类别与影响线索、evidence 留证据原文）；仅当上方规则明确列出低危收录条款时才可 report_finding 上报 low——否则会被平台闸打回。
2. 上报前逐条对照收录标准：不符合收录或无法证明实际影响的观察一律 record_fact，禁止为凑数量上报。
3. 规则中的平台红线（测试频率/并发/时长/禁止行为）是硬约束，严格遵守——违反会被平台封号。
4. 优先深挖规则中高权重的漏洞类型（越权、命令执行、大量敏感数据泄露等），把火力集中在能被收录的方向，不要在低价值面上广撒网。`

// taskSrcRulesFor 返回注入 worker/planner 的收录规则：任务级优先、全局兜底、
// URL 展开；任务 mode=src 时尾部追加 SRC 档纪律段。每 run 调用，运行中改规则
// 或改模式下一 run 生效。
func (s *Server) taskSrcRulesFor(taskID string) func() string {
	return func() string {
		rules := ""
		if tid, err := strconv.ParseInt(taskID, 10, 64); err == nil {
			if v, rerr := s.m.pg.GetTaskSrcRules(tid); rerr == nil && strings.TrimSpace(v) != "" {
				rules = v
			}
		}
		if strings.TrimSpace(rules) == "" {
			g, _, _ := s.m.pg.GetSetting("src_intake_rules")
			rules = g
		}
		out := expandSrcRulesURLs(rules)
		if s.taskIsSrcMode(taskID) {
			out += srcModeDiscipline
		}
		return out
	}
}

// srcLowGateFor 返回 report_finding 的低危闸：仅当任务 mode=src 且收录规则未
// 正向声明收录低危时拦截。"收录低危/低危收录/低危亦可/低危也可/包含低危"视为
// 正向声明（放行，交 intake 裁决把关）；"不收录低危"这类否定表述不放开闸门。
func (s *Server) srcLowGateFor(taskID string) func() bool {
	return func() bool {
		if !s.taskIsSrcMode(taskID) {
			return false
		}
		rules := ""
		if tid, err := strconv.ParseInt(taskID, 10, 64); err == nil {
			if v, rerr := s.m.pg.GetTaskSrcRules(tid); rerr == nil {
				rules = v
			}
		}
		if strings.TrimSpace(rules) == "" {
			g, _, _ := s.m.pg.GetSetting("src_intake_rules")
			rules = g
		}
		return !lowGateRulesAllow(rules)
	}
}

// profileNameFor 把 profile id 转成 llm_profiles.name（metrics by_model 维度用）。
// id 无效/查不到返回空串——宁空勿错：写错名字会污染 by_model 切片。
func (s *Server) profileNameFor(id int64) string {
	if id <= 0 {
		return ""
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return ""
	}
	return p.Name
}

// srcRulesSHAFor 返回任务级 SRC 收录规则内容的 sha256 hex。锚定 GetTaskSrcRules
// 原文（不展开 URL、不拼纪律段——provenance 要的是"当时规则内容"的指纹，与注入
// prompt 的加工文本区分）。无规则/读失败返回空串。
func (s *Server) srcRulesSHAFor(taskID string) string {
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return ""
	}
	v, err := s.m.pg.GetTaskSrcRules(tid)
	if err != nil || strings.TrimSpace(v) == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// findingProvenanceFor 汇总装配点注入 worker/planner 的 finding provenance 三元组。
// profile 取传入的激活/pinned profile id（nil/0=未绑任务链，拿不到任务级准值→空串）；
// mode 用任务结构体快照，DB 以空串存默认模式，这里统一规范成 standard（schema 注释
// 空=standard），否则 by_mode 切片永远只有 src 维度。注意：这是装配时快照，之后
// LLM 链 failover 切换不追溯已装配 worker 的值（宁近似勿造假，历史 finding 不回填）。
func (s *Server) findingProvenanceFor(t *Task, profileID *int64) (string, string, string) {
	var id int64
	if profileID != nil {
		id = *profileID
	}
	// findings.task_mode 记档位 key（设计 §10.4:337，契约裁定 7 末句）。真值来源是 DB 里的
	// 当前档位，不再用 mode 镜像列——mode 是档位的派生镜像，src 档以外恒为 standard，不能
	// 区分 general/redteam。库读失败或未挂档位时退回旧 mode 列，再不济兜底 standard。
	mode := ""
	if s != nil && s.m != nil && s.m.pg != nil {
		if tid, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
			if tp, terr := s.m.pg.GetTaskProfile(tid); terr == nil && tp != nil {
				mode = tp.Key
			}
		}
	}
	if mode == "" {
		mode = t.profileView().Mode // 库读失败/未挂档位：退回旧值
		log.Printf("[taskprofile] task %s 取档位失败，findings.task_mode 退回 mode 列", t.ID)
	}
	if mode == "" {
		mode = "standard"
	}
	return s.profileNameFor(id), mode, s.srcRulesSHAFor(t.ID)
}

// lowGateRulesAllow 判定规则文本是否正向声明收录低危（放行 low 上报）。
// 先抹掉否定短语再匹配正向关键词——否则"不收录低危"会被"收录低危"子串
// 误命中（测试实测逮住过）。
func lowGateRulesAllow(rules string) bool {
	negated := rules
	for _, neg := range []string{
		"不收录低危", "非收录低危", "不收低危", "不包含低危", "暂不收录低危",
		"低危不收", "低危忽略", "忽略低危", "低危不收录", "低危及以下暂不收录", "低危及以上不收",
	} {
		negated = strings.ReplaceAll(negated, neg, "§NEG§")
	}
	for _, kw := range []string{"收录低危", "低危收录", "低危亦可", "低危也可", "包含低危", "低危提交"} {
		if strings.Contains(negated, kw) {
			return true
		}
	}
	return false
}

// taskIsSrcMode 报告任务当前是否 SRC 模式（读失败按标准模式处理）。
func (s *Server) taskIsSrcMode(taskID string) bool {
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return false
	}
	mode, merr := s.m.pg.GetTaskMode(tid)
	return merr == nil && mode == "src"
}

func (s *Server) agentsForTask(t *Task) *taskAgentBundle {
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	if bundle := s.taskAgents[t.ID]; bundle != nil {
		return bundle
	}
	goalRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "goals"}
	plannerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "planner"}
	workerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "worker"}
	mainRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "mainagent"}
	// 激活 profile 只经 llmStateSnapshot 读：setLLMState 在 t.llmMu 下改写该字段，
	// 这里只持 s.taskAgentMu，直接解引用是跨锁读写同一字段。
	llmState := t.llmStateSnapshot()
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	window := workerRuntime.CompactionWindow()
	wk := agent.NewWorker(workerRuntime, "task-router", s.m.dir, tx, window, s.agentMaxTurns("worker"))
	wk.SetFindingRecorder(s.evidenceStore())
	wk.SetGateEventWriter(func(ev db.FindingGateEvent) { _ = s.m.pg.InsertFindingGateEvent(&ev) })
	// finding 落库后两条异步链：C4 技术复核（retester，复现与否）+ SRC 收录裁决
	// （intake，收不收）。两者正交、互不阻塞，均 fire-and-forget。
	wk.SetFindingAutoReview(func(findingID int64) {
		s.autoReviewFinding(findingID)
		s.autoIntakeFinding(findingID)
	})
	wk.SetSrcRules(s.taskSrcRulesFor(t.ID))
	wk.SetSrcLowGate(s.srcLowGateFor(t.ID))
	wk.SetFindingProvenance(s.findingProvenanceFor(t, llmState.ActiveID))
	// 数据驱动 skill 点名：扫 skillDir 解析 frontmatter triggers，按 worker 可见性过滤。
	// bundle 有缓存（taskAgents），仅在重建时重扫——8 个 SKILL.md 的磁盘读可接受。
	wk.SetSkillTriggers(func() []agent.SkillTrigger {
		return s.skillTriggersFor("worker")
	})
	wk.SetCompactionWindowResolver(workerRuntime.CompactionWindow)
	wk.SetNonStreaming(workerRuntime.nonStreaming) // 按任务当前激活 profile 的流式开关(每轮读)
	wk.SetMaxTokens(workerRuntime.maxTokens)       // 同上,输出上限也跟随当前激活 profile
	wk.SetNoaEnabled(s.m.NoaCompactionEnabled)     // 实验功能:noa 上下文压缩(平台级开关,每 run 读)
	wk.SetRunTimeout(time.Duration(s.agentRunSeconds("worker")) * time.Second)
	wk.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	wk.SetProxyProvider(s.m.ProxyAddr)
	wk.SetWebSearch(s.webSearchFor("worker"))
	wk.SetConstraintInject(s.constraintInjectWorker) // 操作约束注入 worker(可配置,默认开)
	pl := agent.NewPlanner(plannerRuntime, "task-router", s.m.dir, tx, plannerRuntime.CompactionWindow(), s.agentMaxTurns("planner"))
	pl.SetFindingRecorder(s.evidenceStore())
	pl.SetGateEventWriter(func(ev db.FindingGateEvent) { _ = s.m.pg.InsertFindingGateEvent(&ev) })
	pl.SetFindingAutoReview(func(findingID int64) {
		s.autoReviewFinding(findingID)
		s.autoIntakeFinding(findingID)
	})
	pl.SetSrcRules(s.taskSrcRulesFor(t.ID))
	pl.SetSrcLowGate(s.srcLowGateFor(t.ID))
	pl.SetFindingProvenance(s.findingProvenanceFor(t, llmState.ActiveID))
	pl.SetCompactionWindowResolver(plannerRuntime.CompactionWindow)
	pl.SetNonStreaming(plannerRuntime.nonStreaming)
	pl.SetMaxTokens(plannerRuntime.maxTokens)
	pl.SetNoaEnabled(s.m.NoaCompactionEnabled) // 实验功能:noa 上下文压缩(平台级开关,每 run 读)
	pl.SetKillWork(s.engine.KillWork)
	pl.SetSteerWork(s.engine.SteerWork)
	pl.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	pl.SetProxyProvider(s.m.ProxyAddr)
	pl.SetWebSearch(s.webSearchFor("planner"))
	pl.SetConstraintInject(s.constraintInjectPlanner) // 操作约束注入 planner(可配置,默认开)
	// cold-digest §7: 冷节点后台压缩。引擎经权威解析器实际驱动的就是这套 per-task planner
	// (agentsForTask),Compactor 必须接在这里。走任务路由的 planner provider(§4:与 agent
	// 同模型,随任务 LLM 链解析),压缩用 Complete 一次性生成 body。
	pl.SetCompactor(agent.NewCompactor(plannerRuntime, "task-router"))
	main := agent.NewMainAgent(mainRuntime, "task-router", s.m.dir, tx, mainRuntime.CompactionWindow(), s.agentMaxTurns("mainagent"))
	main.SetFindingRecorder(s.evidenceStore())
	main.SetGateEventWriter(func(ev db.FindingGateEvent) { _ = s.m.pg.InsertFindingGateEvent(&ev) })
	// 与 worker/planner 同款：mainagent 会话里落库的 finding 也走
	// retester 技术复核 + intake 收录裁决两条异步链。
	main.SetFindingAutoReview(func(findingID int64) {
		s.autoReviewFinding(findingID)
		s.autoIntakeFinding(findingID)
	})
	main.SetCompactionWindowResolver(mainRuntime.CompactionWindow)
	main.SetNonStreaming(mainRuntime.nonStreaming)
	main.SetMaxTokens(mainRuntime.maxTokens)
	main.SetNoaEnabled(s.m.NoaCompactionEnabled) // 实验功能:noa 上下文压缩(平台级开关,每 run 读)
	main.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	main.SetProxyProvider(s.m.ProxyAddr)
	main.SetWebSearch(s.webSearchFor("mainagent"))
	main.SetSteerWork(s.engine.SteerWork) // steer_work：人对运行中 work 实时纠偏
	bundle := &taskAgentBundle{
		runtime: goalRuntime, plannerRuntime: plannerRuntime, workerRuntime: workerRuntime,
		mainRuntime: mainRuntime, pl: pl, wk: wk, main: main, pinnedWorkers: map[int64]*agent.Worker{},
		dedicatedWorkers: map[string]*agent.Worker{},
	}
	s.taskAgents[t.ID] = bundle
	return bundle
}

func (s *Server) workerForTaskSlot(t *Task, slot WorkerSlot) (*agent.Worker, error) {
	if slot.AgentKey != "" {
		return s.dedicatedWorkerForTask(t, slot.AgentKey)
	}
	if slot.ProfileID <= 0 {
		return nil, errors.New("worker slot is not pinned")
	}
	_, cfg, ok := s.providerForProfile(slot.ProfileID)
	if !ok {
		return nil, fmt.Errorf("LLM profile #%d is missing or invalid", slot.ProfileID)
	}
	s.taskAgentMu.Lock()
	bundle := s.taskAgents[t.ID]
	s.taskAgentMu.Unlock()
	if bundle == nil {
		bundle = s.agentsForTask(t)
	}
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	if current := s.taskAgents[t.ID]; current != nil {
		bundle = current
	}
	if bundle.pinnedWorkers == nil {
		bundle.pinnedWorkers = make(map[int64]*agent.Worker)
	}
	if worker := bundle.pinnedWorkers[slot.ProfileID]; worker != nil {
		return worker, nil
	}
	id := slot.ProfileID
	runtime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "worker", pinProfileID: &id}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	worker := agent.NewWorker(runtime, cfg.Model, s.m.dir, tx, runtime.CompactionWindow(), s.agentMaxTurns("worker"))
	worker.SetFindingRecorder(s.evidenceStore())
	worker.SetGateEventWriter(func(ev db.FindingGateEvent) { _ = s.m.pg.InsertFindingGateEvent(&ev) })
	// pinned worker 与默认 worker 同一套 finding 后处理链（复核+收录裁决）和
	// SRC 注入（规则/低危闸/skill 点名）——此前只给了基础装配，多模型池任务的
	// SRC 规则与闭环对这些 worker 全部失效（能力审计 G2）。
	worker.SetFindingAutoReview(func(findingID int64) {
		s.autoReviewFinding(findingID)
		s.autoIntakeFinding(findingID)
	})
	worker.SetSrcRules(s.taskSrcRulesFor(t.ID))
	worker.SetSrcLowGate(s.srcLowGateFor(t.ID))
	// pinned worker 的 profile 即 slot.ProfileID（上方 providerForProfile 已验证有效），
	// 拿得到准值，照填。
	worker.SetFindingProvenance(s.findingProvenanceFor(t, &slot.ProfileID))
	worker.SetSkillTriggers(func() []agent.SkillTrigger {
		return s.skillTriggersFor("worker")
	})
	worker.SetCompactionWindowResolver(runtime.CompactionWindow)
	worker.SetNonStreaming(runtime.nonStreaming)
	worker.SetMaxTokens(runtime.maxTokens)
	worker.SetNoaEnabled(s.m.NoaCompactionEnabled)
	worker.SetRunTimeout(time.Duration(s.agentRunSeconds("worker")) * time.Second)
	worker.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	worker.SetProxyProvider(s.m.ProxyAddr)
	worker.SetWebSearch(s.webSearchFor("worker"))
	worker.SetConstraintInject(s.constraintInjectWorker)
	bundle.pinnedWorkers[id] = worker
	return worker, nil
}

// dedicatedWorkerForTask 按专职 agent key（如 fofa_scout）解析任务内 worker：
// 认领 payload.agent 路由意图的专属 slot 用它执行，提示词/工具/LLM 链/skill
// 点名全部按该 agent 的 DB 配置装配。缓存进 taskAgentBundle，随任务销毁。
// 与 pinned worker 同一套 finding 后处理链和 SRC 注入（能力审计 G2 同源）。
func (s *Server) dedicatedWorkerForTask(t *Task, agentKey string) (*agent.Worker, error) {
	a, err := s.m.pg.GetAgentByKey(agentKey)
	if err != nil {
		return nil, fmt.Errorf("agent %s 查询失败: %w", agentKey, err)
	}
	if a == nil || !a.Enabled {
		return nil, fmt.Errorf("agent %s 不存在或已停用", agentKey)
	}
	// Fast path under the same lock that guards the map write below: reading
	// bundle.dedicatedWorkers outside taskAgentMu is an unsynchronized map read
	// racing a map write (a fatal runtime error, not just a stale value).
	if w := s.lockedDedicatedWorker(t.ID, agentKey); w != nil {
		return w, nil
	}
	s.agentsForTask(t) // 确保 bundle 就位（含 taskAgents 写入）
	bundle := s.bundleForTask(t)
	if bundle == nil {
		return nil, fmt.Errorf("task bundle unavailable for %s", t.ID)
	}
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	// double-check：并发首建时以最终落入 taskAgents 的 bundle 为准。
	if current := s.taskAgents[t.ID]; current != nil {
		bundle = current
	}
	if w := bundle.dedicatedWorkers[agentKey]; w != nil {
		return w, nil
	}
	runtime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: agentKey}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	worker := agent.NewWorker(runtime, "task-router", s.m.dir, tx, runtime.CompactionWindow(), s.agentMaxTurns(agentKey))
	// 执行期按专职 agent 自己的键装配系统提示、技能 / MCP 与收尾词（worker 里此前写死 "worker"，
	// 这个 agent 的提示词与绑定从不生效）。
	worker.SetAgentKey(agentKey)
	worker.SetFindingRecorder(s.evidenceStore())
	worker.SetGateEventWriter(func(ev db.FindingGateEvent) { _ = s.m.pg.InsertFindingGateEvent(&ev) })
	worker.SetFindingAutoReview(func(findingID int64) {
		s.autoReviewFinding(findingID)
		s.autoIntakeFinding(findingID)
	})
	worker.SetSrcRules(s.taskSrcRulesFor(t.ID))
	worker.SetSrcLowGate(s.srcLowGateFor(t.ID))
	// 专职 agent 不经 pinned profile，provenance 随任务当前激活链路（快照读，
	// 与 setLLMState 的 llmMu 写入互斥）。
	worker.SetFindingProvenance(s.findingProvenanceFor(t, t.llmStateSnapshot().ActiveID))
	worker.SetSkillTriggers(func() []agent.SkillTrigger {
		return s.skillTriggersFor(agentKey)
	})
	worker.SetCompactionWindowResolver(runtime.CompactionWindow)
	worker.SetNonStreaming(runtime.nonStreaming)
	worker.SetMaxTokens(runtime.maxTokens)
	worker.SetNoaEnabled(s.m.NoaCompactionEnabled)
	worker.SetRunTimeout(time.Duration(s.agentRunSeconds(agentKey)) * time.Second)
	worker.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	worker.SetProxyProvider(s.m.ProxyAddr)
	worker.SetWebSearch(s.webSearchFor(agentKey))
	worker.SetConstraintInject(s.constraintInjectWorker)
	bundle.dedicatedWorkers[agentKey] = worker
	return worker, nil
}

// lockedDedicatedWorker 在 taskAgentMu 内读任务 bundle 的专职 worker 缓存。
// dedicatedWorkers 的写也在同一把锁里（下方 dedicatedWorkerForTask），锁外读会与写构成
// 未同步的 map 读写（Go 运行时的 fatal 路径）。
func (s *Server) lockedDedicatedWorker(taskID, agentKey string) *agent.Worker {
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	bundle := s.taskAgents[taskID]
	if bundle == nil {
		return nil
	}
	return bundle.dedicatedWorkers[agentKey]
}

// bundleForTask 读取任务 bundle（无则 nil），不触发构建。
func (s *Server) bundleForTask(t *Task) *taskAgentBundle {
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	return s.taskAgents[t.ID]
}

func (s *Server) syncTaskLLMState(pt *db.Task) {
	if pt == nil {
		return
	}
	id := fmt.Sprintf("%d", pt.ID)
	s.m.mu.Lock()
	if task := s.m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason)
	}
	s.m.mu.Unlock()
}

func (s *Server) emitTaskLLMTransition(t *Task, transition db.TaskLLMTransition, cause error) {
	if t == nil {
		return
	}
	previous := s.llmAuditProfile(transition.PreviousProfileID)
	var next *llmAuditProfile
	if transition.NextProfileID != nil {
		next = s.llmAuditProfile(*transition.NextProfileID)
	}
	mode := "automatic"
	kind := "llm_switch"
	summary := fmt.Sprintf("%s 额度不足", llmAuditProfileLabel(previous))
	if transition.NextProfileID != nil {
		summary += fmt.Sprintf("，后续调用切换到 %s", llmAuditProfileLabel(next))
	} else {
		mode = "exhausted"
		kind = "llm_failover"
		summary += "，配置链已耗尽"
	}
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: mode, Reason: cause.Error(), Previous: previous, Next: next,
	}})
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: kind, IsError: transition.ChainExhausted, Summary: summary, Detail: cause.Error(), Metadata: metadata})
	log.Printf("[llm-failover] task %s: %s", t.ID, summary)
}

// emitTaskLLMRotatedOut records that a rotating leader ran out of quota and left
// the rotation. The cursor did not move, so nothing switched — the remaining
// members keep taking turns.
func (s *Server) emitTaskLLMRotatedOut(t *Task, transition db.TaskLLMTransition, cause error) {
	if t == nil {
		return
	}
	previous := s.llmAuditProfile(transition.PreviousProfileID)
	summary := fmt.Sprintf("%s 额度不足，已移出轮转，其余配置继续轮流", llmAuditProfileLabel(previous))
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: "automatic", Reason: cause.Error(), Previous: previous,
	}})
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_switch", Summary: summary, Detail: cause.Error(), Metadata: metadata})
	log.Printf("[llm-failover] task %s: %s", t.ID, summary)
}

func (s *Server) llmAuditProfile(id int64) *llmAuditProfile {
	if id <= 0 || s.m == nil || s.m.pg == nil {
		return nil
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return &llmAuditProfile{ID: id, Name: fmt.Sprintf("配置 #%d", id)}
	}
	return &llmAuditProfile{ID: p.ID, Name: p.Name, Format: p.Format, Model: p.Model}
}

func llmAuditProfileLabel(profile *llmAuditProfile) string {
	if profile == nil {
		return "默认配置"
	}
	name := profile.Name
	if name == "" {
		name = fmt.Sprintf("配置 #%d", profile.ID)
	}
	detail := []string{}
	if profile.Format != "" {
		detail = append(detail, profile.Format)
	}
	if profile.Model != "" {
		detail = append(detail, profile.Model)
	}
	if len(detail) == 0 {
		return name
	}
	return fmt.Sprintf("%s（%s）", name, strings.Join(detail, " / "))
}

func sameOptionalID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (s *Server) emitManualTaskLLMSwitch(t *Task, previousID, nextID *int64) db.Activity {
	previous := (*llmAuditProfile)(nil)
	next := (*llmAuditProfile)(nil)
	if previousID != nil {
		previous = s.llmAuditProfile(*previousID)
	}
	if nextID != nil {
		next = s.llmAuditProfile(*nextID)
	}
	summary := fmt.Sprintf("用户手动将任务 LLM 从 %s 切换到 %s", llmAuditProfileLabel(previous), llmAuditProfileLabel(next))
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: "manual", Reason: "用户手动切换任务 LLM", Previous: previous, Next: next,
	}})
	return s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_switch", Summary: summary, Detail: summary, Metadata: metadata})
}

// skillTriggersFor 收集对 agentKey 可见的 skill 的声明式触发词（SKILL.md
// frontmatter `triggers:`，norma 解析）。加载失败静默返回 nil——点名注入是
// 增强能力，不能阻塞装配。
func (s *Server) skillTriggersFor(agentKey string) []agent.SkillTrigger {
	a, err := s.m.pg.GetAgentByKey(agentKey)
	if err != nil || a == nil {
		return nil
	}
	names, _ := s.m.pg.AgentSkillNames(a.ID)
	if len(names) == 0 {
		return nil
	}
	nameSet := make(map[string]bool, len(names))
	for _, n := range names {
		nameSet[n] = true
	}
	all, err := skill.LoadDir(s.skillDir)
	if err != nil || all == nil {
		return nil
	}
	var out []agent.SkillTrigger
	for _, sk := range all.List() {
		if sk.Dir == "" || !nameSet[filepath.Base(sk.Dir)] || len(sk.Triggers) == 0 {
			continue
		}
		// skill 名本身并入触发词：planner 在意图 summary 里写 skill 名即命中
		// 点名（planner→worker 的 skill 传递链闭环）。
		kws := append([]string{sk.Name}, sk.Triggers...)
		out = append(out, agent.SkillTrigger{Skill: sk.Name, Keywords: kws})
	}
	return out
}
