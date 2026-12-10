package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/sandbox"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/llm"
)

const (
	maxConversationRequestBytes  = 64 << 10
	maxConversationAgentKeyRunes = 120
	maxConversationTitleRunes    = 200
)

func decodeConversationRequest(w http.ResponseWriter, r *http.Request, value any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxConversationRequestBytes)
	if err := decode(r, value); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return false
	}
	return true
}

// ---------- conversations (chat page) ----------
//
// A conversation is a ChatGPT-style thread bound to an agent key, independent of
// the pentest task graph. Turns run on ChatAgent; steps persist to
// conversation_activities and the browser POLLS ?since=cursor for live updates
// (no per-conversation SSE broadcaster needed).

type conversationListItem struct {
	*db.Conversation
	Running bool `json:"running"`
}

func (s *Server) pgListConversations(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cs, err := pg.ListConversations()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.fillConversationSandboxes(cs)
	items := make([]conversationListItem, 0, len(cs))
	s.chatMu.Lock()
	for _, c := range cs {
		items = append(items, conversationListItem{Conversation: c, Running: s.chatBusy[s.convBusyKey(c.ID)]})
	}
	s.chatMu.Unlock()
	writeJSON(w, 200, map[string]any{"conversations": items})
}

func (s *Server) pgCreateConversation(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		AgentKey     string `json:"agent_key"`
		Title        string `json:"title"`
		LLMProfileID *int64 `json:"llm_profile_id"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	req.AgentKey = strings.TrimSpace(req.AgentKey)
	if req.AgentKey == "" {
		writeErr(w, 400, "agent_key 不能为空")
		return
	}
	if utf8.RuneCountInString(req.AgentKey) > maxConversationAgentKeyRunes {
		writeErr(w, 400, fmt.Sprintf("agent_key 最多 %d 个字符", maxConversationAgentKeyRunes))
		return
	}
	a, err := pg.GetAgentByKey(req.AgentKey)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil {
		writeErr(w, 404, "agent 不存在")
		return
	}
	if req.LLMProfileID != nil {
		if p, err := pg.ProfileByID(*req.LLMProfileID); err == nil && p != nil && p.Format == "jev" {
			writeErr(w, 400, db.ErrJevProfileJudgeOnly.Error())
			return
		}
		if _, ok := s.loadProfileConfig(*req.LLMProfileID); !ok {
			writeErr(w, 400, "指定的 LLM 配置不存在或未设置 API Key")
			return
		}
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = "新对话"
	}
	if utf8.RuneCountInString(title) > maxConversationTitleRunes {
		writeErr(w, 400, fmt.Sprintf("标题最多 %d 个字符", maxConversationTitleRunes))
		return
	}
	c, err := pg.CreateConversation(req.AgentKey, title, req.LLMProfileID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.fillConversationSandbox(c)
	writeJSON(w, 200, c)
}

func (s *Server) pgUpdateConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	var req struct {
		LLMProfileID *int64 `json:"llm_profile_id"` // null clears the override
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	if req.LLMProfileID != nil {
		if p, err := pg.ProfileByID(*req.LLMProfileID); err == nil && p != nil && p.Format == "jev" {
			writeErr(w, 400, db.ErrJevProfileJudgeOnly.Error())
			return
		}
		if _, ok := s.loadProfileConfig(*req.LLMProfileID); !ok {
			writeErr(w, 400, "指定的 LLM 配置不存在或未设置 API Key")
			return
		}
	}
	if err := pg.UpdateConversationProfile(c.ID, req.LLMProfileID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// convByID resolves the {id} path value to a conversation (404 if absent).
func (s *Server) convByID(w http.ResponseWriter, r *http.Request) (*db.DB, *db.Conversation, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, nil, false
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad conversation id")
		return nil, nil, false
	}
	c, err := pg.GetConversation(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil, nil, false
	}
	if c == nil {
		writeErr(w, 404, "conversation not found")
		return nil, nil, false
	}
	return pg, c, true
}

func (s *Server) pgRenameConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	var req struct {
		Title  *string `json:"title"`
		Pinned *bool   `json:"pinned"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	if req.Title == nil && req.Pinned == nil {
		writeErr(w, 400, "至少需要提供 title 或 pinned")
		return
	}
	if req.Title != nil {
		title := strings.TrimSpace(*req.Title)
		if title == "" {
			writeErr(w, 400, "标题不能为空")
			return
		}
		if utf8.RuneCountInString(title) > maxConversationTitleRunes {
			writeErr(w, 400, fmt.Sprintf("标题最多 %d 个字符", maxConversationTitleRunes))
			return
		}
		req.Title = &title
	}
	updated, err := pg.UpdateConversation(c.ID, db.ConversationPatch{Title: req.Title, Pinned: req.Pinned})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if updated == nil {
		writeErr(w, 404, "conversation not found")
		return
	}
	s.fillConversationSandbox(updated)
	writeJSON(w, 200, updated)
}

func (s *Server) pgDeleteConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	s.cancelConversation(c.ID)
	s.cancelSideWhere(func(p sidequestion.Parent) bool { return p.ConversationID == c.ID })
	if err := pg.DeleteConversation(c.ID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.forgetBoundRun(c.ID)
	if mgr := sandbox.Default(); mgr != nil && mgr.Enabled() {
		go func(sessionID string) {
			rctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			_ = mgr.Remove(rctx, sandbox.Target{Scope: sandbox.ScopeSession, OwnerID: sessionID})
		}(s.convBusyKey(c.ID))
	}
	writeJSON(w, 200, map[string]any{"deleted": c.ID})
}

const maxConversationDeleteBatch = 100

type conversationDeleteItem struct {
	ID    int64  `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func (s *Server) cancelConversation(id int64) {
	busyKey := s.convBusyKey(id)
	s.chatMu.Lock()
	cancel := s.chatCancel[busyKey]
	s.chatMu.Unlock()
	if cancel != nil {
		cancel(agent.AbortChatStoppedByUser)
	}
}

// pgDeleteConversationsBatch deletes up to 100 selected conversations in one
// database statement. Missing ids are reported per item so a stale list does not
// hide what was actually removed.
func (s *Server) pgDeleteConversationsBatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var request struct {
		IDs []int64 `json:"ids"`
	}
	if !decodeConversationRequest(w, r, &request) {
		return
	}
	ids := make([]int64, 0, len(request.IDs))
	seen := make(map[int64]struct{}, len(request.IDs))
	for _, id := range request.IDs {
		if id <= 0 {
			writeErr(w, http.StatusBadRequest, "对话 id 无效")
			return
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	if len(ids) == 0 || len(ids) > maxConversationDeleteBatch {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("ids 数量必须为 1-%d", maxConversationDeleteBatch))
		return
	}
	for _, id := range ids {
		s.cancelConversation(id)
		s.cancelSideWhere(func(p sidequestion.Parent) bool { return p.ConversationID == id })
	}
	deleted, err := pg.DeleteConversations(ids)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, id := range deleted {
		s.forgetBoundRun(id)
	}
	if mgr := sandbox.Default(); mgr != nil && mgr.Enabled() && len(deleted) > 0 {
		deletedCopy := append([]int64(nil), deleted...)
		go func() {
			rctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			for _, id := range deletedCopy {
				_ = mgr.Remove(rctx, sandbox.Target{Scope: sandbox.ScopeSession, OwnerID: s.convBusyKey(id)})
			}
		}()
	}
	deletedSet := make(map[int64]struct{}, len(deleted))
	for _, id := range deleted {
		deletedSet[id] = struct{}{}
	}
	items := make([]conversationDeleteItem, 0, len(ids))
	for _, id := range ids {
		_, ok := deletedSet[id]
		item := conversationDeleteItem{ID: id, OK: ok}
		if !ok {
			item.Error = "conversation not found"
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) convBusyKey(id int64) string { return "conv-" + strconv.FormatInt(id, 10) }

// pgConversationMessages returns steps after ?since=cursor plus whether a turn is
// still running (so the client knows to keep polling). Same item shape as the task
// activity stream, so the frontend transcript renderer is reused verbatim.
func (s *Server) pgConversationMessages(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit := atoiDefault(q.Get("limit"), 200)
	s.chatMu.Lock()
	running := s.chatBusy[s.convBusyKey(c.ID)]
	s.chatMu.Unlock()

	// Incremental tail: ?since=N returns steps after id N (ASC) — used by the live
	// poll and the post-send fetch. A generous cap so a burst is never dropped.
	if sv := q.Get("since"); sv != "" {
		since, _ := strconv.ParseInt(sv, 10, 64)
		items, cursor, err := pg.ConvActivityList(c.ID, since, max(limit, 1000))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"items": activityDTOs(items), "cursor": cursor, "running": running, "hasMore": false})
		return
	}

	// History page (reverse pagination): no ?since → the latest page; ?before=N →
	// the page of older steps ending before id N. hasMore lets the client stop
	// loading earlier history once the top of the thread is reached.
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	items, hasMore, err := pg.ConvActivityPage(c.ID, before, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cursor := before
	if n := len(items); n > 0 {
		cursor = items[n-1].ID
	}
	writeJSON(w, 200, map[string]any{"items": activityDTOs(items), "cursor": cursor, "running": running, "hasMore": hasMore})
}

// pgConversationMsgDetail lazily returns one step's full detail blob.
func (s *Server) pgConversationMsgDetail(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	seq, ok := pathInt(r, "seq")
	if !ok {
		writeErr(w, 400, "bad seq")
		return
	}
	detail, err := pg.ConvActivityDetail(c.ID, seq)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"detail": detail})
}

// pgStopConversation aborts the in-flight run for one conversation (manual stop —
// the run/stop button in the chat UI). It cancels only THIS session's agent run;
// the P3 trigger queue is untouched, so the agent's next queued fire still starts.
func (s *Server) pgStopConversation(w http.ResponseWriter, r *http.Request) {
	_, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	busyKey := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	cancel := s.chatCancel[busyKey]
	s.chatMu.Unlock()
	if cancel == nil {
		writeJSON(w, 200, map[string]any{"status": "idle"}) // nothing running
		return
	}
	cancel(agent.AbortChatStoppedByUser)
	writeJSON(w, 200, map[string]any{"status": "stopping"})
}

// pgSendConversationMessage persists the human turn, then runs the agent in the
// background (steps stream to conversation_activities, polled by the client). One
// in-flight turn per conversation.
func (s *Server) pgSendConversationMessage(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	var req struct {
		Message     string           `json:"message"`
		Attachments []chatAttachment `json:"attachments,omitempty"` // 方式1 上传的文件(路径相对会话工作目录)
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" && len(req.Attachments) == 0 {
		writeErr(w, 400, "消息不能为空")
		return
	}
	agentMessage, ok := s.prepareChatMentionMessage(w, msg)
	if !ok {
		return
	}
	// Same resolution as the background runner: honour the agent binding / this
	// conversation's chosen profile before falling back to the global config, so a
	// conversation that picked a valid LLM is not rejected just because no global
	// config is active.
	if s.resolveChatAgent(c) == nil {
		writeErr(w, 503, s.chatUnavailableReason())
		return
	}

	busyKey := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	if s.chatBusy[busyKey] {
		s.chatMu.Unlock()
		writeErr(w, 409, "该会话正在处理上一条消息，请稍候")
		return
	}
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()

	// persist + float the human turn; auto-title the thread from the first message.
	// Worker is the agent key (not "user") so the transcript stays a single lane
	// (no worker chips) — the kind='user' already right-aligns it as a human bubble.
	// With attachments, Detail carries {text, attachments} JSON so the transcript
	// renders attachment cards; without, Detail is the full text (Summary is truncated,
	// so the transcript lazy-loads Detail to show the message untruncated).
	ua := userActivityWithAttachments(c.AgentKey, msg, req.Attachments)
	ua.Summary = firstLine(msg, 200)
	if ua.Detail == "" {
		ua.Detail = msg
	}
	if _, err := pg.AppendConvActivity(c.ID, ua); err != nil {
		log.Printf("[conv %d] append user msg failed: %v", c.ID, err)
	}
	if c.Title == "" || c.Title == "新对话" {
		title := firstLine(msg, 40)
		if title == "" {
			title = "附件消息"
		}
		_ = pg.RenameConversation(c.ID, title)
		if s.m.pg.GetBool(db.SettingChatAutoTitle, false) {
			conversationID := c.ID
			agentKey := c.AgentKey
			pinnedProfile := c.LLMProfileID
			promptContent := msg
			if len(req.Attachments) > 0 {
				var names []string
				for _, attachment := range req.Attachments {
					if name := strings.TrimSpace(attachment.Name); name != "" {
						names = append(names, name)
					}
				}
				if len(names) > 0 {
					if promptContent != "" {
						promptContent += "\n"
					}
					promptContent += "附件：" + strings.Join(names, "、")
				}
			}
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				profileID := s.effectiveProfileForAgent(agentKey, pinnedProfile)
				var prov llm.Provider
				providerOK := false
				if profileID != nil {
					prov, _, providerOK = s.providerForProfile(*profileID)
				}
				if !providerOK {
					if active, activeErr := s.m.pg.ActiveProfile(); activeErr == nil && active != nil {
						profileID = &active.ID
						prov, _, providerOK = s.providerForProfile(active.ID)
					} else if activeErr != nil {
						log.Printf("[auto-title] conversation %d active profile lookup failed: %v", conversationID, activeErr)
					}
				}
				if profileID == nil || !providerOK || prov == nil {
					log.Printf("[auto-title] conversation %d: no effective profile", conversationID)
					return
				}
				generated, err := agent.GenerateAutoTitle(ctx, prov, promptContent)
				if err != nil {
					log.Printf("[auto-title] conversation %d: %v", conversationID, err)
					return
				}
				if !autoTitleIsUsable(generated) {
					log.Printf("[auto-title] conversation %d: generated title is empty or placeholder", conversationID)
					return
				}
				if err := s.m.pg.RenameConversationIfTitle(conversationID, generated, title); err != nil {
					log.Printf("[auto-title] conversation %d rename failed: %v", conversationID, err)
				}
			}()
		}
	}
	_ = pg.TouchConversation(c.ID)

	// Append the uploaded files' paths so the ChatAgent opens them with its
	// Read/Bash tools. In Docker sandbox mode the session directory is mounted
	// at /workspace, so emit container paths (/workspace/uploads/...).
	baseDir := filepath.Join(s.m.dir, "sessions", busyKey)
	if mgr := sandbox.Default(); mgr != nil && mgr.Enabled() {
		baseDir = sandbox.ContainerWorkDir
	}
	s.runConversation(c, composeAgentMessage(agentMessage, req.Attachments, baseDir), busyKey, 0, msg)
	writeJSON(w, 202, map[string]any{"status": "accepted"})
}

// autoTitleMayReplace protects a user's later rename while allowing the
// asynchronous title completion to replace the initial placeholder/preview.
func autoTitleMayReplace(current, initial string) bool {
	return current == "" || current == "新对话" || current == initial
}

func autoTitleIsUsable(generated string) bool {
	return generated != "" && generated != "新对话"
}

// runConversation runs ONE agent turn on a conversation in a background goroutine
// (each conversation is independent → parallel). Steps stream to
// conversation_activities. Shared by the chat HTTP handler and the P3 scheduler.
// busyKey clears when the run ends (best-effort in-flight marker).
//
// taskID > 0 表示这个会话挂在一个任务上（触发式运行、复测、拓扑梳理）：起跑前必须装上
// 该任务的档位 Runtime（见 runConversationTurn）。这个任务只在首轮的入参里，所以记下来
// （进程内登记表 + 会话行）供之后的追问轮用（见 conversationBoundTasks）。taskID == 0 是不挂任务的独立会话，
// 没有档位、按通用行为跑——这是已知边界（设计未要求给独立会话套档位），不是遗漏。
func (s *Server) runConversation(c *db.Conversation, msg, busyKey string, taskID int64, userMessage ...string) {
	ctx, cancel := s.conversationRunContext(c.ID, busyKey)
	// Only the human-message handler supplies this field, before adding the
	// attachment manifest. Scheduler/retest prompts must not be labelled as users.
	if len(userMessage) == 1 {
		ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: userMessage[0]})
	}
	s.rememberRunTasks(c.ID, taskID, nil)
	go s.runConversationTurn(ctx, cancel, c, msg, busyKey, taskID)
}

// conversationProfileError 把「挂了任务的会话因档位读不到而未启动」落成会话里的一条
// 可读错误活动（会话页能看到原因），并顺手把排队/运行中的复测、整理记录封成 failed，
// 免得它们永远停在 queued/running。
func (s *Server) conversationProfileError(c *db.Conversation, summary string) {
	if c == nil {
		return
	}
	if _, err := s.m.pg.AppendConvActivity(c.ID, db.Activity{Worker: c.AgentKey, Kind: "text",
		IsError: true, Summary: "（" + summary + "）", Detail: summary}); err != nil {
		log.Printf("[conv %d] 写入档位拒绝活动失败: %v", c.ID, err)
	}
	if c.AgentKey == db.FindingRetestAgentKey {
		if err := s.m.pg.FailPendingRetestForConversation(c.ID, summary); err != nil {
			log.Printf("[conv %d] 封存复测记录失败: %v", c.ID, err)
		}
	}
	_, _ = s.m.pg.Exec(`UPDATE finding_case_review_runs SET state='failed',error=$2 WHERE conversation_id=$1 AND state IN ('queued','running')`, c.ID, summary)
	_ = s.m.pg.TouchConversation(c.ID)
}

// runConversationSync runs ONE agent turn on a conversation and BLOCKS until the
// run ends (clearing busyKey). runConversation wraps it in a goroutine for the
// fire-and-forget chat path; the P3 trigger queue calls it directly so it can wait
// for completion before starting the next queued fire for the same agent.
func (s *Server) runConversationSync(c *db.Conversation, msg, busyKey string, run triggeredRun, presetTarget ...sandbox.Target) {
	ctx, cancel := s.conversationSyncContext(c.ID, busyKey, run, presetTarget)
	s.runConversationTurn(ctx, cancel, c, msg, busyKey, run.taskID)
}

// conversationSyncContext builds the ctx of a synchronous conversation turn.
// A merged run is bound to several tasks at once, while its interception context
// is tagged with only the first; the full list travels beside it. Every
// task-bound run is kept for the follow-up turns of that conversation.
func (s *Server) conversationSyncContext(conversationID int64, busyKey string, run triggeredRun, presetTarget []sandbox.Target) (context.Context, context.CancelCauseFunc) {
	ctx, cancel := s.conversationRunContext(conversationID, busyKey)
	if len(presetTarget) > 0 && presetTarget[0].Valid() {
		ctx = sandbox.WithTarget(ctx, presetTarget[0])
	}
	s.rememberRunTasks(conversationID, run.taskID, run.taskIDs)
	if len(run.taskIDs) > 1 {
		ctx = withBoundTasks(ctx, run.taskIDs)
	}
	return ctx, cancel
}

// Register cancellation before returning 202, so an immediate stop/delete cannot
// miss a background goroutine which has not started yet.
func (s *Server) conversationRunContext(id int64, busyKey string) (context.Context, context.CancelCauseFunc) {
	// Per-run cancellable context so a manual stop (pgStopConversation) can abort
	// just this session. Registered under chatMu so the stop handler can find it.
	ctx, cancel := context.WithCancelCause(intercept.WithConvID(s.ctx, id))
	s.chatMu.Lock()
	s.chatCancel[busyKey] = cancel
	s.chatMu.Unlock()
	return ctx, cancel
}

// conversationTurnContext 准备一轮会话的 ctx。
//
// 为什么非装不可：agent/chat.go 的四处按档判定（AugmentTools / FilterSkills /
// sessionNetToolsFor 的 WebFetch、web_search、deepseek_*）全读 ctx 上的 Runtime，
// pr==nil 时一律放行——红队档的禁用技能与 MCP 会在会话里照常可见、照常 spawn。
// 装好 Runtime 之后再把任务号放进去：chatGuard 的范围闸门与档位路径闸门都按 ctx 上的
// 任务号判，不带任务号的话执行期这两道闸门对任务级会话等于不存在。
//
// 不挂任务的会话（taskID == 0）不装档位、闸门也不判，但流量可见范围仍按这个会话绑定的
// 任务定（进程内记住的任务集合、会话行上存下的任务集合、存下的任务沙箱绑定、或它记下的报告 / 复测 / 整理运行所属的任务）。
// 任务行已不存在（sql.ErrNoRows）时档位同样退回「无档位会话」，而不是把合法的历史会话
// 永久拒掉——流量范围仍限在那个任务上（已在任务集合里的原样保留，不在的并进去）。其余错误
// 原样返回，由调用方拒绝这一轮。
//
// 这一轮的模型用量归哪个任务（withUsageTask）与它能改哪些任务下的发现（withOwnershipTasks）也在这里定：
// llm_usage 的任务号取自 ctx，会话的 session id 里没有它，不挂的话任务绑定的会话（复测、报告、整理）的调用在用量账本里
// 归不到任何任务（任务 #30：168 次）；归属校验只按「挂着起跑的任务」收窄，反查到的任务是关联、不是起跑时的绑定。
func (s *Server) conversationTurnContext(ctx context.Context, c *db.Conversation, taskID int64) (context.Context, error) {
	if taskID <= 0 {
		// 人工追问轮没有触发时的任务号。这个会话若绑在任务上（进程内记住的任务集合、
		// 会话行上存下的任务集合、存下的任务沙箱绑定、或它记下的报告 / 复测 / 整理运行所属的任务），流量可见范围仍是那些任务；
		// 读不出来就拒读流量，不当成纯会话放行。
		tasks, err := s.conversationBoundTasks(c)
		switch {
		case err != nil:
			log.Printf("[conv %d] 读取会话绑定的任务失败，本轮拒读流量: %v", c.ID, err)
			ctx = withTrafficRefusal(ctx, "会话的任务归属读取失败，已拒绝读取流量")
		case len(tasks) > 0:
			ctx = withBoundTasks(ctx, tasks)
			ctx = withUsageTask(ctx, usageTask(0, tasks)) // 绑了几个任务时记在编号最小的那个上：一次调用只能归一个任务
		}
		return withOwnershipTasks(ctx, s.conversationStartedTasks(c)), nil
	}
	id := strconv.FormatInt(taskID, 10)
	t, ok := s.m.Task(id)
	if !ok || t == nil {
		// 任务已不在内存（归档/删除后残留的会话，例如历史漏洞复测）：仍然按 DB 快照
		// 判档——profileRuntimeForStart 只用 t.ID。行本身也消失时没有档位可执行。
		t = &Task{ID: id}
	}
	profileCtx, err := profileRuntimeForStart(ctx, s.profileDB(), t)
	if errors.Is(err, sql.ErrNoRows) {
		log.Printf("[conv %d] 任务 #%d 已不存在，本轮按无档位会话运行", c.ID, taskID)
		// 档位退回无档位会话，但这一轮仍是为这个任务触发的：流量范围照旧限在它上；
		// 已在任务集合里（合并运行）就原样保留，不在就并进去，不让首个任务把其余的遮掉。
		bound := withBoundTask(ctx, taskID)
		return withUsageTask(withOwnershipTasks(bound, boundTasksFrom(bound)), usageTask(taskID, boundTasksFrom(bound))), nil
	}
	if err != nil {
		return nil, err
	}
	// emit 传 nil：会话的审批卡片走 convID 那一支（HandleAsk 里 convID != 0 优先），不往任务
	// 的探索流里再写一份。任务号与 agent 名会落到审批与裁决记录上，留痕能对上任务。
	boundTasks := boundTasksFrom(profileCtx)
	turnCtx := intercept.WithTaskContext(withOwnershipTasks(profileCtx, append(slices.Clone(boundTasks), taskID)), id, c.AgentKey, nil)
	return withUsageTask(turnCtx, usageTask(taskID, boundTasks)), nil
}

// withUsageTask 把这一轮的模型用量记到任务上（llm_usage.task_id 读 ctx 上的任务号）。taskID 不是正数时原样返回。
func withUsageTask(ctx context.Context, taskID int64) context.Context {
	if taskID <= 0 {
		return ctx
	}
	return llmrec.WithTaskID(ctx, strconv.FormatInt(taskID, 10))
}

// usageTask picks the one task a run bound to several tasks accounts its model
// usage to: the smallest task id among them, on the first turn and on follow-up
// turns alike (a merged queue lists its tasks in queue order, the registry keeps
// them sorted).
func usageTask(taskID int64, bound []int64) int64 {
	tasks := positiveTasks(append(slices.Clone(bound), taskID))
	if len(tasks) == 0 {
		return 0
	}
	return slices.Min(tasks)
}

func (s *Server) runConversationTurn(ctx context.Context, cancel context.CancelCauseFunc, c *db.Conversation, msg, busyKey string, taskID int64) {
	defer func() {
		cancel(agent.AbortChatTurnFinished)
		s.chatMu.Lock()
		delete(s.chatBusy, busyKey)
		delete(s.chatCancel, busyKey)
		s.chatMu.Unlock()
	}()
	// 会话链路唯一的档位入口：挂了任务的会话（taskID > 0）走与 Engine.Run 同一条严格判点，
	// 快照读不到就这一轮不启动、在会话里留可读错误；不挂任务的独立会话（taskID == 0）
	// 没有档位、按通用行为跑（已知边界）。ctx 里装了什么见 conversationTurnContext。
	turnCtx, err := s.conversationTurnContext(ctx, c, taskID)
	if err != nil {
		s.conversationProfileError(c, fmt.Sprintf("任务的档位快照读不到，本轮会话未启动（不按通用档运行）：%v", err))
		log.Printf("[conv %d] 任务 #%d 档位快照读不到，拒绝本轮会话: %v", c.ID, taskID, err)
		return
	}
	ctx = turnCtx
	// Only the first turn executes a historical retest. Follow-up conversation
	// turns may explain the sealed result; the result tool refuses to overwrite it.
	finishStatus, finishReason := "failed", "Agent 未能启动"
	if c.AgentKey == "reporter" {
		manualReview, err := s.isHistoricalFindingReview(c.ID)
		if err != nil {
			finishReason = err.Error()
			_, _ = s.m.pg.Exec(`UPDATE finding_case_review_runs SET state='failed',error=$2 WHERE conversation_id=$1`, c.ID, finishReason)
			return
		}
		if manualReview {
			ctx = agent.WithFindingCaseReview(ctx)
		}
		defer func() {
			state := "done"
			reason := ""
			if finishStatus != "completed" || ctx.Err() != nil {
				state = "failed"
				reason = finishReason
				if ctx.Err() != nil {
					reason = "整理已停止或服务关闭"
				}
			}
			if state == "done" && manualReview {
				if err := s.validateFindingReviewCompletion(c.ID); err != nil {
					state, reason = "failed", err.Error()
				}
			}
			_, _ = s.m.pg.Exec(`UPDATE finding_case_review_runs SET state=$2,error=$3 WHERE conversation_id=$1 AND state='running'`, c.ID, state, reason)
		}()
	}
	if c.AgentKey == db.FindingRetestAgentKey {
		// Read without the run cancellation so an immediate stop still seals pending.
		r, err := s.m.pg.FindingRetestForConversation(context.Background(), c.ID)
		if err != nil {
			// The sealing defer below needs r.ID, which we do not have here. Seal by
			// conversation instead, otherwise the row stays 'pending' forever.
			log.Printf("[conv %d] load retest: %v", c.ID, err)
			if err := s.m.pg.FailPendingRetestForConversation(c.ID, "复测状态读取失败，请重新发起"); err != nil {
				log.Printf("[conv %d] seal retest: %v", c.ID, err)
			}
			return
		}
		if r != nil && r.Status == "pending" {
			defer func() {
				if ctx.Err() != nil {
					finishStatus, finishReason = "stopped", "复测已停止或服务已关闭"
				}
				s.finishRetest(r.ID, finishStatus, finishReason)
			}()
			if ctx.Err() != nil {
				return
			}
			started, err := s.m.pg.StartFindingRetest(ctx, r.ID)
			if err != nil {
				finishReason = err.Error()
				return
			}
			if !started {
				return
			}
		}
	}
	if ctx.Err() != nil {
		return
	}
	// precedence: the conversation agent's own binding → this conversation's pin → global.
	ca := s.resolveChatAgent(c)
	if ca == nil {
		finishReason = s.chatUnavailableReason()
		return
	}
	pg := s.m.pg
	maxTurns := s.agentMaxTurns(c.AgentKey)
	maxDuration := time.Duration(s.agentRunSeconds(c.AgentKey)) * time.Second
	webSearch := false
	if a, err := pg.GetAgentByKey(c.AgentKey); err == nil && a != nil {
		webSearch = a.WebSearch
	}
	sessionID := s.convBusyKey(c.ID) // "conv-<id>" transcript session
	ctx = s.ensureConversationSandbox(ctx, c)
	emit := func(rec db.Activity) {
		if _, err := pg.AppendConvActivity(c.ID, rec); err != nil {
			log.Printf("[conv %d] append activity failed: %v", c.ID, err)
		}
	}
	// On a manual stop ctx is cancelled; Chat already emits a clean "已手动停止"
	// step, so skip the raw-error entry — only surface genuine failures.
	if _, err := ca.Chat(ctx, c.AgentKey, sessionID, msg, maxTurns, maxDuration, webSearch, emit); err != nil {
		finishReason = err.Error()
		if ctx.Err() == nil {
			_, _ = pg.AppendConvActivity(c.ID, db.Activity{Worker: c.AgentKey, Kind: "text", IsError: true,
				Summary: "（出错：" + err.Error() + "）", Detail: err.Error()})
		}
	} else {
		finishStatus, finishReason = "completed", ""
	}
	_ = pg.TouchConversation(c.ID)
}

// triggerBehavior is an agent's cached P3 trigger post-processing策略 (see the
// agents table trigger_* columns). Read once per fire in StartTriggeredRun so the
// pump never touches the DB while holding queueMu.
type triggerBehavior struct {
	runMode     string // serial | parallel
	mergeMode   string // by_task | all | none (serial 用;parallel 忽略,每条各自一个会话)
	maxParallel int    // parallel 用的每 agent 并发上限;<=0=不限
}

// readTriggerBehavior loads an agent's策略, falling back to safe defaults
// (serial / all / 5) on any error or unknown enum value.
func (s *Server) readTriggerBehavior(agentKey string) triggerBehavior {
	b := triggerBehavior{runMode: "serial", mergeMode: "all", maxParallel: 5}
	if s.m.pg == nil {
		return b
	}
	a, err := s.m.pg.GetAgentByKey(agentKey)
	if err != nil || a == nil {
		return b
	}
	if a.TriggerRunMode == "parallel" {
		b.runMode = "parallel"
	}
	switch a.TriggerMergeMode {
	case "by_task", "all", "none":
		b.mergeMode = a.TriggerMergeMode
	}
	b.maxParallel = a.TriggerMaxParallel
	return b
}

// StartTriggeredRun enqueues a P3 trigger fire for agentKey and pumps the queue. The
// agent's策略 decides concurrency + merge: serial → run one at a time (optionally
// merging by task / all / none); parallel → run each fire in its own concurrent
// conversation up to trigger_max_parallel. Distinct agents always run concurrently.
// Returns whether the fire was actually queued: a rejected enqueue (shutdown, no
// LLM) means the scheduler must NOT advance its watermark past the event — the
// next tick re-scans it instead of silently dropping it (#6).
func (s *Server) StartTriggeredRun(agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string) bool {
	return s.startTriggeredRun(agentKey, title, message, taskID, mergeable, taskDesc, taskGoal, 0)
}

func (s *Server) StartTriggeredRunWithConversation(agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string, conversationID int64) {
	s.startTriggeredRun(agentKey, title, message, taskID, mergeable, taskDesc, taskGoal, conversationID)
}

func (s *Server) startTriggeredRun(agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string, conversationID int64) bool {
	// 模式声明了「不自动派生会话」的任务（CTF 竞赛）：触发器照常命中，只是这里不入队——这类会话只会
	// 占席位。要返回 true：调度器把它当成送过，水位照常前移；返回 false 会让每个 tick 重扫同一条事件。
	// 闸门不放在 startTriggeredRunItem 里：人工补写报告也从那里入队，那是人点的，不受模式限制。
	if !s.taskDerivesConversations(taskID) {
		log.Printf("[trigger] %s 触发不入队：任务 %d 所用作战模式不自动派生会话", agentKey, taskID)
		return true
	}
	return s.startTriggeredRunItem(triggeredRun{
		conversationID: conversationID, agentKey: agentKey, title: title, message: message,
		taskID: taskID, taskDesc: taskDesc, taskGoal: taskGoal, mergeable: mergeable,
	})
}

// startTriggeredRunItem 是入队的本体：带完整 triggeredRun 的入口，人工补写报告用它挂上
// 跑完后的回调（onDone）。
func (s *Server) startTriggeredRunItem(item triggeredRun) bool {
	if s.m.pg == nil {
		return false
	}
	agentKey, message, taskID, conversationID := item.agentKey, item.message, item.taskID, item.conversationID
	// Shutdown gate: once the server ctx is done the in-memory queue is being
	// torn down — reject new fires so their source watermarks stay behind and
	// the next boot re-scans the events instead of losing them.
	if s.ctx.Err() != nil {
		log.Printf("[trigger] %s 会话触发被关停拒绝（事件留待下个进程重扫）", agentKey)
		return false
	}
	// 与 finding_report/finding_retests 的可用性判定同口径：支持全局激活、
	// Agent 绑定与任务链三种配置；旧 chatAgentRef 闸会在仅按绑定/任务链
	// 配置的部署下把已排队的触发会话静默丢弃。
	var tid *int64
	if taskID > 0 {
		tid = &taskID
	}
	if s.resolveChatAgentForTask(&db.Conversation{AgentKey: agentKey}, tid) == nil {
		log.Printf("[trigger] %s 会话 #%d 丢弃：无可用 LLM（全局/绑定/任务链均未配置）", agentKey, conversationID)
		return false
	}
	// A trigger body can outlive a prompt/trigger migration when it was queued
	// before a restart. Never let the retired structured-reproduction contract
	// enter a new reporter conversation; keep the tool event context after the
	// marker so the report still has the original finding payload.
	if agentKey == "reporter" && strings.Contains(message, "update_finding_reproduction") {
		item.message = normalizeReporterTriggerMessage(message)
	}
	cfg := s.readTriggerBehavior(agentKey) // DB read BEFORE the lock (never under queueMu)
	s.queueMu.Lock()
	s.triggerCfg[agentKey] = cfg
	s.triggerQ[agentKey] = append(s.triggerQ[agentKey], item)
	s.pumpLocked(agentKey)
	s.queueMu.Unlock()
	return true
}

func normalizeReporterTriggerMessage(message string) string {
	const marker = "【本次由工具调用触发】"
	if i := strings.Index(message, marker); i >= 0 {
		return reporterToolCallMessage + message[i:]
	}
	return reporterToolCallMessage
}

// pumpLocked launches queued fires for one agent up to its concurrency limit, then
// returns. Serial → limit 1; parallel → limit = maxParallel (<=0 → unlimited). Each
// launched run re-pumps on completion (runAndPump) to fill the freed slot. Caller
// holds queueMu.
func (s *Server) pumpLocked(agentKey string) {
	if s.ctx.Err() != nil {
		return
	}
	cfg := s.triggerCfg[agentKey]
	limit := 1
	if cfg.runMode == "parallel" {
		if cfg.maxParallel <= 0 {
			limit = math.MaxInt
		} else {
			limit = cfg.maxParallel
		}
	}
	for s.triggerActive[agentKey] < limit && len(s.triggerQ[agentKey]) > 0 {
		item := s.nextTriggerRun(agentKey, cfg)
		s.triggerActive[agentKey]++
		go s.runAndPump(agentKey, item)
	}
}

// runAndPump runs one fire to completion, then decrements the active counter and
// re-pumps to fill the freed slot (cleaning up the agent's maps when fully idle).
func (s *Server) runAndPump(agentKey string, item triggeredRun) {
	s.runTriggeredRun(item)
	// 跑完先通知登记方（补写报告靠它结束任务），再腾出并发位：排在后面的同一个漏洞
	// 要等这里的回调写完，才读得到「上一次已结束」。
	if item.onDone != nil {
		item.onDone()
	}
	s.queueMu.Lock()
	s.triggerActive[agentKey]--
	if s.triggerActive[agentKey] <= 0 && len(s.triggerQ[agentKey]) == 0 {
		delete(s.triggerActive, agentKey)
		delete(s.triggerQ, agentKey)
		delete(s.triggerCfg, agentKey)
	} else {
		s.pumpLocked(agentKey)
	}
	s.queueMu.Unlock()
}

// nextTriggerRun pops the next run from the agent's queue per the merge mode:
//
//	parallel / none → one head item, no merge
//	by_task         → head + all queued same-task mergeable fires merged into one
//	all             → the ENTIRE queue merged into one run (regardless of task/type)
//
// Caller holds queueMu.
func (s *Server) nextTriggerRun(agentKey string, cfg triggerBehavior) triggeredRun {
	q := s.triggerQ[agentKey]
	if q[0].conversationID > 0 || cfg.runMode == "parallel" || cfg.mergeMode == "none" {
		s.triggerQ[agentKey] = q[1:]
		return q[0]
	}
	hasManual := false
	for _, item := range q {
		if item.conversationID > 0 {
			hasManual = true
		}
	}
	if cfg.mergeMode == "all" && !hasManual {
		s.triggerQ[agentKey] = q[:0:0]
		return mergeAllRuns(q)
	}
	// by_task: head + same-task mergeable fires.
	head := q[0]
	if !head.mergeable || head.taskID == 0 {
		s.triggerQ[agentKey] = q[1:]
		return head
	}
	group := []triggeredRun{head}
	rest := q[:0:0] // keep non-matching items in order
	for _, it := range q[1:] {
		if it.conversationID == 0 && it.mergeable && it.taskID == head.taskID {
			group = append(group, it)
		} else {
			rest = append(rest, it)
		}
	}
	s.triggerQ[agentKey] = rest
	return mergeTriggeredRuns(group)
}

// taskContextHeader renders a task's description/goal once. Same-task fires share
// this block, so the scheduler no longer repeats it per event (a long task goal
// times N fires was the dominant bloat). Returns "" for interval/none triggers
// (taskID==0, no task context). desc/goal are truncated to keep even a single copy
// bounded.
func taskContextHeader(taskID int64, desc, goal string) string {
	if desc == "" && goal == "" {
		// No task context to show (interval/none fire, or a merged run that already
		// embedded its per-task headers and cleared these fields).
		return ""
	}
	if goal != "" {
		return fmt.Sprintf("【任务 #%d %s（目标：%s）】", taskID, trunc(desc, 200), trunc(goal, 500))
	}
	return fmt.Sprintf("【任务 #%d %s】", taskID, trunc(desc, 200))
}

// finalTriggerMessage renders the message actually sent to the agent for a single
// (non-merged) fire: the task-context header (written once) followed by the event
// body. Merged runs embed their per-task headers inline and clear taskDesc/taskGoal,
// so this returns their message unchanged.
func finalTriggerMessage(item triggeredRun) string {
	if h := taskContextHeader(item.taskID, item.taskDesc, item.taskGoal); h != "" {
		return h + "\n" + item.message
	}
	return item.message
}

// mergeTriggeredRuns folds several same-task event fires into one run: the shared
// task-context header written ONCE, then each fire's event body, so the agent handles
// the task's burst in a single conversation without repeating the (possibly long)
// task description/goal per event.
func mergeTriggeredRuns(items []triggeredRun) triggeredRun {
	if len(items) == 1 {
		return items[0]
	}
	first := items[0]
	var b strings.Builder
	fmt.Fprintf(&b, "【本会话合并了任务 #%d 的 %d 条触发事件，请一并处理】\n", first.taskID, len(items))
	if h := taskContextHeader(first.taskID, first.taskDesc, first.taskGoal); h != "" {
		fmt.Fprintf(&b, "%s\n", h) // same task → task context appears once
	}
	for i, it := range items {
		fmt.Fprintf(&b, "\n── 触发 %d ──\n%s\n", i+1, it.message)
	}
	return triggeredRun{
		agentKey:  first.agentKey,
		title:     fmt.Sprintf("合并触发 · task#%d · %d 条", first.taskID, len(items)),
		message:   b.String(),
		taskID:    first.taskID,
		mergeable: true,
		// taskDesc/taskGoal left empty: header already embedded above.
	}
}

// mergeAllRuns folds the ENTIRE queued burst into one run (merge_mode='all'),
// regardless of type. Events are grouped by task (tasks in first-appearance order,
// events in their original order within a task), so each task's context header — and
// its possibly long description/goal — is written exactly ONCE even when fires from
// different tasks interleave in the queue. Cross-task chronology is not preserved
// (event bodies carry no timestamps, so per-task grouping reads better for the agent).
func mergeAllRuns(items []triggeredRun) triggeredRun {
	if len(items) == 1 {
		return items[0]
	}
	first := items[0]
	order := []int64{}
	groups := map[int64][]triggeredRun{}
	for _, it := range items {
		if _, seen := groups[it.taskID]; !seen {
			order = append(order, it.taskID)
		}
		groups[it.taskID] = append(groups[it.taskID], it)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "【本会话合并了队列中的 %d 条触发事件（共 %d 个任务），请一并处理】\n", len(items), len(order))
	seq := 0
	for _, tid := range order {
		g := groups[tid]
		if h := taskContextHeader(tid, g[0].taskDesc, g[0].taskGoal); h != "" {
			fmt.Fprintf(&b, "\n%s\n", h) // same task → context appears once, even if interleaved
		}
		for _, it := range g {
			seq++
			fmt.Fprintf(&b, "\n── 触发 %d（task#%d）──\n%s\n", seq, tid, it.message)
		}
	}
	return triggeredRun{
		agentKey:  first.agentKey,
		title:     fmt.Sprintf("合并触发 · 全部 · %d 条", len(items)),
		message:   b.String(),
		taskID:    first.taskID,
		mergeable: true,
		multiTask: len(order) > 1,
		taskIDs:   order,
		// taskDesc/taskGoal left empty: per-task headers already embedded above.
	}
}

// runTriggeredRun creates the conversation for one queued fire, records the human
// turn, and runs it synchronously (blocks until the run ends). recover keeps a
// panic from killing the drain loop and wedging the agent's queue.
func (s *Server) runTriggeredRun(item triggeredRun) {
	defer func() {
		if r := recover(); r != nil {
			if item.conversationID > 0 {
				_, _ = s.m.pg.Exec(`UPDATE finding_case_review_runs SET state='failed',error=$2 WHERE conversation_id=$1`, item.conversationID, fmt.Sprint(r))
			}
			log.Printf("[trigger] run for %s panicked: %v", item.agentKey, r)
		}
	}()
	pg := s.m.pg
	var c *db.Conversation
	var err error
	if item.conversationID > 0 {
		c, err = pg.GetConversation(item.conversationID)
		_, _ = pg.Exec(`UPDATE finding_case_review_runs SET state='running' WHERE conversation_id=$1`, item.conversationID)
	} else {
		c, err = pg.CreateConversation(item.agentKey, firstLine(item.title, 60), nil)
	}
	if err != nil || c == nil {
		if item.conversationID > 0 {
			_, _ = pg.Exec(`UPDATE finding_case_review_runs SET state='failed',error='整理会话不可用' WHERE conversation_id=$1`, item.conversationID)
		}
		log.Printf("[trigger] create conversation for %s failed: %v", item.agentKey, err)
		return
	}
	msg := finalTriggerMessage(item) // prepend the task-context header for single (non-merged) fires
	if _, err := pg.AppendConvActivity(c.ID, db.Activity{Worker: item.agentKey, Kind: "user", Summary: firstLine(msg, 200), Detail: msg}); err != nil {
		log.Printf("[trigger] append msg failed: %v", err)
	}
	busyKey := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	target := sandboxTargetForTrigger(item.agentKey, item.taskID, item.multiTask, c.ID)
	if err := pg.SetConversationSandbox(c.ID, string(target.Scope), target.OwnerID); err != nil {
		log.Printf("[trigger] save sandbox binding for conv %d failed: %v", c.ID, err)
	} else {
		c.SandboxScope = string(target.Scope)
		c.SandboxOwnerID = target.OwnerID
	}
	if mgr := sandbox.Default(); mgr != nil && mgr.Enabled() && target.Valid() {
		s.runConversationSync(c, msg, busyKey, item, target)
		if target.Scope == sandbox.ScopeTask {
			if t, ok := s.m.Task(target.OwnerID); !ok || s.resolvedTaskStatus(t) != "running" {
				mgr.RequestIdleStop(target)
			}
		} else {
			// Triggered one-shot sessions (no bound task) do not need to sit idle for 20m.
			mgr.RequestIdleStop(target)
		}
		return
	}
	s.runConversationSync(c, msg, busyKey, item)
}

// firstLine returns a single-line, length-capped preview (shared with summaries).
func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len([]rune(s)) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}
