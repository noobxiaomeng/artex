package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/taskprofile"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) listActiveFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListActiveFindingRetests(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) listFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	items, err := pg.ListFindingRetests(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

// autoReviewFinding 在 finding 落库后自动发起一轮复核会话（fire-and-forget，
// 由 report_finding 成功路径回调，绝不能阻塞发现流程）。触发条件：
// settings:auto_finding_review 未显式关闭（默认开）且 severity>=medium——
// low 多为同模式批量发现，人工批量处置更经济。前置条件（retester agent 启用、
// 复测工具绑定、LLM 可用）不满足时静默跳过并留日志：复核是增强能力，
// 任何失败都只影响这一条复核本身。
func (s *Server) autoReviewFinding(findingID int64) {
	if findingID <= 0 {
		return
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[auto-review] finding %d 复核协程 panic: %v", findingID, r)
			}
		}()
		if s.ctx.Err() != nil {
			return
		}
		// 并发上限：auto-review 不走 triggerQ，批量上报时用信号量兜住
		// 瞬时会话数（排队等待，不丢弃；服务停机时退出）。
		if s.autoReviewSem == nil {
			s.autoReviewSem = make(chan struct{}, 3)
		}
		select {
		case s.autoReviewSem <- struct{}{}:
			defer func() { <-s.autoReviewSem }()
		case <-s.ctx.Done():
			return
		}
		if on, ok, _ := s.m.pg.GetSetting("auto_finding_review"); ok && on != "true" {
			return
		}
		f, err := s.m.pg.GetFinding(findingID)
		if err != nil || f == nil {
			return
		}
		switch f.Severity {
		case "high", "critical", "medium":
		default:
			return
		}
		// 模式声明了「不自动派生会话」的任务（CTF 竞赛）不起自动复核：复核会话占席位，而竞赛里
		// flag 判对就是结论。
		if f.TaskID != nil && !s.taskDerivesConversations(*f.TaskID) {
			log.Printf("[auto-review] finding %d 跳过：任务所用作战模式不自动派生会话", findingID)
			return
		}
		a, err := s.m.pg.GetAgentByKey(db.FindingRetestAgentKey)
		if err != nil || a == nil || !a.Enabled {
			log.Printf("[auto-review] finding %d 跳过：retester agent 未启用", findingID)
			return
		}
		for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
			t, err := s.m.pg.GetTool(key)
			if err != nil || t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
				log.Printf("[auto-review] finding %d 跳过：复测工具未启用/未绑定 (%s)", findingID, key)
				return
			}
		}
		if s.resolveChatAgentForTask(&db.Conversation{AgentKey: a.Key}, f.TaskID) == nil {
			log.Printf("[auto-review] finding %d 跳过：复核模型不可用", findingID)
			return
		}
		retest, conv, created, err := s.m.pg.CreateFindingRetest(context.Background(), findingID,
			"平台自动复核：验证证据可复现性与定级依据。先按复测工具合同保存技术状态 reproduced / fixed / inconclusive / not_reproduced；"+
				"原 PoC 前置条件齐备、可比对照充分但未观察到原漏洞行为时用 not_reproduced（未复现）；"+
				"缺少有效前置条件或证据不足时用 inconclusive，不能据此判 fixed。"+
				"提交、放弃或改级建议另写在 evidence 中，解释依据与缺口；建议不替代技术状态，也不自动代表 SRC 收录结论。")
		if err != nil || !created {
			return
		}
		log.Printf("[auto-review] finding %d 自动复核已启动 (conv %d)", findingID, conv.ID)
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		var autoReviewTaskID int64
		if f.TaskID != nil {
			autoReviewTaskID = *f.TaskID
		}
		s.runConversation(conv, retest.InitialMessage(), busyKey, autoReviewTaskID)
	}()
}

func (s *Server) startFindingRetest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		Notes string `json:"notes"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Notes) > 4000 {
		writeErr(w, 400, "复测补充说明最多 4000 个字符")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil || !a.Enabled {
		writeErr(w, 409, "漏洞复测 Agent 不存在或未启用，请在 Agent 管理中配置 retester")
		return
	}
	for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		t, err := pg.GetTool(key)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			writeErr(w, 409, "请为复测 Agent 启用并绑定工具："+key)
			return
		}
	}
	if s.resolveChatAgentForTask(&db.Conversation{AgentKey: a.Key}, f.TaskID) == nil {
		writeErr(w, 503, s.chatUnavailableReason())
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, 503, "服务正在停止")
		return
	}
	retest, conv, created, err := pg.CreateFindingRetest(r.Context(), id, req.Notes)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "finding not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if created {
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		var retestTaskID int64
		if f.TaskID != nil {
			retestTaskID = *f.TaskID
		}
		s.runConversation(conv, retest.InitialMessage(), busyKey, retestTaskID)
	}
	code := http.StatusOK
	if created {
		code = http.StatusAccepted
	}
	writeJSON(w, code, map[string]any{"retest": retest, "created": created})
}

// Both tools derive the finding from server-owned conversation context. Tool
// arguments cannot redirect a result into a different finding or conversation.
func (s *Server) findingRetestTools() []actool.CoreTool {
	return []actool.CoreTool{
		roTool("get_finding_retest_context", "读取当前复测会话关联的漏洞证据快照、复测状态、补充说明、当前任务约束，以及本地 PoC 库按本漏洞的 CVE / 产品 / 漏洞类预查出的条目（poc_candidates）。无参数，只能读取本会话。",
			objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
				r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("当前会话未关联复测记录，请从漏洞详情发起复测"), nil
				}
				var constraints []db.Constraint
				var profileErr error
				pocCtx := ctx
				f, err := s.m.pg.GetFinding(r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f != nil && f.TaskID != nil {
					if task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
						if constraints, err = task.Store.ListConstraints(); err != nil {
							return actool.Errorf(err.Error()), nil
						}
						// 预查本地 PoC 库按原任务的档位看类别（SRC 档看不到利用类）。
						var rt *taskprofile.Runtime
						if rt, profileErr = profileRuntimeForTask(s.m.pg, task); profileErr == nil {
							pocCtx = taskprofile.WithRuntime(ctx, rt)
						}
					}
				}
				candidates, lookup := s.retestPocLookup(pocCtx, f, profileErr)
				return jsonResult(map[string]any{
					"retest": r, "current_constraints": constraints,
					"poc_candidates": candidates, "poc_lookup": lookup, "next_step": retestPocNextStep(candidates),
				})
			}),
		wrTool("record_finding_retest_result", "为当前复测会话保存唯一结论；原漏洞证据与报告保持不变。会话成功结束且结论为 fixed 时，系统自动将漏洞状态改为已修复；结论为 not_reproduced（未复现）时处置状态不变、收录裁决转人工复核；其他结论保留原状态。必须提供本次实际检查的证据，无法确认时写明阻塞原因。",
			objSchema(map[string]any{
				"verdict":  map[string]any{"type": "string", "enum": []string{"reproduced", "fixed", "inconclusive", "not_reproduced"}},
				"summary":  strParam("本次复测结论摘要"),
				"evidence": strParam("Markdown：本次实际步骤、观察、对照、结论依据；无法确认则列出已检查内容和阻塞原因"),
			}, "verdict", "summary", "evidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Verdict  string `json:"verdict"`
					Summary  string `json:"summary"`
					Evidence string `json:"evidence"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := s.m.pg.RecordFindingRetestResult(ctx, intercept.ConvIDFromContext(ctx), a.Verdict, a.Summary, a.Evidence); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"saved": true, "verdict": a.Verdict})
			}),
	}
}

// Seed the editable agent atomically, without an automatic discovery trigger.
// Once seeded, user edits/deletion survive restarts; a pre-existing key is kept.
func (s *Server) seedFindingRetester() error {
	for _, t := range s.findingRetestTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{db.FindingRetestAgentKey})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	const flag = "finding_retester_seed_v1"
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock this migration, including concurrent server initialization.
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(7337741010)`); err != nil {
		return err
	}
	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, flag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "true" {
		return nil
	}
	var id int64
	err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled)
	VALUES ($1,'漏洞复测','从漏洞详情手动启动，读取原证据并保存独立复测结论。','assistant',false,true)
	ON CONFLICT (key) DO NOTHING RETURNING id`, db.FindingRetestAgentKey).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id > 0 {
		var pid int64
		if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
		VALUES ($1,1,$2,'内置默认','system') RETURNING id`, id, agent.RetesterDefaultPrompt).Scan(&pid); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag); err != nil {
		return err
	}
	return tx.Commit()
}

// shouldRerunIntakeAfterRetest 判定复测结论落定后是否重跑收录裁决：
// 只有「成功完成 + reproduced（复现确认）+ 尚未裁决或待人工复核」才重评——
// 证据真实性矛盾已解除，值得机器再看一次。not_reproduced 不重跑：
// FinishFindingRetest 已把 unevaluated 顶到 needs_review 人工队列，
// 机器裁决不得覆盖人工路由；fixed/inconclusive 不带来新裁决输入。
func shouldRerunIntakeAfterRetest(retestStatus, verdict, intakeStatus string) bool {
	return retestStatus == "completed" && verdict == "reproduced" &&
		(intakeStatus == db.IntakeUnevaluated || intakeStatus == db.IntakeNeedsReview)
}

func (s *Server) finishRetest(id int64, status, reason string) {
	if err := s.m.pg.FinishFindingRetest(id, status, reason); err != nil {
		// Surface failure to the conversation runner rather than inventing a result.
		log.Printf("[retest %d] finish: %v", id, err)
		return
	}
	// intake 钩子（M1）：复测结论变更后按需重跑收录裁决，口径见
	// shouldRerunIntakeAfterRetest。
	r, err := s.m.pg.GetFindingRetest(id)
	if err != nil || r == nil {
		return
	}
	if r.Verdict == "" { // 未保存结论的失败/中断收尾，无新信息。
		return
	}
	f, err := s.m.pg.GetFinding(r.FindingID)
	if err != nil || f == nil {
		return
	}
	if shouldRerunIntakeAfterRetest(status, r.Verdict, f.IntakeStatus) {
		log.Printf("[retest %d] reproduced → 重跑 finding %d 收录裁决（原 %s）", id, r.FindingID, f.IntakeStatus)
		s.autoIntakeFinding(r.FindingID)
	}
}
