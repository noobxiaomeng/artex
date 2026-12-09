package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// SRC 收录裁决（intake）：与技术复现（retester）正交。retester 回答"这个行为
// 是否真实存在"，intake 回答"这个有证据的发现是否满足本任务 SRC 平台的收录标准、
// 值得提交"。finding 落库后由 autoIntakeFinding 异步触发（fire-and-forget），
// 把裁决写入 findings.intake_status/intake_reason，导出 SRC 工单时按此过滤。
//
// 设计要点：
//   - 无 SRC 规则的任务不做裁决（保持 unevaluated）——没有标准就无法判收不收。
//   - 评审输入 = 任务 SRC 规则 + finding 证据 + 资产 + 摘要，一次性 LLM 调用。
//   - 失败静默留日志，不阻塞发现流程；intake_status 保持 unevaluated，导出时仍可见。

// autoIntakeFinding 在 finding 落库后异步做 SRC 收录裁决。复用 planner 绑定模型
// （规则理解是规划/判断类任务，与 retester 的技术复现分开）。
//
// 协程外壳只负责 recover 与调度；裁决本体在 runAutoIntake 里同步执行，单测可以直接
// 调它验证开关、三级 provider 回退与各种失败落点。
func (s *Server) autoIntakeFinding(findingID int64) {
	if findingID <= 0 {
		return
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[intake] finding %d 收录裁决协程 panic: %v", findingID, r)
			}
		}()
		s.runAutoIntake(findingID)
	}()
}

// runAutoIntake 是一次收录裁决的同步本体（信号量 → 开关 → 规则 → provider 回退 →
// 裁决 → 落库 → 假点候选 / 自动深挖）。autoIntakeFinding 在后台协程里调它。
func (s *Server) runAutoIntake(findingID int64) {
	if s.ctx.Err() != nil {
		return
	}
	// 并发上限：intake LLM 调用不走 triggerQ，批量上报时用信号量兜住
	// 瞬时并发（排队等待，不丢弃；服务停机时退出）。
	if s.intakeSem == nil {
		s.intakeSem = make(chan struct{}, 3)
	}
	select {
	case s.intakeSem <- struct{}{}:
		defer func() { <-s.intakeSem }()
	case <-s.ctx.Done():
		return
	}
	// 开关：settings:auto_intake_review 未显式关闭（默认开）。
	if on, ok, _ := s.m.pg.GetSetting("auto_intake_review"); ok && on != "true" {
		return
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		return
	}
	// 取本任务 SRC 规则（任务级优先，空则全局）。
	rules := ""
	if f.TaskID != nil {
		if v, rerr := s.m.pg.GetTaskSrcRules(*f.TaskID); rerr == nil && strings.TrimSpace(v) != "" {
			rules = expandSrcRulesURLs(v)
		}
	}
	if rules == "" {
		g, _, _ := s.m.pg.GetSetting("src_intake_rules")
		rules = expandSrcRulesURLs(g)
	}
	if strings.TrimSpace(rules) == "" {
		// 无收录标准无法裁决，保持 unevaluated。
		return
	}
	// provider 解析三级回退（审计 server-G1）：planner 绑定 → 任务 LLM 链
	// 当前激活 profile → 全局。任务链-only 部署下前两级此前直接落到全局，
	// 链路语义不一致且全局未配时裁决整体静默失效。
	prov, _, ok := s.agentBindingProvider("planner")
	if !ok && f.TaskID != nil {
		if t, tok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); tok && t != nil {
			if st := t.llmStateSnapshot(); st.ActiveID != nil {
				prov, _, ok = s.providerForProfile(*st.ActiveID)
			}
		}
	}
	if !ok {
		prov, _, ok = s.globalProvider()
	}
	if !ok || prov == nil {
		log.Printf("[intake] finding %d 跳过：LLM 不可用", findingID)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	// 裁决核心走纯函数 EvaluateFindingIntake（可单测/离线 eval 复用）；
	// 这里只注入生产 LLM 通道与 DB 落库。
	status, reason, evalErr := EvaluateFindingIntake(ctx, rules,
		IntakeFindingInput{VulnClass: f.VulnClass, Severity: f.Severity, Name: f.Name,
			Summary: f.Summary, Evidence: f.Evidence, TrafficCount: f.TrafficCount},
		func(c context.Context, system, user string) (string, error) {
			// 预算放大：思考型模型思考段吃满小预算会导致正文为空。
			return streamCollectTextMax(c, prov, system, user, 3072)
		})
	if evalErr != nil {
		// 解析失败不再静默：落 needs_review + 原因，让前端徽章可见、可重试，
		// 否则用户点「SRC 裁决」后永远看不到任何结果。LLM 通道错误则保留
		// unevaluated（下次扫尾/钩子可重试），不写误导性状态。
		var perr *intakeParseError
		if errors.As(evalErr, &perr) {
			log.Printf("[intake] finding %d 裁决结果解析失败：%v（原文：%s）", findingID, evalErr, truncateRunes(perr.raw, 200))
			if merr := s.m.pg.SetFindingIntake(findingID, "needs_review",
				"裁决输出解析失败（LLM 返回非法 JSON），可点击 SRC 裁决重试"); merr != nil {
				log.Printf("[intake] finding %d 解析失败原因落库失败：%v", findingID, merr)
			}
			return
		}
		log.Printf("[intake] finding %d 收录裁决失败：%v", findingID, evalErr)
		return
	}
	if err := s.m.pg.SetFindingIntake(findingID, status, reason); err != nil {
		log.Printf("[intake] finding %d 裁决入库失败：%v", findingID, err)
		return
	}
	log.Printf("[intake] finding %d 收录裁决：%s（%s）", findingID, status, truncateRunes(reason, 120))
	// B-2 假点库回写（候选层）：rejected 且理由命中假点模式 → 登记候选供
	// 人工 review。机器永不直接改 false-positive-cases.md（人工判别手册）。
	if status == db.IntakeRejected && fpCandidatePattern(reason) {
		c := &db.FindingFPCandidate{FindingID: findingID, VulnClass: f.VulnClass,
			Source: "intake_rejected", Reason: reason, EvidenceSummary: truncateRunes(f.Evidence, 4000)}
		if f.TaskID != nil {
			c.TaskID = *f.TaskID
		}
		if err := s.m.pg.InsertFindingFPCandidate(c); err != nil {
			log.Printf("[intake] finding %d 假点候选登记失败：%v", findingID, err)
		} else {
			log.Printf("[intake] finding %d 假点候选已登记（rejected，理由命中假点模式）", findingID)
		}
	}
	// vuln_dispatcher：eligible + critical/high 自动深挖派发。
	// 复用 deepenFinding 的 AddFindingFollowUpIntent 路径，无需人工点按钮。
	if status == db.IntakeEligible && (f.Severity == "critical" || f.Severity == "high") {
		s.dispatchDeepen(findingID, f, reason)
	}
}

// dispatchDeepen 为 eligible+critical/high 的 finding 自动创建深挖意图。
// 与人工 deepenFinding 共用 AddFindingFollowUpIntent，但 description 由系统生成。
func (s *Server) dispatchDeepen(findingID int64, f *db.DBFinding, reason string) {
	if f == nil || f.TaskID == nil || f.NodeID == nil {
		return
	}
	t, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10))
	if !ok || t == nil {
		log.Printf("[vuln-dispatcher] finding %d 任务 %d 不可用，跳过", findingID, *f.TaskID)
		return
	}
	// 自动深挖不得复活用户手动暂停的任务：admitTask 的 admission 会写
	// paused=false，若不在此拦截，后台裁决会在用户暂停后把任务拉回运行。
	if t.Paused {
		log.Printf("[vuln-dispatcher] finding %d 任务 %s 处于用户暂停态，跳过自动深挖（不自动复活）", findingID, t.ID)
		return
	}
	// 防重复：该 finding 节点已有 derived_from 边指向 open intent 则跳过。
	if edges, err := t.Store.EdgesTouching([]int64{*f.NodeID}); err == nil {
		for _, e := range edges {
			if e.From == *f.NodeID && e.Rel == db.RelDerivedFrom {
				if n, nerr := t.Store.GetNode(e.To); nerr == nil && n != nil && n.Kind == "intent" && n.State == "open" {
					log.Printf("[vuln-dispatcher] finding %d 已有 open 深挖意图 #%d，跳过", findingID, e.To)
					return
				}
			}
		}
	}
	if !s.engine.beginTaskOperation(t.ID) {
		log.Printf("[vuln-dispatcher] finding %d 任务 %s 正在删除，跳过", findingID, t.ID)
		return
	}
	defer s.engine.decInflight(t.ID)

	desc := fmt.Sprintf("【vuln_dispatcher 自动派发】finding #%d (%s/%s) 收录裁决=eligible。请深挖利用链、扩大影响面、补充证据链。裁决依据：%s",
		findingID, f.VulnClass, f.Severity, truncateRunes(reason, 200))
	audit := db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: "vuln_dispatcher 自动深挖派发",
		Detail:  desc,
	}
	intentID, audit, err := t.Store.AddFindingFollowUpIntent(findingID, *f.NodeID, desc, audit)
	if err != nil {
		log.Printf("[vuln-dispatcher] finding %d 深挖意图创建失败：%v", findingID, err)
		return
	}
	queued, err := s.admitTask(t, "resume")
	if err != nil {
		if rollbackErr := t.Store.DiscardOpenIntent(intentID); rollbackErr != nil {
			err = errors.Join(err, fmt.Errorf("discard follow-up intent %d: %w", intentID, rollbackErr))
		}
		log.Printf("[vuln-dispatcher] finding %d 任务准入失败：%v", findingID, err)
		return
	}
	s.engine.Broadcaster().Publish(t.ID, audit)
	s.engine.touch(t.ID)
	log.Printf("[vuln-dispatcher] finding %d → intent %d (queued=%v)", findingID, intentID, queued)
}

// intakeSweepLimit 是启动扫尾的单次上限：兜住历史积压，避免重启后瞬间
// 打出大量裁决 LLM 调用；剩余项留待下次重启或人工触发。
const intakeSweepLimit = 50

// sweepUnevaluatedIntake 启动扫尾：对 intake_status='unevaluated' 的 finding
// 补一轮收录裁决（fire-and-forget，不阻塞启动）。覆盖两类历史欠账：
//   - 裁决时 LLM 不可用/通道错误（保留 unevaluated 的失败路径）；
//   - 旧版本落库时 intake 链路尚不存在的历史行。
//
// 已有人工/机器裁决（含 needs_review 人工队列）的行不在队列里，机器不覆盖。
// 启动初期 LLM 配置可能尚未装配（New 里 loadLLMConfig 在后），延迟一小段再
// 扫；届时 LLM 仍缺失则 autoIntakeFinding 自行跳过并留日志。
func (s *Server) sweepUnevaluatedIntake() {
	if s.ctx.Err() != nil {
		return
	}
	select {
	case <-time.After(15 * time.Second):
	case <-s.ctx.Done():
		return
	}
	// 与 autoIntakeFinding 同一开关：显式关闭时不扫。
	if on, ok, _ := s.m.pg.GetSetting("auto_intake_review"); ok && on != "true" {
		return
	}
	ids, err := s.m.pg.ListUnevaluatedFindingIDs(intakeSweepLimit)
	if err != nil {
		log.Printf("[intake-sweep] 启动扫尾取数失败：%v", err)
		return
	}
	if len(ids) == 0 {
		return
	}
	log.Printf("[intake-sweep] 启动扫尾：%d 条 unevaluated finding 待补裁决（上限 %d）", len(ids), intakeSweepLimit)
	for _, id := range ids {
		s.autoIntakeFinding(id)
	}
}

// extractJSONObject 从模型输出里截取第一个 {...} 块（容忍前后解释文字/代码块围栏）。
func extractJSONObject(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "```json")
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimSuffix(s, "```")
	start := strings.Index(s, "{")
	end := strings.LastIndex(s, "}")
	if start >= 0 && end > start {
		return s[start : end+1]
	}
	return strings.TrimSpace(s)
}

func utf8Len(s string) int { return len([]rune(s)) }

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// intakeFindingManual 供 UI 手动触发/重跑一条 finding 的收录裁决（POST /api/exploration/findings/{id}/intake）。
func (s *Server) intakeFindingManual(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	// 与自动链同一预检：无收录标准时明确报错，而不是 202 假排队后永远
	// unevaluated——用户在 UI 点「SRC 裁决」却看不到任何结果的主因。
	hasRules := false
	if f.TaskID != nil {
		if v, rerr := s.m.pg.GetTaskSrcRules(*f.TaskID); rerr == nil && strings.TrimSpace(v) != "" {
			hasRules = true
		}
	}
	if !hasRules {
		if g, _, _ := s.m.pg.GetSetting("src_intake_rules"); strings.TrimSpace(g) != "" {
			hasRules = true
		}
	}
	if !hasRules {
		writeErr(w, 400, "本任务未配置 SRC 平台规则（任务级或全局均无），无法进行收录裁决；请先在任务设置里配置 SRC 规则")
		return
	}
	s.autoIntakeFinding(id)
	writeJSON(w, 202, map[string]any{"queued": true, "finding_id": id, "note": "收录裁决已触发，稍后刷新查看 intake_status"})
}
