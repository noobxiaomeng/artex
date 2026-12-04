package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// generateFindingReport requeues the existing reporter workflow for a finding.
// This is intentionally separate from report_finding: a restart can leave a
// finding persisted while the one-shot trigger conversation is gone.
func (s *Server) generateFindingReport(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}
	if f.NodeID == nil || *f.NodeID <= 0 {
		writeErr(w, http.StatusConflict, "漏洞没有可用的探索节点，无法生成复现步骤")
		return
	}
	// SRC 档低危不生成详细报告：多数平台不收低危，报告链成本是纯浪费。
	// 证据仍在（evidence/流量绑定），需要时换到通用档或人工升级后再生成。
	// 说法跟建任务面板一致：档位叫「档」，「模式」只指作战模式。
	if f.Severity == "low" && f.TaskID != nil && s.taskIsSrcMode(strconv.FormatInt(*f.TaskID, 10)) {
		writeErr(w, http.StatusConflict, "SRC 档：低危漏洞默认不生成详细报告（平台通常不收录）。证据已保留在漏洞记录中；如确需报告，请将任务换到通用档后重试")
		return
	}
	reporter, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if reporter == nil || !reporter.Enabled {
		writeErr(w, http.StatusConflict, "报告 Agent 未启用，请在 Agent 管理中启用 reporter")
		return
	}
	if s.resolveChatAgentForTask(&db.Conversation{AgentKey: reporter.Key}, f.TaskID) == nil {
		writeErr(w, http.StatusServiceUnavailable, s.chatUnavailableReason())
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, http.StatusServiceUnavailable, "服务正在停止")
		return
	}

	var taskID int64
	var taskDesc, taskGoal string
	if f.TaskID != nil {
		taskID = *f.TaskID
		if task := s.m.ResolveTask(strconv.FormatInt(taskID, 10)); task != nil {
			taskDesc, taskGoal = task.Description, task.Goal
		}
	}
	message := manualFindingReportMessage(f, taskID)
	// 先占住这个漏洞的补写位，再建对话、入队；上一次还没跑完的不再入队（见 finding_report_jobs.go）。
	var conversationID int64
	var convErr error
	status := s.enqueueReportJob(f.ID, f.Report, func(job *reportJob, onDone func()) bool {
		conversation, err := s.m.pg.CreateConversation("reporter", fmt.Sprintf("漏洞报告 · finding#%d", f.ID), nil)
		if err != nil {
			convErr = fmt.Errorf("创建报告对话失败: %w", err)
			return false
		}
		if err := s.m.pg.SetFindingReportConversationID(f.ID, conversation.ID); err != nil {
			convErr = fmt.Errorf("关联报告对话失败: %w", err)
			return false
		}
		conversationID = conversation.ID
		job.conversationID = conversation.ID
		return s.startTriggeredRunItem(triggeredRun{
			agentKey: "reporter", title: fmt.Sprintf("人工生成步骤与报告 · finding#%d", f.ID), message: message,
			taskID: taskID, taskDesc: taskDesc, taskGoal: taskGoal, conversationID: conversation.ID, onDone: onDone,
		})
	})
	switch status {
	case "running":
		writeJSON(w, http.StatusAccepted, map[string]any{
			"queued": false, "status": "running", "agent_key": "reporter",
			"finding_id": f.ID, "finding_node_id": *f.NodeID,
		})
	case "rejected":
		if convErr != nil {
			writeErr(w, http.StatusInternalServerError, convErr.Error())
			return
		}
		reason := s.chatUnavailableReason()
		if s.ctx.Err() != nil {
			reason = "服务正在停止"
		}
		writeErr(w, http.StatusServiceUnavailable, reason)
	default:
		writeJSON(w, http.StatusAccepted, map[string]any{
			"queued": true, "status": "started", "agent_key": "reporter",
			"finding_id": f.ID, "finding_node_id": *f.NodeID, "conversation_id": conversationID,
		})
	}
}

func manualFindingReportMessage(f *db.DBFinding, taskID int64) string {
	var b strings.Builder
	b.WriteString("【人工重新生成步骤与报告】这是一个已经登记的漏洞，请补生成该漏洞的结构化复现步骤和完整详细报告；不要创建新的漏洞记录，也不要修改或删除原始证据。\n")
	fmt.Fprintf(&b, "独立漏洞记录 ID（finding_id）=%d；探索节点 ID（finding_node_id）=%d。\n", f.ID, *f.NodeID)
	if taskID > 0 {
		fmt.Fprintf(&b, "来源任务 ID=%d。\n", taskID)
	}
	if f.CVSS4Score != nil && strings.TrimSpace(f.CVSS4Vector) != "" {
		fmt.Fprintf(&b, "已保存的 CVSS 4.0 技术评分：%.1f（%s）；向量：%s。报告中原样列出，并与 SRC/人工严重等级分开。\n", *f.CVSS4Score, f.CVSS4Nomenclature, f.CVSS4Vector)
	} else {
		b.WriteString("当前 finding 未评分 CVSS 4.0；报告标注未评分，不得从 SRC/人工严重等级、漏洞名称或旧评分推断。\n")
	}
	b.WriteString("先读取 get_finding_traffic(finding_id) 的当前证据清单及 version，再读取节点详情和任务执行记录；只使用实际保存的请求、响应和执行证据，不臆造步骤或数据包。\n")
	b.WriteString("报告必须包含“概述”“影响与危害”“受影响范围”“复现步骤”“根因分析”“修复建议”，并在复现步骤中按“步骤 1、步骤 2 …”完整展开。数据包只能引用该漏洞已绑定的真实流量。\n")
	b.WriteString("最后调用 update_finding_report：finding_id 使用探索节点 ID，evidence_version 使用刚读取的证据版本；报告正文保存为 Markdown。")
	return b.String()
}

type findingReportStatusDTO struct {
	FindingID             int64  `json:"finding_id"`
	HasReport             bool   `json:"has_report"`
	ReportChars           int    `json:"report_chars"`
	EvidenceVersion       int64  `json:"evidence_version"`
	ReportEvidenceVersion int64  `json:"report_evidence_version"`
	Stale                 bool   `json:"stale"` // 有报告，但比当前证据旧
	ConversationID        *int64 `json:"report_conversation_id,omitempty"`
	reportJobStatus
}

// findingReportStatus GET /api/exploration/findings/{id}/report-status
// 详细报告的现状与补写状态：有没有报告、是不是比证据旧、在不在补写、上一次写没写成。
func (s *Server) findingReportStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}
	hasReport := strings.TrimSpace(f.Report) != ""
	writeJSON(w, http.StatusOK, findingReportStatusDTO{
		FindingID:             f.ID,
		HasReport:             hasReport,
		ReportChars:           len([]rune(f.Report)),
		EvidenceVersion:       f.EvidenceVersion,
		ReportEvidenceVersion: f.ReportEvidenceVersion,
		Stale:                 hasReport && f.ReportEvidenceVersion < f.EvidenceVersion,
		ConversationID:        f.ReportConversationID,
		reportJobStatus:       s.reportJobStatusFor(f.ID, f.Report),
	})
}

// findingsReportBackfill POST /api/exploration/findings/report-backfill
// 批量补写详细报告。body：task_id（可选）、mode（missing 没有报告 / stale 报告比证据旧 /
// all，默认 missing）、limit（默认 20，上限 100）。只是入队：每个漏洞各起一次 reporter，
// 严重的先补；同时在跑几个由 reporter 的触发策略决定。在不在补写、写没写成用
// report-status 查。已经在补写的跳过，不重复入队。
func (s *Server) findingsReportBackfill(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return
	}
	var body struct {
		TaskID *flexID `json:"task_id"`
		Mode   string  `json:"mode"`
		Limit  int     `json:"limit"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	mode := strings.TrimSpace(body.Mode)
	if mode == "" {
		mode = reportBackfillMissing
	}
	if mode != reportBackfillMissing && mode != reportBackfillStale && mode != reportBackfillAll {
		writeErr(w, http.StatusBadRequest, "mode 只能是 missing、stale 或 all")
		return
	}
	limit := body.Limit
	if limit <= 0 {
		limit = reportBackfillDefault
	}
	if limit > reportBackfillMax {
		limit = reportBackfillMax
	}
	var taskID *int64
	if body.TaskID != nil {
		if *body.TaskID <= 0 {
			writeErr(w, http.StatusBadRequest, "task_id 必须是正整数")
			return
		}
		id := int64(*body.TaskID)
		taskID = &id
	}
	reporter, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if reporter == nil || !reporter.Enabled {
		writeErr(w, http.StatusConflict, "报告 Agent 未启用，请在 Agent 管理中启用 reporter")
		return
	}
	// 这里只看全局有没有可用的 LLM；按任务配的链路在逐个入队时判，排不进去的计入 rejected。
	if s.resolveChatAgentForTask(&db.Conversation{AgentKey: reporter.Key}, nil) == nil {
		writeErr(w, http.StatusServiceUnavailable, s.chatUnavailableReason())
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, http.StatusServiceUnavailable, "服务正在停止")
		return
	}
	scan := limit * 10
	if scan > reportBackfillScanMax {
		scan = reportBackfillScanMax
	}
	cands, err := s.m.pg.ListReportBacklog(r.Context(), taskID, mode, scan)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	result := s.runReportBacklog(cands, mode, taskID, limit, func(job *reportJob, onDone func()) bool {
		f, err := s.m.pg.GetFinding(job.findingID)
		if err != nil || f == nil {
			return false
		}
		conversation, err := s.m.pg.CreateConversation("reporter", fmt.Sprintf("漏洞报告 · finding#%d", f.ID), nil)
		if err != nil {
			return false
		}
		if err := s.m.pg.SetFindingReportConversationID(f.ID, conversation.ID); err != nil {
			return false
		}
		job.conversationID = conversation.ID
		var taskID int64
		var taskDesc, taskGoal string
		if f.TaskID != nil {
			taskID = *f.TaskID
			if task := s.m.ResolveTask(strconv.FormatInt(taskID, 10)); task != nil {
				taskDesc, taskGoal = task.Description, task.Goal
			}
		}
		return s.startTriggeredRunItem(triggeredRun{
			agentKey: "reporter", title: fmt.Sprintf("批量补写报告 · finding#%d", f.ID), message: manualFindingReportMessage(f, taskID),
			taskID: taskID, taskDesc: taskDesc, taskGoal: taskGoal, conversationID: conversation.ID, onDone: onDone,
		})
	})
	writeJSON(w, http.StatusAccepted, result)
}
