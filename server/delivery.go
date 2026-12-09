package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// 交付报告：每个漏洞固定五段，内容从详细报告 / 结构化复现 / 人工覆盖整理而来（整理与渲染在 report 包）。
//
//	GET    /api/exploration/findings/{id}/delivery          五段内容 + 就绪度 + 当前人工覆盖
//	PUT    /api/exploration/findings/{id}/delivery          保存人工覆盖（整体替换，来源记 override）
//	DELETE /api/exploration/findings/{id}/delivery          清掉人工覆盖
//	POST   /api/exploration/findings/delivery-check         批量算就绪度（列表页的徽标用）
//	POST   /api/reports                                     生成并入库；不就绪的默认拦下，逐条说明
//	GET    /api/reports[?task_id=&limit=&offset=]           报告记录（不带快照）
//	GET    /api/reports/{id}                                一条记录 + 冻结的快照
//	GET    /api/reports/{id}/docx | /markdown               下载（从快照现渲染）
//	DELETE /api/reports/{id}
//
// 读写漏洞的权限沿用流量证据那套（findingTrafficAccess）。

const (
	deliveryCheckMax = 500 // 一次最多算多少个漏洞的就绪度
	reportCreateMax  = 500 // 一份报告最多带多少个漏洞
	reportLoginName  = "ARTEX"
)

func (s *Server) registerDelivery(mux *http.ServeMux) {
	base := "/api/exploration/findings/{id}/delivery"
	mux.HandleFunc("GET "+base, s.getFindingDelivery)
	mux.HandleFunc("PUT "+base, s.putFindingDelivery)
	mux.HandleFunc("DELETE "+base, s.deleteFindingDelivery)
	mux.HandleFunc("POST /api/exploration/findings/delivery-check", s.checkFindingsDelivery)
	mux.HandleFunc("POST /api/reports", s.createReport)
	mux.HandleFunc("GET /api/reports", s.listReports)
	mux.HandleFunc("GET /api/reports/{id}", s.getReportRecord)
	mux.HandleFunc("DELETE /api/reports/{id}", s.deleteReport)
	mux.HandleFunc("GET /api/reports/{id}/docx", s.downloadReport("docx"))
	mux.HandleFunc("GET /api/reports/{id}/markdown", s.downloadReport("md"))
}

// deliveryInputs 把一批漏洞凑齐推导五段要用的输入：详细报告全文、资产标签、人工覆盖、结构化复现。
func (s *Server) deliveryInputs(ctx context.Context, findings []*db.DBFinding) ([]report.DeliveryInput, error) {
	// 列表查询不带 report 正文；StageFindingsExport 在证据锁下把它和证据版本补齐。
	if err := s.evidenceStore().StageFindingsExport(ctx, findings, "", false); err != nil {
		return nil, err
	}
	assets := s.resolveFindingAssets(findings)
	ids := make([]int64, len(findings))
	for i, f := range findings {
		ids[i] = f.ID
	}
	overrides, err := s.m.pg.ListFindingDeliveryOverrides(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make([]report.DeliveryInput, len(findings))
	for i, f := range findings {
		reproduction, err := s.m.pg.GetFindingReproduction(ctx, f.ID)
		if err != nil {
			return nil, err
		}
		in := report.DeliveryInput{Finding: f, Reproduction: reproduction}
		if o, ok := overrides[f.ID]; ok {
			in.Override = &report.DeliveryOverride{Title: o.Title, Hazard: o.Hazard, Description: o.Description, Reproduction: o.Reproduction, Remediation: o.Remediation}
		}
		for _, aid := range f.AssetIDs {
			if a := assets[aid]; a != nil {
				in.Target = assetLabel(a)
				break
			}
		}
		out[i] = in
	}
	return out, nil
}

type deliveryResponse struct {
	Delivery report.DeliveryFinding      `json:"delivery"`
	Override *db.FindingDeliveryOverride `json:"override"`
}

func (s *Server) writeFindingDelivery(w http.ResponseWriter, r *http.Request, id int64) {
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		evidenceError(w, err)
		return
	}
	if f == nil {
		evidenceError(w, db.ErrFindingNotFound)
		return
	}
	inputs, err := s.deliveryInputs(r.Context(), []*db.DBFinding{f})
	if err != nil {
		evidenceError(w, err)
		return
	}
	override, err := s.m.pg.GetFindingDeliveryOverride(r.Context(), id)
	if err != nil {
		evidenceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, deliveryResponse{Delivery: report.DeriveDeliveryFinding(inputs[0]), Override: override})
}

func (s *Server) getFindingDelivery(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	s.writeFindingDelivery(w, r, id)
}

func (s *Server) putFindingDelivery(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	var body db.FindingDeliveryOverride
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON，或超过 1 MB")
		return
	}
	if err := s.m.pg.SetFindingDeliveryOverride(r.Context(), id, body); err != nil {
		evidenceError(w, err)
		return
	}
	s.writeFindingDelivery(w, r, id)
}

func (s *Server) deleteFindingDelivery(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	if err := s.m.pg.SetFindingDeliveryOverride(r.Context(), id, db.FindingDeliveryOverride{}); err != nil {
		evidenceError(w, err)
		return
	}
	s.writeFindingDelivery(w, r, id)
}

// checkFindingsDelivery 批量算就绪度。带 context_task 时按任务上下文过滤：无关的漏洞不返回。
func (s *Server) checkFindingsDelivery(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs         idList `json:"ids"`
		ContextTask string `json:"context_task"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	ids := uniquePositiveIDs(body.IDs)
	if len(ids) == 0 {
		writeErr(w, http.StatusBadRequest, "ids 不能为空")
		return
	}
	if len(ids) > deliveryCheckMax {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("一次最多查 %d 个漏洞", deliveryCheckMax))
		return
	}
	var contextTask *Task
	if body.ContextTask != "" {
		if contextTask = s.m.ResolveTask(body.ContextTask); contextTask == nil {
			writeErr(w, http.StatusNotFound, "context task not found")
			return
		}
	}
	findings, err := s.m.pg.ListFindingsForExport(db.FindingFilter{}, ids)
	if err != nil {
		evidenceError(w, err)
		return
	}
	inputs, err := s.deliveryInputs(r.Context(), findings)
	if err != nil {
		evidenceError(w, err)
		return
	}
	items := make([]report.DeliveryFinding, 0, len(inputs))
	for i, in := range inputs {
		if contextTask != nil {
			if _, _, allowed := findingProvenanceInTask(contextTask, findings[i].TaskID); !allowed {
				continue
			}
		}
		items = append(items, report.DeriveDeliveryFinding(in))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// idList 兼容数字与数字字符串：前端的漏洞编号是字符串（避开 JS 的大数精度问题），接口两种都收。
//
// 契约：任何一个元素解析不出来就整份报错（不是跳过脏元素）。batch-status / batch-intake 靠它保证
// 「整单 400」而不是只改一部分；delivery-check（:156）与 createReport 的 finding_ids（:311）也用这个
// 类型，所以那两处对脏 id 同样是整单 400（改造前是静默丢弃），改这里要一起考虑这三个入口。
type idList []int64

func (l *idList) UnmarshalJSON(raw []byte) error {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return err
	}
	out := idList{}
	for _, item := range items {
		var n *int64
		if json.Unmarshal(item, &n) == nil {
			// JSON null 解成指针是 nil 且不报错：不判掉会被当成 0 号混进整单。
			if n == nil {
				return fmt.Errorf("编号 %s 不是整数", item)
			}
			out = append(out, *n)
			continue
		}
		var text string
		if json.Unmarshal(item, &text) == nil {
			v, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
			if err != nil {
				// 不能跳过：批量处置 / 收录裁决会只改一部分却回 200，用户以为整单生效。
				return fmt.Errorf("编号 %q 不是整数", text)
			}
			out = append(out, v)
			continue
		}
		return fmt.Errorf("编号 %s 不是整数", item)
	}
	*l = out
	return nil
}

func uniquePositiveIDs(raw []int64) []int64 {
	seen := map[int64]bool{}
	var out []int64
	for _, id := range raw {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// --- 报告记录 ---

type reportRecordDTO struct {
	ID              string         `json:"id"`
	TaskID          string         `json:"task_id,omitempty"`
	Title           string         `json:"title"`
	Client          string         `json:"client"`
	CreatedBy       string         `json:"created_by"`
	FindingIDs      []string       `json:"finding_ids"`
	FindingCount    int            `json:"finding_count"`
	IncludeDetailed bool           `json:"include_detailed"`
	IncludeOverview bool           `json:"include_overview"`
	Incomplete      int            `json:"incomplete"`
	Stats           map[string]int `json:"stats"`
	CreatedAt       string         `json:"created_at"`
}

func reportRecordFromDB(r *db.ReportRecord) reportRecordDTO {
	out := reportRecordDTO{
		ID: strconv.FormatInt(r.ID, 10), Title: r.Title, Client: r.Client, CreatedBy: r.CreatedBy,
		IncludeDetailed: r.IncludeDetailed, IncludeOverview: r.IncludeOverview, Incomplete: r.Incomplete,
		Stats: r.Stats, CreatedAt: rfc3339(r.CreatedAt), FindingIDs: []string{},
	}
	if out.Stats == nil {
		out.Stats = map[string]int{}
	}
	if r.TaskID != nil {
		out.TaskID = strconv.FormatInt(*r.TaskID, 10)
	}
	for _, id := range r.FindingIDs {
		out.FindingIDs = append(out.FindingIDs, strconv.FormatInt(id, 10))
	}
	out.FindingCount = len(out.FindingIDs)
	return out
}

// writeNotDeliverable 把「有漏洞进不了报告」连同逐条原因回给页面。
func writeNotDeliverable(w http.ResponseWriter, err error) {
	var problem *report.NotDeliverableError
	if errors.As(err, &problem) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error": "有漏洞还不能进交付报告，补齐后重新生成，或勾选「允许带不完整的漏洞」", "problems": problem.Problems,
		})
		return
	}
	reportError(w, err)
}

// reportError 是报告记录接口的错误出口：不存在回 404，内容不合法回 422，其余沿用证据接口的映射。
func reportError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrReportNotFound):
		writeErr(w, http.StatusNotFound, "报告记录不存在")
	case errors.Is(err, db.ErrReportInvalid):
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
	default:
		evidenceError(w, err)
	}
}

func (s *Server) createReport(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TaskID          *int64 `json:"task_id"`
		FindingIDs      idList `json:"finding_ids"`
		Title           string `json:"title"`
		Client          string `json:"client"`
		AllowIncomplete bool   `json:"allow_incomplete"`
		IncludeDetailed bool   `json:"include_detailed"`
		IncludeOverview bool   `json:"include_overview"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	ids := uniquePositiveIDs(body.FindingIDs)
	if len(ids) == 0 {
		writeErr(w, http.StatusBadRequest, "请至少选择一个漏洞")
		return
	}
	if len(ids) > reportCreateMax {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("一份报告最多带 %d 个漏洞", reportCreateMax))
		return
	}
	if len(body.Title) > 300 || len(body.Client) > 300 {
		writeErr(w, http.StatusBadRequest, "标题与委托方各不能超过 300 字节")
		return
	}
	var taskDesc, defaultTitle string
	if body.TaskID != nil {
		task, err := s.m.pg.GetTask(*body.TaskID)
		if err != nil {
			reportError(w, err)
			return
		}
		if task == nil {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
		taskDesc = task.Description
		defaultTitle = strings.TrimSpace(task.Name)
		if defaultTitle == "" {
			defaultTitle = "任务 #" + strconv.FormatInt(task.ID, 10)
		}
		defaultTitle += " 漏洞报告"
	}
	if defaultTitle == "" {
		defaultTitle = "漏洞报告"
	}
	findings, err := s.m.pg.ListFindingsForExport(db.FindingFilter{}, ids)
	if err != nil {
		reportError(w, err)
		return
	}
	if len(findings) != len(ids) {
		writeErr(w, http.StatusBadRequest, "有漏洞不存在或已被删除，请刷新后重试")
		return
	}
	inputs, err := s.deliveryInputs(r.Context(), findings)
	if err != nil {
		reportError(w, err)
		return
	}
	deliveries := make([]report.DeliveryFinding, len(inputs))
	for i := range inputs {
		deliveries[i] = report.DeriveDeliveryFinding(inputs[i])
	}
	doc, err := report.BuildDeliveryDoc(report.DeliveryDocInput{
		Title: strings.TrimSpace(body.Title), Client: strings.TrimSpace(body.Client), TaskDescription: taskDesc, GeneratedAt: time.Now(),
		Findings: deliveries, AllowIncomplete: body.AllowIncomplete, IncludeDetailed: body.IncludeDetailed, IncludeOverview: body.IncludeOverview,
	})
	if err != nil {
		writeNotDeliverable(w, err)
		return
	}
	if doc.Title == "" {
		doc.Title = defaultTitle
	}
	snapshot, err := json.Marshal(doc)
	if err != nil {
		reportError(w, err)
		return
	}
	record, err := s.m.pg.CreateReportRecord(r.Context(), db.ReportRecord{
		TaskID: body.TaskID, Title: doc.Title, Client: doc.Client, CreatedBy: reportLoginName, FindingIDs: ids,
		IncludeDetailed: doc.IncludeDetailed, IncludeOverview: doc.IncludeOverview, Incomplete: doc.Incomplete, Stats: doc.Stats, Snapshot: snapshot,
	})
	if err != nil {
		reportError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"record": reportRecordFromDB(&record), "doc": doc})
}

func (s *Server) listReports(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var taskID *int64
	if raw := q.Get("task_id"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, "invalid task id")
			return
		}
		taskID = &id
	}
	limit, offset := atoiDefault(q.Get("limit"), 50), atoiDefault(q.Get("offset"), 0)
	list, total, err := s.m.pg.ListReportRecords(r.Context(), taskID, limit, offset)
	if err != nil {
		reportError(w, err)
		return
	}
	items := make([]reportRecordDTO, len(list))
	for i := range list {
		items[i] = reportRecordFromDB(&list[i])
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": items, "total": total})
}

// reportDoc 读一条记录并把它冻结的快照解回文档。
func (s *Server) reportDoc(r *http.Request) (*db.ReportRecord, *report.DeliveryDoc, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return nil, nil, db.ErrReportNotFound
	}
	record, err := s.m.pg.GetReportRecord(r.Context(), id)
	if err != nil {
		return nil, nil, err
	}
	var doc report.DeliveryDoc
	if err := json.Unmarshal(record.Snapshot, &doc); err != nil {
		return record, nil, fmt.Errorf("报告快照损坏：%w", err)
	}
	if doc.Findings == nil {
		doc.Findings = []report.DeliveryFinding{}
	}
	return record, &doc, nil
}

func (s *Server) getReportRecord(w http.ResponseWriter, r *http.Request) {
	record, doc, err := s.reportDoc(r)
	if err != nil {
		reportError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"record": reportRecordFromDB(record), "doc": doc})
}

func (s *Server) deleteReport(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		evidenceError(w, db.ErrReportNotFound)
		return
	}
	if err := s.m.pg.DeleteReportRecord(r.Context(), id); err != nil {
		reportError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// downloadReport 从冻结的快照现渲染 Word 或 Markdown。内容冻结在生成那一刻，版式跟着渲染器走。
func (s *Server) downloadReport(format string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		record, doc, err := s.reportDoc(r)
		if err != nil {
			reportError(w, err)
			return
		}
		stamp := record.CreatedAt.Format("20060102-150405")
		setDownload := func(contentType, ext string) {
			filename := fmt.Sprintf("%s-%s.%s", sanitizeFilename(record.Title), stamp, ext)
			w.Header().Set("Content-Type", contentType)
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, sanitizeFilename(filename), url.PathEscape(filename)))
			w.Header().Set("X-Content-Type-Options", "nosniff")
		}
		if format == "docx" {
			raw, err := report.DeliveryDocx(*doc)
			if err != nil {
				reportError(w, err)
				return
			}
			setDownload("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx")
			w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
			_, _ = w.Write(raw)
			return
		}
		setDownload("text/markdown; charset=utf-8", "md")
		_, _ = w.Write([]byte(report.DeliveryMarkdown(*doc)))
	}
}
