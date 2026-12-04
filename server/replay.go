package server

// 回放留档：请求重发每一次**带归属任务**的发送，把请求、响应与归属任务记下来，可反复复制、
// 载入编辑器重发、删除。
//
// 接口（路径与 zym200422/ARTEX 对齐，两边的页面与数据可以互导）：
//
//	POST   /api/replay/parse   解析粘贴的 Burp 原始报文 / curl 命令（不发包）
//	GET    /api/replay         留档列表（task_id / ids 过滤，limit / offset 分页；不带正文）
//	GET    /api/replay/{id}    单条（带正文）
//	DELETE /api/replay/{id}    删除一条
//	POST   /api/replay/delete  批量删除（ids / ids_range / task_id；三者都空回 400）
//
// 留档的写入点只有一个：POST /api/repeater/send（archiveReplay / finishReplay）。带了归属任务
// 就先过该任务的范围闸门；凭据在入库前脱敏。不选任务时不留档（浏览器里的历史照旧）。

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/redact"
	"github.com/Autumn-27/artex/intercept"
)

// replayArchive 是一次发送的留档上下文：带了归属任务才有，不带就是 nil（不留档）。
type replayArchive struct {
	taskID string
	// scopeOut 非空表示目标在该任务范围之外、而档位的动作是「仅记录」：照常发送并留档，
	// 另给任务记一笔。
	scopeOut string
}

// replayReject 是留档前的拒绝：带着要回给前端的状态码与原因。
type replayReject struct {
	code int
	msg  string
}

func (e *replayReject) Error() string { return e.msg }

// replayArchiveFor 解析归属任务并过范围闸门。
//
// 不带任务 → (nil, nil)。带了任务但连不上库 → 503（既判不了范围也留不了档）。任务不存在或
// 已归档 → 404。范围外按档位的动作分流：deny / ask 回 403（ask 见台账裁定：Repeater 是人工
// 直接发包，没有审批通道）；record 放行，返回的上下文里记着越界的主机。
func (s *Server) replayArchiveFor(
	w http.ResponseWriter,
	r *http.Request,
	rawTaskID string,
	hostHeaders []string,
	target *repeaterTargetURL,
) (*replayArchive, error) {
	taskID := strings.TrimSpace(rawTaskID)
	if taskID == "" {
		return nil, nil
	}
	pg := s.pg(w)
	if pg == nil {
		return nil, &replayReject{http.StatusServiceUnavailable, "管理后台数据源(PostgreSQL)未连接，无法判定范围，也不留档"}
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, &replayReject{http.StatusBadRequest, "任务号不是数字：" + taskID}
	}
	task, err := pg.GetTask(id)
	if err != nil {
		return nil, &replayReject{http.StatusForbidden, "读取任务失败，留档前无法判定范围：" + err.Error()}
	}
	if task == nil {
		return nil, &replayReject{http.StatusNotFound, "任务不存在或已归档：" + taskID}
	}
	// 老任务（没挂档位）不判范围；挂了档位而策略取不到 → 拒绝（fail-closed，与工具调用的闸门同口径）。
	policy, err := scopePolicyFor(pg, id)(r.Context())
	if err != nil {
		return nil, &replayReject{http.StatusForbidden, "档位定义读取失败，留档前无法判定范围：" + err.Error()}
	}
	if policy == nil {
		return &replayArchive{taskID: taskID}, nil
	}

	// 连接目标的主机和 Host 头里的主机都要在范围内：只查连接目标的话，连一个范围内的 IP、
	// Host 写范围外的域名就能打到别的虚拟主机上。
	hosts := []string{target.origin.Hostname()}
	for _, header := range hostHeaders {
		host := hostOnly(strings.TrimSpace(header))
		if host != "" && !slices.ContainsFunc(hosts, func(seen string) bool { return strings.EqualFold(seen, host) }) {
			hosts = append(hosts, host)
		}
	}
	scopeOut := ""
	for _, host := range hosts {
		verdict, err := guard.ScopeHostVerdict(s.m.scopeSource(), policy, id, host)
		if err != nil {
			if policy.LoadFailureAction == "allow" {
				log.Printf("[replay] task %s 范围读取失败（档位允许放行）：%v", taskID, err)
				continue
			}
			return nil, &replayReject{http.StatusForbidden, "范围读取失败，留档前无法判定目标是否在范围内：" + err.Error()}
		}
		if verdict == intercept.ScopeOut {
			scopeOut = host
			break
		}
	}
	if scopeOut == "" {
		return &replayArchive{taskID: taskID}, nil
	}
	switch guard.ScopeDecisionFor(intercept.ScopeOut, policy) {
	case guard.ScopeGateRecord:
		return &replayArchive{taskID: taskID, scopeOut: scopeOut}, nil
	case guard.ScopeGateAsk:
		return nil, &replayReject{http.StatusForbidden, "目标 " + scopeOut + " 不在任务 " + taskID +
			" 已登记范围内；这个任务的档位要求范围外目标走审批，而请求重发是人工直接发包、没有审批通道。" +
			"先把目标登记进任务范围，或者不选归属任务再发送（那样不留档）。"}
	default:
		return nil, &replayReject{http.StatusForbidden, "目标 " + scopeOut + " 不在任务 " + taskID +
			" 已登记范围内，这次发送没有发出、也没有留档。先把目标登记进任务范围，或者不选归属任务再发送（那样不留档）。"}
	}
}

// replayHostHeaders 取所有名字是 Host 的头的值。net/http 取 Host 不分大小写，闸门也必须不分：
// 只认 "Host" 这个拼法的话，请求里写成 host: 就跳过了检查。
func replayHostHeaders(headers map[string]string) []string {
	hosts := make([]string, 0, 1)
	for name, value := range headers {
		if strings.EqualFold(strings.TrimSpace(name), "host") {
			hosts = append(hosts, value)
		}
	}
	sort.Strings(hosts) // map 遍历顺序随机；排一下让报错信息稳定
	return hosts
}

// newReplayRecord 从发送请求造一条留档的请求半边（已脱敏）。没有写 Host 头时补上实际连的主机，
// 留档自成一份拿得出手的原始包。
func newReplayRecord(in *repeaterSendRequest, method string, target *repeaterTargetURL, taskID string) db.ReplayRecord {
	headers := make(map[string]string, len(in.Headers)+1)
	for key, value := range in.Headers {
		headers[key] = value
	}
	if replayHeaderValue(headers, "host") == "" {
		headers["Host"] = target.origin.Host
	}
	rec := db.ReplayRecord{
		TaskID:     taskID,
		Format:     "repeater",
		Scheme:     strings.ToLower(target.origin.Scheme),
		Method:     method,
		URL:        redact.URL(target.displayURL),
		ReqHeaders: headers,
		ReqBody:    in.Body,
	}
	rec.Redacted = redact.Headers(headers)
	if body, changed := redact.Body(replayHeaderValue(headers, "content-type"), in.Body); changed {
		rec.ReqBody = body
		rec.Redacted = true
	}
	return rec
}

// finishReplay 把响应半边补进留档并落库，结果写回发送响应：留档编号、是否脱敏、留档失败的说明。
// 不带归属任务时什么都不做。
func (s *Server) finishReplay(r *http.Request, a *replayArchive, rec db.ReplayRecord, out *repeaterSendResponse) {
	if a == nil {
		return
	}
	out.TaskID = a.taskID
	rec.Status = out.Status
	rec.StatusText = replayStatusText(out.Status, out.StatusText)
	rec.Proto = out.Proto
	rec.RespHeaders = replayFlattenHeaders(out.Headers)
	if redact.Headers(rec.RespHeaders) {
		rec.Redacted = true
	}
	rec.RespBody = out.Body
	rec.RespBodyTruncated = out.BodyTruncated
	rec.RespLen = int64(out.BodyBytes)
	rec.DurationMs = out.ElapsedMs
	rec.FinalURL = redact.URL(out.URL)
	rec.Error = out.Error

	saved, err := s.archiveReplay(r.Context(), a, rec)
	if err != nil {
		// 发送已经完成，响应照常返回；留档失败单独告诉前端。
		log.Printf("[replay] task %s 留档失败：%v", a.taskID, err)
		out.ArchiveError = "发送已完成，但留档没有写进去：" + err.Error()
		return
	}
	out.ReplayID = saved.ID
	out.Redacted = saved.Redacted
}

// archiveReplay 落库；档位动作为「仅记录」的越界发送再给任务记一笔。
func (s *Server) archiveReplay(ctx context.Context, a *replayArchive, rec db.ReplayRecord) (db.ReplayRecord, error) {
	if s.m == nil || s.m.pg == nil {
		return rec, errors.New("数据库未连接")
	}
	saved, err := s.m.pg.CreateReplay(ctx, rec)
	if err != nil {
		return rec, err
	}
	if a.scopeOut != "" {
		s.noteReplayScopeOut(ctx, a.taskID, a.scopeOut)
	}
	return saved, nil
}

// noteReplayScopeOut 给任务留一条「范围外目标、仅记录」的记录，出现在任务的拦截记录里。
func (s *Server) noteReplayScopeOut(ctx context.Context, taskID, host string) {
	if s.m == nil || s.m.interceptor == nil {
		return
	}
	input, _ := json.Marshal(map[string]string{"host": host})
	dec := intercept.Decision{Action: "allow", ScopeTarget: host, Message: "范围外目标 " + host + "（请求重发留档，已记录）"}
	s.m.interceptor.Log(intercept.WithTaskContext(ctx, taskID, "repeater", nil), 0, dec, "repeater", input, "allowed")
}

// replayStatusText 取状态短语（"200 OK" → "OK"），与 zym200422/ARTEX 的 status_text 同口径。
func replayStatusText(status int, statusLine string) string {
	return strings.TrimSpace(strings.TrimPrefix(statusLine, strconv.Itoa(status)))
}

// replayFlattenHeaders 把多值响应头并成每头一行（逗号连接），与留档表的 JSONB 对象形状一致。
func replayFlattenHeaders(headers map[string][]string) map[string]string {
	out := make(map[string]string, len(headers))
	for key, values := range headers {
		out[key] = strings.Join(values, ", ")
	}
	return out
}

// replayListItem 是列表里的一条：不带两个正文，几十条一起拉也不重。
type replayListItem struct {
	ID                int64             `json:"id"`
	TaskID            string            `json:"task_id,omitempty"`
	Format            string            `json:"format"`
	Scheme            string            `json:"scheme"`
	Method            string            `json:"method"`
	URL               string            `json:"url"`
	ReqHeaders        map[string]string `json:"req_headers"`
	ReqLen            int               `json:"req_len"`
	Status            int               `json:"status"`
	StatusText        string            `json:"status_text"`
	DurationMs        int64             `json:"duration_ms"`
	RespLen           int64             `json:"resp_len"`
	RespBodyTruncated bool              `json:"resp_body_truncated"`
	Error             string            `json:"error,omitempty"`
	Redacted          bool              `json:"redacted"`
	CreatedAt         string            `json:"created_at"`
}

func (s *Server) replayParse(w http.ResponseWriter, r *http.Request) {
	var req replayParseReq
	if !decodeReplayJSON(w, r, &req) {
		return
	}
	parsed, err := parseReplayInput(req.Format, req.Input, req.Scheme)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, parsed)
}

func (s *Server) replayList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	ids, err := db.ParseReplayIDRange(strings.TrimSpace(q.Get("ids")))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	records, total, err := pg.ListReplays(r.Context(), strings.TrimSpace(q.Get("task_id")), limit, offset, ids)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取留档失败")
		return
	}
	items := make([]replayListItem, 0, len(records))
	for _, rec := range records {
		items = append(items, replayToListItem(rec))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func replayToListItem(rec db.ReplayRecord) replayListItem {
	return replayListItem{
		ID: rec.ID, TaskID: rec.TaskID, Format: rec.Format, Scheme: rec.Scheme, Method: rec.Method, URL: rec.URL,
		ReqHeaders: rec.ReqHeaders, ReqLen: len(rec.ReqBody), Status: rec.Status, StatusText: rec.StatusText,
		DurationMs: rec.DurationMs, RespLen: rec.RespLen, RespBodyTruncated: rec.RespBodyTruncated,
		Error: rec.Error, Redacted: rec.Redacted,
		CreatedAt: rec.CreatedAt.Format("2006-01-02T15:04:05.999999999Z07:00"),
	}
}

func (s *Server) replayGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "留档编号不是数字")
		return
	}
	rec, err := pg.GetReplay(r.Context(), id)
	if errors.Is(err, db.ErrReplayNotFound) {
		writeErr(w, http.StatusNotFound, "留档记录不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取留档失败")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) replayDelete(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "留档编号不是数字")
		return
	}
	err := pg.DeleteReplay(r.Context(), id)
	if errors.Is(err, db.ErrReplayNotFound) {
		writeErr(w, http.StatusNotFound, "留档记录不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "删除留档失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// replayDeleteMany POST /api/replay/delete —— 按 ids / ids_range / task_id 三者的交集删。
// 三者都空等于清空全部，数据层直接拒绝，这里回 400。
func (s *Server) replayDeleteMany(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		IDs      []int64 `json:"ids"`
		IDsRange string  `json:"ids_range"`
		TaskID   string  `json:"task_id"`
	}
	if !decodeReplayJSON(w, r, &req) {
		return
	}
	idRange, err := db.ParseReplayIDRange(strings.TrimSpace(req.IDsRange))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	deleted, err := pg.DeleteReplays(r.Context(), strings.TrimSpace(req.TaskID), req.IDs, idRange)
	if errors.Is(err, db.ErrReplayDeleteScopeEmpty) {
		writeErr(w, http.StatusBadRequest, "没有指定要删除的范围：按编号、按编号区间，或者指定任务")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "删除留档失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"deleted": deleted})
}

// decodeReplayJSON 读一个 JSON 请求体，超过上限或后面还拖着别的内容都算无效。
func decodeReplayJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, replayMaxInputSize))
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体无效")
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "请求体无效")
		return false
	}
	return true
}
