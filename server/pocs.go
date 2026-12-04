package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/poc"
)

// PoC 知识库的接口：条目的增删改查与检索、统计、导入根目录、同步导入。条目形状在 poc 包，读写在 db/pocs.go；
// 目录导入（读服务器本地文件的唯一入口）在 poc_import.go。
//
//	GET    /api/pocs[?q=&cve=&product=&vuln_type=&severity=&tag=&source=&category=&enabled=&limit=&offset=&content=1]
//	       severity / vuln_type / source / category 带了就是筛选条件，空值是「只要没写这一项的」，没带是不限
//	GET    /api/pocs/stats                       统计与各筛选项的分布
//	GET    /api/pocs/import-roots                配置好的导入根目录，以及它们在不在
//	POST   /api/pocs                             新建；同身份已经有的 409
//	GET    /api/pocs/{id}                        PUT 整体替换（enabled / verified 没带就不动）；PATCH 只改启用 / 已验证 / 类别；DELETE
//	POST   /api/pocs/import                      同步：上传文件（multipart，字段 files / file）或 JSON 条目

const (
	pocBodyMax          = 12 << 20 // 新建 / 替换一条的请求体上限（正文最大 8 MiB）
	pocImportBodyMax    = 64 << 20 // 一次上传的总大小上限
	pocImportMemMax     = 32 << 20 // 上传时多少内容留在内存里，超出的落临时文件
	pocImportEntriesMax = 5000     // 一次 JSON 导入最多多少条
	pocImportErrorsMax  = 50       // 一次导入最多记多少条逐文件的错误
	pocSmallBodyMax     = 1 << 20  // 只带一两个参数的请求体（PATCH）的上限
)

// pocImportFilesMax 是一次上传最多带多少个文件：同步导入有它兜底，不会让一个请求占住服务。
// 写成变量只为用例能把它调小。
var pocImportFilesMax = 2000

func (s *Server) registerPocs(mux *http.ServeMux) {
	base := "/api/pocs"
	mux.HandleFunc("GET "+base, s.listPocs)
	mux.HandleFunc("POST "+base, s.createPoc)
	mux.HandleFunc("GET "+base+"/stats", s.pocStats)
	mux.HandleFunc("GET "+base+"/import-roots", s.pocImportRoots)
	mux.HandleFunc("POST "+base+"/import", s.importPocs)
	mux.HandleFunc("POST "+base+"/import-dir", s.importPocDir)
	mux.HandleFunc("GET "+base+"/import-jobs", s.listPocImportJobs)
	mux.HandleFunc("GET "+base+"/import-jobs/{id}", s.getPocImportJob)
	mux.HandleFunc("DELETE "+base+"/import-jobs/{id}", s.cancelPocImportJob)
	mux.HandleFunc("GET "+base+"/{id}", s.getPoc)
	mux.HandleFunc("PUT "+base+"/{id}", s.replacePoc)
	mux.HandleFunc("PATCH "+base+"/{id}", s.patchPoc)
	mux.HandleFunc("DELETE "+base+"/{id}", s.deletePoc)
}

// ---- 条目 ----

// pocStrings 兼容 JSON 的字符串（逗号 / 分号 / 换行分隔）与字符串数组：cve / tags / reference 两种写法都有。
type pocStrings []string

func (s *pocStrings) UnmarshalJSON(raw []byte) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		*s = nil
		return nil
	}
	if raw[0] == '"' {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return err
		}
		*s = strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ';' || r == '\n' })
		return nil
	}
	var items []string
	if err := json.Unmarshal(raw, &items); err != nil {
		return err
	}
	*s = items
	return nil
}

// pocRequest 是新建、替换与 JSON 导入共用的请求体。身份（key）不由请求给：接口创建的按「名称 + 正文」推导。
// verified / enabled 是 tri-state：没带就是不动（新建时不带 = 未验证、启用）。
type pocRequest struct {
	Name        string     `json:"name"`
	CVE         pocStrings `json:"cve"`
	Product     string     `json:"product"`
	VulnType    string     `json:"vuln_type"`
	Severity    string     `json:"severity"`
	Tags        pocStrings `json:"tags"`
	Description string     `json:"description"`
	Content     string     `json:"content"`
	Refs        pocStrings `json:"refs"`
	Source      string     `json:"source"`
	Category    string     `json:"category"`
	Verified    *bool      `json:"verified"`
	Enabled     *bool      `json:"enabled"`
}

func (r pocRequest) input() poc.Input {
	return poc.Input{
		Name: r.Name, CVE: r.CVE, Product: r.Product, VulnType: r.VulnType, Severity: r.Severity,
		Tags: r.Tags, Description: r.Description, Content: r.Content, Refs: r.Refs,
		Source: r.Source, Category: r.Category, Verified: r.Verified, Enabled: r.Enabled,
	}
}

func writePocError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, poc.ErrInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, poc.ErrConflict):
		writeErr(w, http.StatusConflict, "同一条 PoC（同身份）已经存在")
	case errors.Is(err, poc.ErrNotFound):
		writeErr(w, http.StatusNotFound, "PoC 不存在")
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

func decodePocRequest(w http.ResponseWriter, r *http.Request) (pocRequest, bool) {
	var req pocRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, pocBodyMax)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("请求体不是合法的 JSON，或超过 %d MB", pocBodyMax>>20))
		return req, false
	}
	return req, true
}

func pocPathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "PoC 编号不是正整数")
		return 0, false
	}
	return id, true
}

// pocQueryInt 解析 limit / offset：不给用默认值，给了就必须是非负整数。
func pocQueryInt(raw string, def int) (int, error) {
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%q 不是非负整数", raw)
	}
	return n, nil
}

func (s *Server) listPocs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	// 带了的参数就是筛选条件，空值是「只要没写这一项的」；没带是不限。
	given := func(name string) *string {
		raw := q.Get(name)
		if _, ok := q[name]; !ok {
			return nil
		}
		return &raw
	}
	f := db.PocFilter{
		Query:       strings.TrimSpace(q.Get("q")),
		CVE:         strings.TrimSpace(q.Get("cve")),
		Product:     strings.TrimSpace(q.Get("product")),
		VulnType:    given("vuln_type"),
		Severity:    given("severity"),
		Tag:         strings.TrimSpace(q.Get("tag")),
		Source:      given("source"),
		WithContent: q.Get("content") == "1" || strings.EqualFold(q.Get("content"), "true"),
		Limit:       db.PocDefaultListLimit,
	}
	for param, dst := range map[string]*int{"limit": &f.Limit, "offset": &f.Offset} {
		n, err := pocQueryInt(q.Get(param), *dst)
		if err != nil {
			writeErr(w, http.StatusBadRequest, param+err.Error())
			return
		}
		*dst = n
	}
	f.Limit = min(f.Limit, db.PocMaxListLimit)
	switch strings.ToLower(strings.TrimSpace(q.Get("enabled"))) {
	case "":
	case "1", "true":
		enabled := true
		f.Enabled = &enabled
	case "0", "false":
		enabled := false
		f.Enabled = &enabled
	default:
		writeErr(w, http.StatusBadRequest, "enabled 只认 1 / 0 / true / false")
		return
	}
	// category 写了就是筛选条件，空串是「只要未分类的」；没写是不限。
	if _, given := q["category"]; given {
		category := strings.ToLower(strings.TrimSpace(q.Get("category")))
		if !poc.ValidCategory(category) {
			writeErr(w, http.StatusBadRequest, "类别只认 recon / verify / exploit，留空是未分类")
			return
		}
		f.Category = &category
	}
	list, total, err := pg.SearchPocs(r.Context(), f)
	if err != nil {
		writePocError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pocs": s.markPocKEV(r.Context(), list), "total": total, "limit": f.Limit, "offset": f.Offset})
}

func (s *Server) pocStats(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	stats, err := pg.PocStats(r.Context())
	if err != nil {
		writePocError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

// pocImportRoots 报出配置好的导入根目录在不在。不替人建目录：没建过的根目录要显示成「不存在」。
func (s *Server) pocImportRoots(w http.ResponseWriter, _ *http.Request) {
	roots := []map[string]any{}
	for _, dir := range config.PocImportDirs() {
		info, err := os.Stat(dir)
		roots = append(roots, map[string]any{"path": dir, "exists": err == nil && info.IsDir()})
	}
	writeJSON(w, http.StatusOK, roots)
}

func (s *Server) createPoc(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	req, ok := decodePocRequest(w, r)
	if !ok {
		return
	}
	created, err := pg.CreatePoc(r.Context(), req.input())
	if err != nil {
		writePocError(w, err)
		return
	}
	s.writePoc(w, r, http.StatusCreated, created)
}

func (s *Server) getPoc(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pocPathID(w, r)
	if !ok {
		return
	}
	entry, err := pg.GetPoc(r.Context(), id)
	if err != nil {
		writePocError(w, err)
		return
	}
	if entry == nil {
		writeErr(w, http.StatusNotFound, "PoC 不存在")
		return
	}
	s.writePoc(w, r, http.StatusOK, entry)
}

func (s *Server) replacePoc(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pocPathID(w, r)
	if !ok {
		return
	}
	req, ok := decodePocRequest(w, r)
	if !ok {
		return
	}
	entry, err := pg.UpdatePoc(r.Context(), id, req.input())
	if err != nil {
		writePocError(w, err)
		return
	}
	s.writePoc(w, r, http.StatusOK, entry)
}

func (s *Server) patchPoc(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pocPathID(w, r)
	if !ok {
		return
	}
	var body struct {
		Enabled  *bool   `json:"enabled"`
		Verified *bool   `json:"verified"`
		Category *string `json:"category"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, pocSmallBodyMax)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	if body.Enabled == nil && body.Verified == nil && body.Category == nil {
		writeErr(w, http.StatusBadRequest, "没有要改的字段（enabled / verified / category）")
		return
	}
	entry, err := pg.SetPocFlags(r.Context(), id, db.PocFlags{Enabled: body.Enabled, Verified: body.Verified, Category: body.Category})
	if err != nil {
		writePocError(w, err)
		return
	}
	s.writePoc(w, r, http.StatusOK, entry)
}

func (s *Server) deletePoc(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pocPathID(w, r)
	if !ok {
		return
	}
	deleted, err := pg.DeletePoc(r.Context(), id)
	if err != nil {
		writePocError(w, err)
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "PoC 不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

// ---- 同步导入：上传与 JSON 条目 ----

type pocImportError struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

// pocImportOutcome 是一次导入（同步的一批，或目录导入任务到某一刻）的计数。
type pocImportOutcome struct {
	Inserted int              `json:"inserted"`
	Updated  int              `json:"updated"`
	Failed   int              `json:"failed"`
	Errors   []pocImportError `json:"errors"`
	Formats  map[string]int   `json:"formats,omitempty"` // 每种格式各解析了多少份文件
}

func newPocImportOutcome() *pocImportOutcome {
	return &pocImportOutcome{Errors: []pocImportError{}, Formats: map[string]int{}}
}

func (o *pocImportOutcome) fail(file string, err error) {
	o.Failed++
	if len(o.Errors) < pocImportErrorsMax {
		o.Errors = append(o.Errors, pocImportError{File: file, Error: err.Error()})
	}
}

// addFile 记一份已经入库完的素材。
func (o *pocImportOutcome) addFile(file, format string, inserted, updated, failed int, firstErr error) {
	if o.Formats == nil {
		o.Formats = map[string]int{}
	}
	o.Formats[format]++
	o.Inserted += inserted
	o.Updated += updated
	for ; failed > 0; failed-- {
		o.fail(file, firstErr)
	}
}

// importPocs 同步导入：multipart 上传（字段 files / file）或 JSON 条目（数组、{pocs:[...]}、单个对象）。
// 解析不了的文件逐个报出来，不中断整批。
func (s *Server) importPocs(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, pocImportBodyMax)
	out := newPocImportOutcome()
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		if err := r.ParseMultipartForm(pocImportMemMax); err != nil {
			writeErr(w, http.StatusBadRequest, "解析上传表单失败：请求超过 64 MB 或格式不对")
			return
		}
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll() //nolint:errcheck
		}
		headers := append([]*multipart.FileHeader{}, r.MultipartForm.File["files"]...)
		headers = append(headers, r.MultipartForm.File["file"]...)
		if len(headers) == 0 {
			writeErr(w, http.StatusBadRequest, "没有收到文件（表单字段应为 files）")
			return
		}
		if len(headers) > pocImportFilesMax {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("一次最多上传 %d 个文件，更多的用目录导入", pocImportFilesMax))
			return
		}
		for _, header := range headers {
			raw, err := readPocUpload(header)
			if err != nil {
				out.fail(header.Filename, err)
				continue
			}
			s.importPocMaterial(r.Context(), pg, out, header.Filename, func() (poc.ParseResult, error) {
				return poc.ParseUpload(header.Filename, raw)
			})
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "读请求体失败")
		return
	}
	reqs, err := parsePocJSONEntries(raw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(reqs) > pocImportEntriesMax {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("一次最多导入 %d 条，更多的分批或者用目录导入", pocImportEntriesMax))
		return
	}
	for i, req := range reqs {
		in := req.input()
		if in.Source == "" {
			in.Source = "json"
		}
		label := in.Name
		if strings.TrimSpace(label) == "" {
			label = fmt.Sprintf("第 %d 条", i+1)
		}
		s.importPocMaterial(r.Context(), pg, out, label, func() (poc.ParseResult, error) {
			return poc.ParseResult{Format: "json", Inputs: []poc.Input{in}}, nil
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// importPocMaterial 解析并入库一份素材，把结果记进 out。
func (s *Server) importPocMaterial(ctx context.Context, pg *db.DB, out *pocImportOutcome, file string, parse func() (poc.ParseResult, error)) {
	res, err := parse()
	if err != nil {
		out.fail(file, err)
		return
	}
	inserted, updated, failed, firstErr := pg.UpsertParsed(ctx, res)
	out.addFile(file, res.Format, inserted, updated, failed, firstErr)
}

// readPocUpload 读一个上传的文件，超过单条正文上限的报错而不是整个读进来。
func readPocUpload(header *multipart.FileHeader) ([]byte, error) {
	file, err := header.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, poc.MaxContentBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > poc.MaxContentBytes {
		return nil, fmt.Errorf("文件超过 %d 字节", poc.MaxContentBytes)
	}
	return raw, nil
}

func parsePocJSONEntries(raw []byte) ([]pocRequest, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("请求正文为空")
	}
	if trimmed[0] == '[' {
		var items []pocRequest
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, fmt.Errorf("条目数组不合法：%v", err)
		}
		return items, nil
	}
	var envelope struct {
		Pocs  []pocRequest `json:"pocs"`
		Items []pocRequest `json:"items"`
	}
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return nil, fmt.Errorf("请求体不是合法的 JSON：%v", err)
	}
	if len(envelope.Pocs) > 0 {
		return envelope.Pocs, nil
	}
	if len(envelope.Items) > 0 {
		return envelope.Items, nil
	}
	var single pocRequest
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, fmt.Errorf("请求体不是合法的 JSON：%v", err)
	}
	return []pocRequest{single}, nil
}
