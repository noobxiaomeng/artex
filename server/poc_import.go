package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/poc"
)

// PoC 库的目录导入：请求路径的限制、异步任务的登记与执行体。条目的接口与同步导入在 pocs.go。
//
//	POST   /api/pocs/import-dir          异步：导入根目录里的一个目录，立刻回任务号
//	GET    /api/pocs/import-jobs[/{id}]  任务列表与单个任务
//	DELETE /api/pocs/import-jobs/{id}    在跑的取消；已结束的从列表里删掉
//
// 这是唯一读服务器本地文件的入口，只认 config.PocImportDirs() 里的根目录，靠两道闸：
//   - 请求时：路径必须在某个根目录里面，而且从根目录到它逐级都不是符号链接 / 目录联接（resolvePocImportDir）；
//   - 读的时候：一律经过以根目录为界的 os.Root（runPocImport）。
//
// 同一时间只跑一个任务。任务只在内存里，进程重启就没了；导入按身份幂等，重跑一遍即可。

const (
	pocImportHistory = 20 // 留多少条已结束的任务给列表接口查；在跑的不计
	pocImportPathMax = 4096

	pocImportRunning   = "running"
	pocImportDone      = "done"
	pocImportCancelled = "cancelled"
	pocImportFailed    = "failed"
)

// pocImportMaxFiles 是一次目录导入最多解析多少个文件；碰到上限就停，并在结果里标 truncated。
// 写成变量只为用例能把它调小。
var pocImportMaxFiles = 20000

var errPocImportBusy = errors.New("a poc directory import is already running")

// ---- 目录导入：路径限制 ----

// resolvePocImportDir 判断请求里的 path 能不能导入：它必须是 roots 里某一个根目录本身、或根目录里面的一个
// 存在的真实目录，而且从根目录到它这一路上不能有符号链接或目录联接（见 dirWithoutLinks）。
// 返回命中的根目录，和目标在根目录里的相对路径（根目录本身是 "."）。
func resolvePocImportDir(roots []string, raw string) (root, rel string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > pocImportPathMax || strings.ContainsRune(raw, 0) {
		return "", "", errors.New("path 不能为空，也不能超过 4096 个字符")
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", "", fmt.Errorf("路径无效：%v", err)
	}
	var insideErr error
	for _, configured := range roots {
		rel, err := filepath.Rel(configured, abs)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue // 不在这个根目录里
		}
		if err := dirWithoutLinks(configured, rel); err == nil {
			return configured, rel, nil
		} else if insideErr == nil {
			// 在这个根目录里但过不了检查：记下原因，别的根目录也收不了时好把具体原因报出来。
			insideErr = err
		}
	}
	if insideErr != nil {
		return "", "", insideErr
	}
	return "", "", errors.New("path 不在允许导入的根目录内（见 GET /api/pocs/import-roots）")
}

// dirWithoutLinks 从根目录往下逐级看到目标：到目标为止的每一级都不能是符号链接、目录联接或别的重解析点，
// 目标本身必须是目录。
//
// 逐级看，而不是「解析完再比」：filepath.EvalSymlinks 在 Windows 上不解析目录联接（实测 Go 1.27，联接原样返回），
// 「根目录里的一个联接、指到根目录外」会因此通过；os.Lstat 认得出它（报成 irregular）。就算这里漏了，
// 读文件时还有 os.Root 挡着（runPocImport）。根目录自己是不是联接不管：那是运维配的，联接指到哪儿，哪儿就是根目录。
func dirWithoutLinks(root, rel string) error {
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		return errors.New("目录不存在或读不了")
	}
	if rel == "." {
		return nil
	}
	path := root
	parts := strings.Split(rel, string(filepath.Separator))
	for i, part := range parts {
		path = filepath.Join(path, part)
		info, err := os.Lstat(path)
		if err != nil {
			return errors.New("目录不存在或读不了")
		}
		if info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			return fmt.Errorf("路径里有符号链接或目录联接（%s）：只能导入真实的目录", filepath.Join(parts[:i+1]...))
		}
		if !info.IsDir() {
			return errors.New("path 必须是目录")
		}
	}
	return nil
}

// ---- 目录导入：异步任务 ----

// pocImportJob 是一次目录导入。计数与状态只在 pocImportMu 里改，接口读到的永远是某一刻的完整快照。
type pocImportJob struct {
	id, root, rel, path string
	state               string
	startedAt           time.Time
	finishedAt          *time.Time
	errText, current    string
	scanned, files      int
	truncated           bool
	out                 pocImportOutcome
	seq                 uint64
	ctx                 context.Context
	cancel              context.CancelFunc
}

// pocImportJobView 是任务接口的返回形状。
type pocImportJobView struct {
	ID         string     `json:"id"`
	Path       string     `json:"path"`
	State      string     `json:"state"`   // running | done | cancelled | failed
	Scanned    int        `json:"scanned"` // 看过的文件（含跳过的）
	Files      int        `json:"files"`   // 实际解析的
	Truncated  bool       `json:"truncated"`
	Current    string     `json:"current,omitempty"` // 正在处理的文件
	Error      string     `json:"error,omitempty"`   // 任务级的失败原因
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	pocImportOutcome
}

// pocImportRunner 是目录导入的执行体，在自己的协程里跑；跑完把任务标成终态。
// 做成参数是为了用例能换成一个受控的桩。
type pocImportRunner func(job *pocImportJob)

// startPocImport 登记一个目录导入任务并交给 run。同一时间只跑一个：上一个还没退出就回 errPocImportBusy。
func (s *Server) startPocImport(root, rel string, run pocImportRunner) (*pocImportJob, error) {
	ctx, cancel := context.WithCancel(context.Background())
	job := &pocImportJob{root: root, rel: rel, path: filepath.Join(root, rel), state: pocImportRunning, startedAt: time.Now(),
		ctx: ctx, cancel: cancel, out: *newPocImportOutcome()}
	s.pocImportMu.Lock()
	if s.pocImportActive {
		s.pocImportMu.Unlock()
		cancel()
		return nil, errPocImportBusy
	}
	s.pocImportSeq++
	job.seq = s.pocImportSeq
	job.id = "poc-import-" + strconv.FormatUint(job.seq, 10)
	if s.pocImportJobs == nil {
		s.pocImportJobs = map[string]*pocImportJob{}
	}
	s.pocImportJobs[job.id] = job
	s.pocImportActive = true
	s.pocImportMu.Unlock()

	go func() {
		// 执行体崩了也要把位置让出来，并把任务标成失败；否则之后的导入永远 409。
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[pocs] 目录导入崩了（%s）：%v", job.path, r)
				s.endPocImport(job, pocImportFailed, fmt.Sprint(r))
			}
			s.pocImportExited(job)
		}()
		run(job)
	}()
	return job, nil
}

// endPocImport 把任务标成终态。已经被取消的不改回去：取消接口在执行体退出前就把状态定了。
func (s *Server) endPocImport(job *pocImportJob, state, errText string) {
	s.pocImportMu.Lock()
	defer s.pocImportMu.Unlock()
	if job.state != pocImportRunning {
		return
	}
	now := time.Now()
	job.state, job.errText, job.finishedAt, job.current = state, errText, &now, ""
}

// pocImportExited 是执行体退出的收尾：放开「同一时间只跑一个」的位置，并把已结束的旧任务清到上限以内。
func (s *Server) pocImportExited(job *pocImportJob) {
	s.pocImportMu.Lock()
	defer s.pocImportMu.Unlock()
	s.pocImportActive = false
	done := []*pocImportJob{}
	for _, j := range s.pocImportJobs {
		if j.state != pocImportRunning {
			done = append(done, j)
		}
	}
	if len(done) <= pocImportHistory {
		return
	}
	sort.Slice(done, func(a, b int) bool { return done[a].seq < done[b].seq })
	for _, j := range done[:len(done)-pocImportHistory] {
		delete(s.pocImportJobs, j.id)
	}
}

// recordPocImport 在锁里改任务的进度。锁里只做赋值：不读文件、不碰数据库。
func (s *Server) recordPocImport(job *pocImportJob, fn func(*pocImportJob)) {
	s.pocImportMu.Lock()
	fn(job)
	s.pocImportMu.Unlock()
}

// pocImportViewLocked 是任务的一份快照（调用方持锁）。错误清单与格式分布各复制一份，不与执行体共用。
func pocImportViewLocked(job *pocImportJob) pocImportJobView {
	return pocImportJobView{
		ID: job.id, Path: job.path, State: job.state, Scanned: job.scanned, Files: job.files, Truncated: job.truncated,
		Current: job.current, Error: job.errText, StartedAt: job.startedAt, FinishedAt: job.finishedAt,
		pocImportOutcome: pocImportOutcome{
			Inserted: job.out.Inserted, Updated: job.out.Updated, Failed: job.out.Failed,
			Errors:  append([]pocImportError{}, job.out.Errors...),
			Formats: maps.Clone(job.out.Formats),
		},
	}
}

func (s *Server) importPocDir(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var body struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, pocSmallBodyMax)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	root, rel, err := resolvePocImportDir(config.PocImportDirs(), body.Path)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	job, err := s.startPocImport(root, rel, s.runPocImport)
	if errors.Is(err, errPocImportBusy) {
		writeErr(w, http.StatusConflict, "已有目录导入在跑：等它结束，或先取消它")
		return
	}
	if err != nil {
		writePocError(w, err)
		return
	}
	s.pocImportMu.Lock()
	view := pocImportViewLocked(job)
	s.pocImportMu.Unlock()
	writeJSON(w, http.StatusAccepted, view)
}

func (s *Server) listPocImportJobs(w http.ResponseWriter, _ *http.Request) {
	s.pocImportMu.Lock()
	defer s.pocImportMu.Unlock()
	jobs := make([]*pocImportJob, 0, len(s.pocImportJobs))
	for _, job := range s.pocImportJobs {
		jobs = append(jobs, job)
	}
	// 在跑的在前，其余新的在前。
	sort.Slice(jobs, func(a, b int) bool {
		if (jobs[a].state == pocImportRunning) != (jobs[b].state == pocImportRunning) {
			return jobs[a].state == pocImportRunning
		}
		return jobs[a].seq > jobs[b].seq
	})
	views := make([]pocImportJobView, 0, len(jobs))
	for _, job := range jobs {
		views = append(views, pocImportViewLocked(job))
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": views})
}

func (s *Server) getPocImportJob(w http.ResponseWriter, r *http.Request) {
	s.pocImportMu.Lock()
	job := s.pocImportJobs[r.PathValue("id")]
	var view pocImportJobView
	if job != nil {
		view = pocImportViewLocked(job)
	}
	s.pocImportMu.Unlock()
	if job == nil {
		writeErr(w, http.StatusNotFound, "没有这个导入任务")
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// cancelPocImportJob：在跑的取消（状态立刻定下来，执行体在下一个文件前退出）；已结束的从列表里删掉。
func (s *Server) cancelPocImportJob(w http.ResponseWriter, r *http.Request) {
	s.pocImportMu.Lock()
	job := s.pocImportJobs[r.PathValue("id")]
	if job == nil {
		s.pocImportMu.Unlock()
		writeErr(w, http.StatusNotFound, "没有这个导入任务")
		return
	}
	if job.state != pocImportRunning {
		delete(s.pocImportJobs, job.id)
		s.pocImportMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"deleted": job.id})
		return
	}
	job.cancel()
	now := time.Now()
	job.state, job.finishedAt, job.current = pocImportCancelled, &now, ""
	view := pocImportViewLocked(job)
	s.pocImportMu.Unlock()
	writeJSON(w, http.StatusOK, view)
}

// ---- 目录导入：执行体 ----

// runPocImport 是目录导入的执行体：以配置的根目录为界打开一个 os.Root，从目标目录开始走，
// 每个文件都经这个 Root 读。这是路径检查之外的第二道闸：就算前缀比对有疏漏，也读不到根目录外面去。
func (s *Server) runPocImport(job *pocImportJob) {
	if err := s.walkPocImportDir(job); err != nil {
		s.endPocImport(job, pocImportFailed, err.Error())
		return
	}
	s.endPocImport(job, pocImportDone, "")
}

var errPocImportStop = errors.New("poc import file limit reached")

func (s *Server) walkPocImportDir(job *pocImportJob) error {
	root, err := os.OpenRoot(job.root)
	if err != nil {
		return fmt.Errorf("打不开根目录：%w", err)
	}
	defer func() { _ = root.Close() }()
	fsys := root.FS()
	start := filepath.ToSlash(job.rel)
	pg := s.m.pg
	err = fs.WalkDir(fsys, start, func(path string, d fs.DirEntry, walkErr error) error {
		if job.ctx.Err() != nil {
			return job.ctx.Err() // 取消了
		}
		if walkErr != nil {
			// 这一项读不了（没权限、是个进不去的链接）：记一笔，继续走。
			s.recordPocImport(job, func(j *pocImportJob) { j.out.fail(path, walkErr) })
			return nil
		}
		if path == start {
			return nil
		}
		name := filepath.Base(path)
		if d.IsDir() {
			if poc.SkipDir(name) {
				return fs.SkipDir
			}
			return nil
		}
		// 只要普通文件：符号链接、目录联接（Windows 上报成 irregular）和设备文件都不进。
		if !d.Type().IsRegular() {
			return nil
		}
		s.recordPocImport(job, func(j *pocImportJob) { j.scanned++; j.current = path })
		if strings.HasPrefix(name, ".") || poc.BinaryExt(filepath.Ext(name)) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() == 0 {
			return nil
		}
		s.pocImportMu.Lock()
		reached := job.files >= pocImportMaxFiles
		if reached {
			job.truncated = true
		}
		s.pocImportMu.Unlock()
		if reached {
			return errPocImportStop
		}
		s.importPocFile(job, pg, fsys, path, info.Size())
		return nil
	})
	switch {
	case errors.Is(err, errPocImportStop), errors.Is(err, context.Canceled):
		return nil
	case err != nil:
		return fmt.Errorf("走目录 %s 失败：%w", job.path, err)
	}
	return nil
}

// importPocFile 读一个文件、解析、入库，并把这一份的结果记进任务。
func (s *Server) importPocFile(job *pocImportJob, pg *db.DB, fsys fs.FS, path string, size int64) {
	rel := filepath.FromSlash(path)
	raw, err := readPocImportFile(fsys, path, size)
	if err == nil {
		var res poc.ParseResult
		if res, err = poc.ParseDirFile(job.root, rel, raw); err == nil {
			inserted, updated, failed, firstErr := pg.UpsertParsed(job.ctx, res)
			s.recordPocImport(job, func(j *pocImportJob) {
				j.files++
				j.out.addFile(rel, res.Format, inserted, updated, failed, firstErr)
			})
			return
		}
	}
	s.recordPocImport(job, func(j *pocImportJob) {
		j.files++
		j.out.fail(rel, err)
	})
}

// readPocImportFile 经 Root 读一个文件；超过单条正文上限的只读到上限就停，不整个读进来。
func readPocImportFile(fsys fs.FS, path string, size int64) ([]byte, error) {
	if size > poc.MaxContentBytes {
		return nil, fmt.Errorf("文件超过 %d 字节", poc.MaxContentBytes)
	}
	file, err := fsys.Open(path)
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
