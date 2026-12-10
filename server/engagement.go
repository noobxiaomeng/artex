package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/engagement"
	"github.com/Autumn-27/artex/taskprofile"
)

// 作战模式的任务侧接线。模式定义只有后端一份（engagement 包，内嵌 YAML），前端只读。
//
// 建任务时选了模式：未知的 key 一律 400；没显式给档位就用模式自带的默认档位；作战简报拼进
// 任务描述（planner / worker 经起点事实每轮都看得到）；禁止类硬约束与任务同事务写进
// task_constraints；开了种子意图就下发该模式「第一阶段第一步」。
//
// 阶段进度不落库，每次按任务数据现算（engagement.Mode.Derive）。库里只存「人说过的话」——
// 闸门的人工确认、采纳过的演进——和最近一次推导的快照（任务列表的阶段徽章读它）。

var (
	// errNoEngagement 是任务没绑作战模式。
	errNoEngagement = errors.New("任务没有绑定作战模式")

	engagementSetOnce sync.Once
	engagementSet     *engagement.Set
)

// engagementModes 返回内置模式定义。定义内嵌在二进制里，全进程只有一份、只读；
// New 在启动时先装载校验一次，这里兜住没走过 New 的 Server（测试里直接拼字面量）。
func engagementModes() *engagement.Set {
	engagementSetOnce.Do(func() {
		set, err := engagement.Load()
		if err != nil {
			panic("作战模式定义加载失败: " + err.Error())
		}
		engagementSet = set
	})
	return engagementSet
}

// engagementModeOf 取任务绑定的模式：没绑（或 key 已不在内置定义里）返回 nil。
func engagementModeOf(t *Task) *engagement.Mode {
	key := t.engagementMode()
	if key == "" {
		return nil
	}
	mode, _ := engagementModes().Get(key)
	return mode
}

// taskDerivesConversations 报告平台要不要为这个任务自动派生会话：发现登记后的复测复核、按发现 / 目标
// 触发的报告会话。按任务所用作战模式的 automation.auto_review 判——没绑模式、或模式没表态，就是要。
// 人工补写报告不经这里（那是人点的）。没有任务号的触发（定时）照旧派生。
func (s *Server) taskDerivesConversations(taskID int64) bool {
	if taskID <= 0 || s.m == nil {
		return true
	}
	task, _ := s.m.Task(strconv.FormatInt(taskID, 10))
	return engagementModeOf(task).AutoReviewEnabled()
}

// 作战模式 key 与当前阶段是展示字段：阶段由作战接口与规划循环改写，列表/详情同时在读，
// 与档位展示字段共用一把锁。
func (t *Task) engagementMode() string {
	if t == nil {
		return ""
	}
	t.profileMu.RLock()
	defer t.profileMu.RUnlock()
	return t.EngagementMode
}

func (t *Task) engagementStage() string {
	if t == nil {
		return ""
	}
	t.profileMu.RLock()
	defer t.profileMu.RUnlock()
	return t.EngagementStage
}

func (t *Task) setEngagementStage(stage string) {
	if t == nil {
		return
	}
	t.profileMu.Lock()
	t.EngagementStage = stage
	t.profileMu.Unlock()
}

// modeDenyConstraints 把模式的禁止类硬约束变成随任务落库的任务约束。
func modeDenyConstraints(mode *engagement.Mode) []db.TaskConstraintInput {
	out := []db.TaskConstraintInput{}
	if mode == nil {
		return out
	}
	for _, text := range mode.DenyConstraints() {
		out = append(out, db.TaskConstraintInput{Kind: "deny", Text: text, Origin: "mode"})
	}
	return out
}

// inheritEngagement 让子任务沿用父任务的作战模式：模式带来的禁止项不能因为拆成了子任务就失效，自动化的默认值
// 也一样（CTF 竞赛不算资产覆盖度；调用方明说了的保留）。
// 返回拼了简报的描述；父任务没绑模式时什么都不改。子任务的档位照旧是通用档，简报也按通用档生成。
func inheritEngagement(parent *Task, description string, opts *db.TaskCreateOptions) string {
	mode := engagementModeOf(parent)
	if mode == nil {
		return description
	}
	opts.EngagementMode = mode.Key
	opts.Constraints = modeDenyConstraints(mode)
	if opts.CoverageEnabled == nil {
		coverage := mode.CoverageDefault()
		opts.CoverageEnabled = &coverage
	}
	return engagement.AppendBrief(description, engagementModes().Brief(mode, taskprofile.DefaultKey))
}

// taskDescriptionCore 是不带作战简报的任务描述：简报是建任务时拼在末尾的，
// 种子意图、日志这些只该拿用户原文的地方用它。
func taskDescriptionCore(t *Task) string {
	if t == nil {
		return ""
	}
	if i := strings.Index(t.Description, engagement.BriefMarker); i >= 0 {
		return strings.TrimSpace(t.Description[:i])
	}
	return t.Description
}

// engagementModeDTO 是模式定义加上两样派生物：阶段路线，和按档位生成的作战简报（列表里不带）。
type engagementModeDTO struct {
	*engagement.Mode
	Route           string   `json:"route"`
	Brief           string   `json:"brief,omitempty"`
	DenyConstraints []string `json:"deny_constraints"`
}

type engagementModesDTO struct {
	Modes []engagementModeDTO `json:"modes"`
	Meta  engagement.Meta     `json:"meta"`
}

func newEngagementModeDTO(mode *engagement.Mode, brief string) engagementModeDTO {
	return engagementModeDTO{Mode: mode, Route: mode.Route(), Brief: brief, DenyConstraints: mode.DenyConstraints()}
}

// taskEngagementDTO 是一个任务的作战状态。Evolutions 列出模式的全部演进规则，
// AdoptedAt 非空表示这个任务采纳过。
type taskEngagementDTO struct {
	TaskID        string                       `json:"task_id"`
	Mode          string                       `json:"mode"`
	ModeName      string                       `json:"mode_name"`
	StageOverride string                       `json:"stage_override,omitempty"` // 采纳过带 to_stage 的演进后，当前阶段以它为准
	Progress      engagement.Progress          `json:"progress"`
	ManualGates   map[string]bool              `json:"manual_gates"`
	Evolutions    []taskEngagementEvolutionDTO `json:"evolutions"`
}

type taskEngagementEvolutionDTO struct {
	engagement.Evolution
	AdoptedAt string `json:"adopted_at,omitempty"` // RFC3339；空 = 没采纳过
}

// taskEngagementView 是一次推导出来的完整作战状态。
type taskEngagementView struct {
	mode     *engagement.Mode
	state    db.TaskEngagement
	progress engagement.Progress
}

func (v taskEngagementView) dto(t *Task) taskEngagementDTO {
	adopted := map[string]time.Time{}
	for _, rec := range v.state.Evolutions {
		adopted[rec.ID] = rec.At
	}
	evolutions := make([]taskEngagementEvolutionDTO, 0, len(v.mode.Evolutions))
	for _, evo := range v.mode.Evolutions {
		dto := taskEngagementEvolutionDTO{Evolution: evo}
		if at, ok := adopted[evo.ID]; ok {
			dto.AdoptedAt = rfc3339(at)
		}
		evolutions = append(evolutions, dto)
	}
	return taskEngagementDTO{
		TaskID:        t.ID,
		Mode:          v.mode.Key,
		ModeName:      v.mode.Name,
		StageOverride: v.state.StageOverride,
		Progress:      v.progress,
		ManualGates:   v.state.ManualGates,
		Evolutions:    evolutions,
	}
}

// syncTaskEngagement 重算一个任务的作战进度并落库：读人工确认与阶段覆盖 → 汇任务数据 → 推导 →
// 存快照，并把当前阶段同步到内存句柄（任务列表的阶段徽章读它）。没绑模式回 errNoEngagement。
func syncTaskEngagement(ctx context.Context, pg *db.DB, t *Task) (taskEngagementView, error) {
	view, err := loadEngagementView(ctx, pg, t)
	if err != nil {
		return taskEngagementView{}, err
	}
	if err := pg.SaveEngagementSnapshot(ctx, taskNumber(t), view.progress); err != nil {
		return taskEngagementView{}, err
	}
	t.setEngagementStage(view.progress.CurrentStage)
	return view, nil
}

// loadEngagementView 只读推导一次作战进度：不落快照、不改内存里的阶段徽章。
// 没绑模式回 errNoEngagement。
func loadEngagementView(ctx context.Context, pg *db.DB, t *Task) (taskEngagementView, error) {
	mode := engagementModeOf(t)
	if mode == nil {
		return taskEngagementView{}, errNoEngagement
	}
	id := taskNumber(t)
	state, err := pg.GetTaskEngagement(ctx, id)
	if err != nil {
		return taskEngagementView{}, err
	}
	signals, err := pg.LoadEngagementSignals(ctx, id, t.ExpID)
	if err != nil {
		return taskEngagementView{}, err
	}
	signals.TaskTerminal = db.IsTerminal(t.lifecycleSnapshot().Status)
	progress := mode.Derive(signals, state.ManualGates).WithStage(state.StageOverride)
	return taskEngagementView{mode: mode, state: state, progress: progress}, nil
}

// taskNumber 是任务在库里的数字 id。Manager 里的任务都来自库里的行，id 一定是数字。
func taskNumber(t *Task) int64 {
	id, _ := strconv.ParseInt(t.ID, 10, 64)
	return id
}

// refreshEngagement 每轮规划之后刷一次作战进度快照：任务列表的阶段徽章不用等有人打开作战页。
// 没绑模式的任务只读一次内存字段就返回。
func (e *Engine) refreshEngagement(t *Task) {
	if t.engagementMode() == "" || e.profileDB() == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := syncTaskEngagement(ctx, e.profileDB(), t); err != nil {
		log.Printf("[engagement] task %s 刷新作战进度失败: %v", t.ID, err)
	}
}

// engagementStatusTimeout 是注入查询的独立超时：planner 的 ctx 可能挂很久，
// 5 条只读查询不能无限等连接池（上限 32）。
var engagementStatusTimeout = 5 * time.Second

// engagementStatusLoader 包一层 loadEngagementView，仅测试可替换以计数/注入错误，
// 用来证明「非作战任务零 DB 读取」。
var engagementStatusLoader = func(ctx context.Context, pg *db.DB, t *Task) (taskEngagementView, error) {
	return loadEngagementView(ctx, pg, t)
}

// engagementStatusMax 是阶段状态段的字数上限（rune）。环境变量进程启动时读一次：
// ARTEX_ENGAGEMENT_STATUS_MAX，0 = 关闭注入，非法/负数回落默认值。
func engagementStatusMax() int {
	if v, err := strconv.Atoi(os.Getenv("ARTEX_ENGAGEMENT_STATUS_MAX")); err == nil && v >= 0 {
		return v
	}
	return engagement.DefaultStatusMax
}

// engagementStatusLine 给 planner 本轮准备一段阶段状态文字；不注入时返回 ""。
//
// 零开销：先同步读内存里的模式字段（profileMu.RLock）——没绑模式 / pg 为 nil / max<=0
// 都立即返回，不调 loader、不读库。绑了模式才走 loader + StatusHint，查询带独立超时。
// 读库或推导出错只记一行日志并返回 ""：这是增强，不是安全闸门，不阻断本轮
// （与档位装载失败「拒绝本轮」相反）。
func engagementStatusLine(ctx context.Context, pg *db.DB, t *Task, max int) string {
	if t.engagementMode() == "" || pg == nil || max <= 0 {
		return ""
	}
	qctx, cancel := context.WithTimeout(ctx, engagementStatusTimeout)
	defer cancel()
	view, err := engagementStatusLoader(qctx, pg, t)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			log.Printf("[engagement] task %s 推导阶段状态失败（本轮不注入）: %v", t.ID, err)
		}
		return ""
	}
	return engagement.StatusHint(view.progress, max)
}

// withEngagementStatus 在不改变档位语义的前提下给 planner 本轮 ctx 挂阶段状态。
// 只用在普通规划轮（终局轮不注入）；失败只记日志。
func (e *Engine) withEngagementStatus(ctx context.Context, t *Task) context.Context {
	if line := engagementStatusLine(ctx, e.profileDB(), t, engagementStatusMax()); line != "" {
		return agent.WithEngagementStatus(ctx, line)
	}
	return ctx
}

func (s *Server) listEngagementModes(w http.ResponseWriter, _ *http.Request) {
	set := engagementModes()
	modes := make([]engagementModeDTO, 0, len(set.List()))
	for _, mode := range set.List() {
		modes = append(modes, newEngagementModeDTO(mode, ""))
	}
	writeJSON(w, http.StatusOK, engagementModesDTO{Modes: modes, Meta: set.Meta()})
}

// getEngagementMode 返回一个模式的定义；?profile= 指定按哪个档位生成简报，默认是模式自带的档位。
func (s *Server) getEngagementMode(w http.ResponseWriter, r *http.Request) {
	mode, ok := engagementModes().Get(r.PathValue("key"))
	if !ok {
		writeErr(w, http.StatusNotFound, engagement.ErrUnknownMode.Error())
		return
	}
	profile := strings.TrimSpace(r.URL.Query().Get("profile"))
	if profile == "" {
		profile = mode.Profile
	}
	if !slices.Contains(taskprofile.Keys(), profile) {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("任务档位 %q 无效", profile))
		return
	}
	writeJSON(w, http.StatusOK, newEngagementModeDTO(mode, engagementModes().Brief(mode, profile)))
}

func (s *Server) taskEngagement(w http.ResponseWriter, r *http.Request) {
	t, pg, ok := s.engagementTask(w, r)
	if !ok {
		return
	}
	s.writeTaskEngagement(w, r, pg, t)
}

// writeTaskEngagement 重算进度并返回任务的作战状态；没绑模式回 404。
func (s *Server) writeTaskEngagement(w http.ResponseWriter, r *http.Request, pg *db.DB, t *Task) {
	view, err := syncTaskEngagement(r.Context(), pg, t)
	if errors.Is(err, errNoEngagement) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, view.dto(t))
}

// engagementMutationMaxBody 是人工确认闸门、采纳演进这两个写接口的请求体上限：正文只有一两个短字段。
const engagementMutationMaxBody = 64 << 10

// decodeEngagementMutation 读一个小 JSON 请求体；超过上限回 413，不是 JSON 回 400。
func decodeEngagementMutation(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, engagementMutationMaxBody)
	if err := decode(r, v); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		}
		return false
	}
	return true
}

// putEngagementGate 记下人对一个闸门的确认：passed 省略表示撤回这条人工记录，回到按数据判定。
// 只有定义里标了能人工确认的闸门（含审批）可以改；按数据判定的改不了。
func (s *Server) putEngagementGate(w http.ResponseWriter, r *http.Request) {
	t, pg, ok := s.engagementTask(w, r)
	if !ok {
		return
	}
	var req struct {
		GateID string `json:"gate_id"`
		Passed *bool  `json:"passed"`
	}
	if !decodeEngagementMutation(w, r, &req) {
		return
	}
	mode := s.requireEngagement(w, t)
	if mode == nil {
		return
	}
	_, gate, found := mode.Gate(strings.TrimSpace(req.GateID))
	switch {
	case !found:
		writeErr(w, http.StatusBadRequest, "闸门不存在")
		return
	case !gate.Manual:
		writeErr(w, http.StatusBadRequest, "这个闸门按数据判定，不能人工确认")
		return
	}
	id := taskNumber(t)
	if err := pg.SetEngagementGate(r.Context(), id, gate.ID, req.Passed); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeTaskEngagement(w, r, pg, t)
}

// clearEngagementGates 清掉全部人工确认，回到纯按数据判定。
func (s *Server) clearEngagementGates(w http.ResponseWriter, r *http.Request) {
	t, pg, ok := s.engagementTask(w, r)
	if !ok {
		return
	}
	if s.requireEngagement(w, t) == nil {
		return
	}
	id := taskNumber(t)
	if err := pg.ClearEngagementGates(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeTaskEngagement(w, r, pg, t)
}

// adoptEngagementEvolution 记下一次采纳的演进。带 to_stage 的会把任务的当前阶段定成它；
// 带 to_mode 的只记录——它建议的是「换个模式另起任务」，不改这个任务。
func (s *Server) adoptEngagementEvolution(w http.ResponseWriter, r *http.Request) {
	t, pg, ok := s.engagementTask(w, r)
	if !ok {
		return
	}
	var req struct {
		EvolutionID string `json:"evolution_id"`
	}
	if !decodeEngagementMutation(w, r, &req) {
		return
	}
	mode := s.requireEngagement(w, t)
	if mode == nil {
		return
	}
	evo, found := mode.Evolution(strings.TrimSpace(req.EvolutionID))
	if !found {
		writeErr(w, http.StatusBadRequest, "演进规则不存在")
		return
	}
	id := taskNumber(t)
	record := db.EvolutionRecord{ID: evo.ID, At: time.Now(), ToStage: evo.ToStage, ToMode: evo.ToMode}
	if err := pg.AddEngagementEvolution(r.Context(), id, record); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeTaskEngagement(w, r, pg, t)
}

// engagementTask 取路径上的任务与库句柄；任一步不成都已经写好响应。
func (s *Server) engagementTask(w http.ResponseWriter, r *http.Request) (*Task, *db.DB, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return nil, nil, false
	}
	pg := s.pg(w)
	if pg == nil {
		return nil, nil, false
	}
	return t, pg, true
}

// requireEngagement 取任务绑定的模式；没绑时已经写好 404，返回 nil。
func (s *Server) requireEngagement(w http.ResponseWriter, t *Task) *engagement.Mode {
	mode := engagementModeOf(t)
	if mode == nil {
		writeErr(w, http.StatusNotFound, errNoEngagement.Error())
		return nil
	}
	return mode
}
