// Package engagement 是作战模式的单一事实源：7 个内置模式定义（modes/*.yaml）、作战简报、
// 阶段进度的推导。前端只读这里的定义，不再自己留一份。
//
// 模式管「怎么打」（阶段、闸门、演进、意图粒度），档位（taskprofile）管「能做什么」（硬约束）；
// 每个模式绑一个默认档位。本包不碰数据库：任务数据由调用方汇成 Signals 传进来。
package engagement

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Autumn-27/artex/taskprofile"
)

//go:embed modes/*.yaml
var definitionFS embed.FS

// BriefMarker 是作战简报第一段的标记；任务描述里已经有它就不再追加。
const BriefMarker = "【作战模式】"

// ModeSRC 是 SRC 漏洞挖掘模式。绑了它的任务在领取意图时有两条额外规则（分诊先行、同 URL 去重），
// 见 server/engine_engagement.go。
const ModeSRC = "src"

// TriageMarker 是分诊意图的标记：summary 里带它的意图在跑时，SRC 任务的 worker 不领别的活。
// 引擎与模式的第一步种子意图用的是同一个常量（有用例钉住）。
const TriageMarker = "【分诊】"

// SRCTriageDoneMarker 是「SRC 分诊完成」这条事实的标记：简报叫模型用 record_fact 记一条 summary 含它的
// 事实，进度推导（db.LoadEngagementSignals）按它判「有效 URL 已完成分类」这道闸门。两头用的是同一个
// 常量（有用例钉住）：改字只改这里，不然这道闸门会悄悄退化成只能人工过。
const SRCTriageDoneMarker = "SRC分诊完成"

var (
	boxes      = map[string]string{"black": "纯黑盒", "grey": "灰盒", "white": "白盒", "hybrid": "白加黑"}
	exposures  = map[string]string{"stealth": "隐蔽", "balanced": "均衡", "aggressive": "激进"}
	categories = map[string]string{"bounty": "漏洞赏金", "audit": "白盒审计", "offensive": "攻击模拟", "compliance": "合规评估", "lab": "靶场竞赛"}
	gateKinds  = map[string]bool{"artifact": true, "evidence": true, "approval": true, "signal": true}
	actions    = map[string]bool{"suggest": true, "auto": true}
)

// ErrUnknownMode 表示请求的模式不存在。
var ErrUnknownMode = errors.New("未知的作战模式")

// Mode 是一个作战模式。
type Mode struct {
	Key         string `yaml:"key" json:"key"`
	Order       int    `yaml:"order" json:"-"`
	Name        string `yaml:"name" json:"name"`
	Tagline     string `yaml:"tagline" json:"tagline"`
	Description string `yaml:"description" json:"description"`
	Category    string `yaml:"category" json:"category"`
	EntryBox    string `yaml:"entry_box" json:"entry_box"`
	TargetBox   string `yaml:"target_box" json:"target_box"`
	Exposure    string `yaml:"exposure" json:"exposure"`
	Profile     string `yaml:"profile" json:"profile"` // 默认档位
	URLList     bool   `yaml:"url_list" json:"url_list,omitempty"`
	// MinWorkers 是建任务表单里 Worker 数的默认下限：只用于预填，引擎不替人改并发。
	MinWorkers         int          `yaml:"min_workers" json:"min_workers,omitempty"`
	Fit                []string     `yaml:"fit" json:"fit"`
	Constraints        []Constraint `yaml:"constraints" json:"constraints"`
	Deliverables       []string     `yaml:"deliverables" json:"deliverables"`
	DefaultGoal        string       `yaml:"default_goal" json:"default_goal"`
	DefaultDescription string       `yaml:"default_description" json:"default_description"`
	SeedFirstIntent    bool         `yaml:"seed_first_intent" json:"seed_first_intent"`
	// FirstIntent 是开启种子意图时下发的「第一阶段第一步」；为空就回落到默认的种子意图。
	FirstIntent    string      `yaml:"first_intent" json:"first_intent,omitempty"`
	ExecutionNotes []Note      `yaml:"execution_notes" json:"execution_notes"`
	Stages         []Stage     `yaml:"stages" json:"stages"`
	Evolutions     []Evolution `yaml:"evolutions" json:"evolutions"`
	// Automation 是模式对平台自动化动作的取舍（覆盖度、自动派生会话）；不写 = 全开。
	Automation Automation `yaml:"automation" json:"automation"`
}

// Automation 是模式对平台自动化动作的取舍。整段不写、或某一项不写，都等于全开——已有的模式一个字不用改。
// 模式管「怎么打」，这里管「平台替人做哪些后续动作」；硬约束仍然归档位（taskprofile）。
type Automation struct {
	// Coverage 是建任务时「资产覆盖度」开关的默认值。竞赛类任务看的是解出多少题，不是资产覆盖率：
	// 关掉后不算覆盖度，也就不催覆盖（覆盖提醒只对开了这个开关的任务生效）。
	Coverage *bool `yaml:"coverage" json:"coverage,omitempty"`
	// AutoReview：任务要不要由平台自动派生会话。关掉后调度器的事件触发器（发现登记后的复测复核、按发现 / 目标
	// 触发的报告会话、定时整理等，凡是经 startTriggeredRun 的）都不为该任务起跑，水位照旧前移；人工补写报告不受影响。
	AutoReview *bool `yaml:"auto_review" json:"auto_review,omitempty"`
}

// Constraint 是模式的一条硬约束。deny 的进任务约束（task_constraints，planner 与 worker 的
// 系统提示最高优先级块）；must 只留在作战简报里——它说的是「必须做到什么」，放进任务约束会显示成
// 「允许的操作：…」，读起来别扭。
type Constraint struct {
	Kind string `yaml:"kind" json:"kind"` // deny | must
	Text string `yaml:"text" json:"text"`
}

// Note 是一条执行纪律。Profiles 非空时只在这些档位的简报里出现。
type Note struct {
	Text     string   `yaml:"text" json:"text"`
	Profiles []string `yaml:"profiles" json:"profiles,omitempty"`
}

// Stage 是一个阶段：带闸门的推进单元。
type Stage struct {
	ID           string   `yaml:"id" json:"id"`
	Name         string   `yaml:"name" json:"name"`
	Short        string   `yaml:"short" json:"short"`
	Intent       string   `yaml:"intent" json:"intent"`
	Box          string   `yaml:"box" json:"box"`
	Actions      []string `yaml:"actions" json:"actions"`
	Budget       int      `yaml:"budget" json:"budget"`
	Deliverables []string `yaml:"deliverables" json:"deliverables"`
	Gates        []Gate   `yaml:"gates" json:"gates"`
}

// Gate 是进入下一阶段前必须满足的闸门。
type Gate struct {
	ID     string `yaml:"id" json:"id"`
	Label  string `yaml:"label" json:"label"`
	Kind   string `yaml:"kind" json:"kind"`     // artifact | evidence | approval | signal
	Manual bool   `yaml:"manual" json:"manual"` // 能不能由人工确认
	// When 是数据条件（如 assets > 0 && intents > 0、src_triage_done）；为空就只能人工确认。
	// approval 类不写条件：只能人工过，也不阻塞阶段推进。
	When      string `yaml:"when" json:"when,omitempty"`
	Criterion string `yaml:"criterion" json:"criterion"`

	// when 是 When 编译后的求值函数，加载时生成，不序列化。
	when cond `yaml:"-" json:"-"`
}

// Evolution 是一条演进规则：命中信号后转入某个阶段 / 模式 / 盒型。
type Evolution struct {
	ID        string   `yaml:"id" json:"id"`
	Trigger   string   `yaml:"trigger" json:"trigger"`
	Signals   []string `yaml:"signals" json:"signals"`
	ToStage   string   `yaml:"to_stage" json:"to_stage,omitempty"`
	ToMode    string   `yaml:"to_mode" json:"to_mode,omitempty"`
	ToBox     string   `yaml:"to_box" json:"to_box,omitempty"`
	Action    string   `yaml:"action" json:"action"` // suggest | auto
	Rationale string   `yaml:"rationale" json:"rationale"`
}

// Meta 是前端画标签用的中文名。
type Meta struct {
	Boxes      map[string]string `json:"boxes"`
	Exposures  map[string]string `json:"exposures"`
	Categories map[string]string `json:"categories"`
}

// Set 是加载好的一组模式。
type Set struct {
	modes []*Mode
	byKey map[string]*Mode
}

// Load 读取并校验内置模式。定义写错（阶段编号重复、闸门条件不合法、演进指向不存在的东西、
// 档位不存在）在这里就报错，不带病启动。
func Load() (*Set, error) {
	return load(definitionFS, taskprofile.Keys())
}

func load(fsys fs.FS, profiles []string) (*Set, error) {
	knownProfiles := map[string]bool{}
	for _, p := range profiles {
		knownProfiles[p] = true
	}
	entries, err := fs.ReadDir(fsys, "modes")
	if err != nil {
		return nil, err
	}
	set := &Set{byKey: map[string]*Mode{}}
	orders := map[int]string{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		raw, err := fs.ReadFile(fsys, "modes/"+entry.Name())
		if err != nil {
			return nil, err
		}
		var mode Mode
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(&mode); err != nil {
			return nil, fmt.Errorf("作战模式 %s: %w", entry.Name(), err)
		}
		if err := set.validate(&mode, knownProfiles); err != nil {
			return nil, fmt.Errorf("作战模式 %s: %w", entry.Name(), err)
		}
		if other, taken := orders[mode.Order]; taken {
			return nil, fmt.Errorf("作战模式 %s: 展示顺序 %d 与 %s 重复", mode.Key, mode.Order, other)
		}
		orders[mode.Order] = mode.Key
		set.modes = append(set.modes, &mode)
		set.byKey[mode.Key] = &mode
	}
	sort.Slice(set.modes, func(a, b int) bool { return set.modes[a].Order < set.modes[b].Order })
	return set, set.finish()
}

func (s *Set) validate(mode *Mode, profiles map[string]bool) error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%s："+format, append([]any{mode.Key}, args...)...)
	}
	switch {
	case mode.Key == "" || mode.Name == "" || mode.Order <= 0:
		return bad("key、name、order 不能为空")
	case !known(categories, mode.Category):
		return bad("未知分类 %q", mode.Category)
	case !known(boxes, mode.EntryBox) || !known(boxes, mode.TargetBox):
		return bad("未知盒型 %q → %q", mode.EntryBox, mode.TargetBox)
	case !known(exposures, mode.Exposure):
		return bad("未知暴露强度 %q", mode.Exposure)
	case !profiles[mode.Profile]:
		return bad("默认档位 %q 不存在", mode.Profile)
	case len(mode.Stages) == 0:
		return bad("没有阶段")
	}
	if _, exists := s.byKey[mode.Key]; exists {
		return bad("key 重复")
	}
	stageIDs := map[string]bool{}
	gateIDs := map[string]bool{}
	for si := range mode.Stages {
		st := &mode.Stages[si]
		switch {
		case st.ID == "" || st.Name == "" || st.Short == "":
			return bad("阶段的 id、name、short 不能为空")
		case stageIDs[st.ID]:
			return bad("阶段 %s 重复", st.ID)
		case !known(boxes, st.Box):
			return bad("阶段 %s 的盒型 %q 未知", st.ID, st.Box)
		case st.Budget < 0:
			return bad("阶段 %s 的预算是负数", st.ID)
		case len(st.Gates) == 0:
			return bad("阶段 %s 没有闸门", st.ID)
		}
		stageIDs[st.ID] = true
		for gi := range st.Gates {
			g := &st.Gates[gi]
			switch {
			case g.ID == "" || g.Label == "":
				return bad("阶段 %s 有闸门缺 id 或 label", st.ID)
			case gateIDs[g.ID]:
				return bad("闸门 %s 重复", g.ID)
			case !gateKinds[g.Kind]:
				return bad("闸门 %s 的类型 %q 未知", g.ID, g.Kind)
			case g.Kind == "approval" && g.When != "":
				return bad("审批闸门 %s 不能带数据条件", g.ID)
			}
			if g.When != "" {
				fn, err := compileWhen(g.When)
				if err != nil {
					return bad("闸门 %s 的条件不合法：%v", g.ID, err)
				}
				g.when = fn
			}
			gateIDs[g.ID] = true
		}
	}
	for _, e := range mode.Evolutions {
		switch {
		case e.ID == "" || e.Trigger == "":
			return bad("演进缺 id 或 trigger")
		case !actions[e.Action]:
			return bad("演进 %s 的 action %q 未知", e.ID, e.Action)
		case e.ToStage == "" && e.ToMode == "":
			return bad("演进 %s 既没有 to_stage 也没有 to_mode", e.ID)
		case e.ToStage != "" && e.ToMode != "":
			return bad("演进 %s 的 to_stage 与 to_mode 只能有一个", e.ID)
		case e.ToStage != "" && !stageIDs[e.ToStage]:
			return bad("演进 %s 指向不存在的阶段 %s", e.ID, e.ToStage)
		case e.ToBox != "" && !known(boxes, e.ToBox):
			return bad("演进 %s 的目标盒型 %q 未知", e.ID, e.ToBox)
		}
	}
	for _, c := range mode.Constraints {
		if (c.Kind != "deny" && c.Kind != "must") || strings.TrimSpace(c.Text) == "" {
			return bad("硬约束的 kind 只能是 deny 或 must，且不能为空：%+v", c)
		}
	}
	for _, n := range mode.ExecutionNotes {
		for _, p := range n.Profiles {
			if !profiles[p] {
				return bad("执行说明引用了不存在的档位 %q", p)
			}
		}
	}
	// 演进指向别的模式的要等全部加载完再核对，见 finish。
	return nil
}

// finish 是全部模式加载完之后的跨文件校验：演进指向的模式要存在，且至少得有一个模式。
func (s *Set) finish() error {
	for _, mode := range s.modes {
		for _, e := range mode.Evolutions {
			if _, ok := s.byKey[e.ToMode]; e.ToMode != "" && !ok {
				return fmt.Errorf("作战模式 %s: 演进 %s 指向不存在的模式 %s", mode.Key, e.ID, e.ToMode)
			}
		}
	}
	if len(s.modes) == 0 {
		return errors.New("没有内置作战模式")
	}
	return nil
}

// List 按展示顺序返回全部模式。
func (s *Set) List() []*Mode { return s.modes }

// Get 按 key 取模式。
func (s *Set) Get(key string) (*Mode, bool) {
	m, ok := s.byKey[strings.TrimSpace(key)]
	return m, ok
}

// Meta 返回标签的中文名。
func (*Set) Meta() Meta {
	return Meta{Boxes: boxes, Exposures: exposures, Categories: categories}
}

// Stage 按 id 取阶段。
func (m *Mode) Stage(id string) (Stage, bool) {
	for _, st := range m.Stages {
		if st.ID == id {
			return st, true
		}
	}
	return Stage{}, false
}

// Evolution 按 id 取一条演进规则。
func (m *Mode) Evolution(id string) (Evolution, bool) {
	for _, e := range m.Evolutions {
		if e.ID == id {
			return e, true
		}
	}
	return Evolution{}, false
}

// CoverageDefault 是建任务时「资产覆盖度」开关的默认值；模式没表态（或任务没绑模式）就是开。
func (m *Mode) CoverageDefault() bool {
	return m == nil || m.Automation.Coverage == nil || *m.Automation.Coverage
}

// AutoReviewEnabled 报告本模式的任务要不要自动派生会话（复测复核、报告触发器）；
// 模式没表态（或任务没绑模式）就是要。
func (m *Mode) AutoReviewEnabled() bool {
	return m == nil || m.Automation.AutoReview == nil || *m.Automation.AutoReview
}

// BoxLabel / ExposureLabel / CategoryLabel 是枚举值的中文名；未知值原样返回。
func BoxLabel(box string) string    { return label(boxes, box) }
func ExposureLabel(v string) string { return label(exposures, v) }
func CategoryLabel(v string) string { return label(categories, v) }
func known(table map[string]string, v string) bool {
	_, ok := table[v]
	return ok
}

func label(table map[string]string, v string) string {
	if name, ok := table[v]; ok {
		return name
	}
	return v
}
