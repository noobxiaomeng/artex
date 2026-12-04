package engagement

import "strings"

// Signals 是推导阶段进度需要的任务数据，由调用方从库里汇出来。
type Signals struct {
	Assets        int64 `json:"assets"`
	Facts         int64 `json:"facts"`
	SRCTriageDone bool  `json:"src_triage_done"` // 有一条 summary 含「SRC分诊完成」的事实
	Findings      int64 `json:"findings"`
	Confirmed     int64 `json:"confirmed"` // 状态是已确认 / 已修复一类的
	Evidenced     int64 `json:"evidenced"` // 带证据原文的
	Reported      int64 `json:"reported"`  // 带详细报告的
	Intents       int64 `json:"intents"`
	IntentDone    int64 `json:"intent_done"`
	GoalsMet      int64 `json:"goals_met"`
	GoalsTotal    int64 `json:"goals_total"`
	TaskTerminal  bool  `json:"task_terminal"`
}

// 闸门是怎么过的。ByNone 是还没过。
const (
	ByNone   = ""
	BySignal = "signal"
	ByManual = "manual"
)

// GateState 是一个闸门的推导结果。
type GateState struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Kind      string `json:"kind"`
	Manual    bool   `json:"manual"`
	When      string `json:"when,omitempty"`
	Criterion string `json:"criterion"`
	Passed    bool   `json:"passed"`
	By        string `json:"by"`
}

// StageState 是一个阶段的推导结果。Passed / Blocking 只数阻塞推进的闸门（审批类不算）。
type StageState struct {
	ID       string      `json:"id"`
	Name     string      `json:"name"`
	Short    string      `json:"short"`
	Intent   string      `json:"intent"`
	Box      string      `json:"box"`
	Budget   int         `json:"budget"`
	Gates    []GateState `json:"gates"`
	Done     bool        `json:"done"`
	Passed   int         `json:"passed"`
	Blocking int         `json:"blocking"`
}

// Progress 是一个任务的作战进度。CurrentIndex 是第一个没走完的阶段（都走完了就是最后一个）。
type Progress struct {
	Mode         string       `json:"mode"`
	ModeName     string       `json:"mode_name"`
	Stages       []StageState `json:"stages"`
	CurrentIndex int          `json:"current_index"`
	CurrentStage string       `json:"current_stage"`
	AllDone      bool         `json:"all_done"`
	Signals      Signals      `json:"signals"`
}

// Derive 按模式定义、任务数据和人工确认推导阶段进度。
//
// 人工确认（manual：闸门编号 → 过 / 没过）优先于数据条件：能人工确认的闸门，人可以先确认，
// 也可以在数据条件已满足时明确取消。审批类只认人工，也不计入阻塞——没人审批不该把整条线卡死。
func (m *Mode) Derive(sig Signals, manual map[string]bool) Progress {
	out := Progress{Mode: m.Key, ModeName: m.Name, Stages: make([]StageState, 0, len(m.Stages)), Signals: sig,
		CurrentIndex: len(m.Stages) - 1, AllDone: true}
	foundCurrent := false
	for i := range m.Stages {
		st := &m.Stages[i]
		state := StageState{ID: st.ID, Name: st.Name, Short: st.Short, Intent: st.Intent, Box: st.Box, Budget: st.Budget,
			Gates: make([]GateState, 0, len(st.Gates))}
		for _, g := range st.Gates {
			gs := GateState{ID: g.ID, Label: g.Label, Kind: g.Kind, Manual: g.Manual, When: g.When, Criterion: g.Criterion}
			blocking := g.Kind != "approval"
			switch decided, ok := manual[g.ID]; {
			case ok:
				gs.Passed, gs.By = decided, ByManual
			case g.when != nil:
				if gs.Passed = g.when(sig); gs.Passed {
					gs.By = BySignal
				}
			}
			if blocking {
				state.Blocking++
				if gs.Passed {
					state.Passed++
				}
			}
			state.Gates = append(state.Gates, gs)
		}
		state.Done = state.Passed == state.Blocking
		if !state.Done {
			out.AllDone = false
			if !foundCurrent {
				out.CurrentIndex, out.CurrentStage, foundCurrent = i, st.ID, true
			}
		}
		out.Stages = append(out.Stages, state)
	}
	if !foundCurrent {
		out.CurrentStage = out.Stages[len(out.Stages)-1].ID
	}
	return out
}

// WithStage 返回把当前阶段定成 stage 之后的进度（任务采纳了带 to_stage 的演进）。
// 各阶段自己过没过仍按数据算，只是「现在在哪」以人定的为准；阶段不存在时原样返回。
func (p Progress) WithStage(stage string) Progress {
	for i := range p.Stages {
		if p.Stages[i].ID == stage {
			p.CurrentIndex, p.CurrentStage = i, stage
			break
		}
	}
	return p
}

// Gate 找一个闸门：返回它所在阶段的下标、闸门定义和是否找到。
func (m *Mode) Gate(id string) (stageIndex int, gate Gate, ok bool) {
	for i := range m.Stages {
		for _, g := range m.Stages[i].Gates {
			if g.ID == id {
				return i, g, true
			}
		}
	}
	return 0, Gate{}, false
}

// AppendBrief 把作战简报追加到任务描述末尾；描述里已经有简报（或简报为空）就原样返回。
func AppendBrief(description, brief string) string {
	if brief == "" || strings.Contains(description, BriefMarker) {
		return description
	}
	return strings.TrimRight(description, " \t\r\n") + "\n\n" + brief + "\n"
}
