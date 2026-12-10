package engagement

import (
	"reflect"
	"strings"
	"testing"
)

func builtinMode(t *testing.T, key string) *Mode {
	t.Helper()
	set, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	m, ok := set.Get(key)
	if !ok {
		t.Fatalf("没有内置模式 %s", key)
	}
	return m
}

// 用 SRC 模式走一遍：阶段按闸门推进，审批不阻塞，人工确认优先于数据。
func TestDeriveProgress(t *testing.T) {
	src := builtinMode(t, "src")
	gate := func(p Progress, id string) GateState {
		t.Helper()
		for _, st := range p.Stages {
			for _, g := range st.Gates {
				if g.ID == id {
					return g
				}
			}
		}
		t.Fatalf("没有闸门 %s", id)
		return GateState{}
	}

	// 什么都没有：停在第一阶段，当前阶段是清单解析。
	p := src.Derive(Signals{}, nil)
	if p.CurrentIndex != 0 || p.CurrentStage != "src-intake" || p.AllDone || p.Stages[0].Done || p.Mode != "src" || p.ModeName != "SRC 漏洞挖掘" {
		t.Fatalf("空数据：%+v", p)
	}
	if g := gate(p, "src-intake-read"); g.Passed || g.By != ByNone {
		t.Fatalf("空数据时清单闸门不应通过：%+v", g)
	}

	// 有了资产：清单阶段过；分诊阶段的两道闸门靠「SRC分诊完成」这条事实。
	p = src.Derive(Signals{Assets: 2}, nil)
	if !p.Stages[0].Done || p.CurrentStage != "src-triage" {
		t.Fatalf("有资产：%+v", p.Stages)
	}
	if g := gate(p, "src-triage-classified"); g.Passed || !g.Manual || g.When != "src_triage_done" {
		t.Fatalf("分诊闸门：%+v", g)
	}
	p = src.Derive(Signals{Assets: 2, SRCTriageDone: true}, nil)
	if !p.Stages[1].Done || p.CurrentStage != "src-recon" {
		t.Fatalf("分诊完成：%+v", p.Stages)
	}
	if g := gate(p, "src-triage-ordered"); !g.Passed || g.By != BySignal {
		t.Fatalf("应由数据判定通过：%+v", g)
	}

	// 分诊没做完，但人确认了「已分类」：按人工算过；两道都确认才过整个阶段。
	p = src.Derive(Signals{Assets: 2}, map[string]bool{"src-triage-classified": true})
	if gate(p, "src-triage-classified").By != ByManual || p.Stages[1].Done {
		t.Fatalf("人工确认一道：%+v", p.Stages[1])
	}
	// 数据条件已满足，但人明确取消：按没过算。
	p = src.Derive(Signals{Assets: 2, SRCTriageDone: true}, map[string]bool{"src-triage-classified": false})
	if gate(p, "src-triage-classified").Passed || p.Stages[1].Done {
		t.Fatalf("人工取消：%+v", p.Stages[1])
	}

	// 侦察阶段的审批闸门（同 URL 不重复并发）只能人工过，也不阻塞：数据条件一满足阶段就算走完。
	p = src.Derive(Signals{Assets: 2, SRCTriageDone: true, Findings: 1}, nil)
	serial := gate(p, "src-recon-serial")
	if serial.Kind != "approval" || serial.Passed || p.Stages[2].Blocking != 1 || !p.Stages[2].Done || p.CurrentStage != "src-verify" {
		t.Fatalf("审批不阻塞：%+v stage=%+v", serial, p.Stages[2])
	}
	p = src.Derive(Signals{Assets: 2, SRCTriageDone: true, Findings: 1}, map[string]bool{"src-recon-serial": true})
	if g := gate(p, "src-recon-serial"); !g.Passed || g.By != ByManual {
		t.Fatalf("审批由人工过：%+v", g)
	}

	// 最后一段：队列没处理完（还有意图没结束）时走不完；人确认「队列全部处理完」才算完。
	partial := Signals{Assets: 2, SRCTriageDone: true, Findings: 3, Confirmed: 3, Evidenced: 3, Reported: 3, Intents: 4, IntentDone: 2}
	p = src.Derive(partial, nil)
	if p.AllDone || p.CurrentStage != "src-report" || p.Stages[4].Done || p.Stages[4].Passed != 1 || p.Stages[4].Blocking != 2 {
		t.Fatalf("队列没处理完：%+v", p.Stages[4])
	}
	p = src.Derive(partial, map[string]bool{"src-report-queue": true})
	if !p.AllDone || p.CurrentIndex != 4 || p.CurrentStage != "src-report" {
		t.Fatalf("全部走完：%+v", p)
	}
}

func TestDeriveEveryBuiltinModeStartsAtFirstStage(t *testing.T) {
	set, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range set.List() {
		p := m.Derive(Signals{}, nil)
		if p.AllDone {
			t.Errorf("%s：空数据不该全部走完", m.Key)
		}
		// 第一个有阻塞闸门的阶段没走完，当前阶段就是它（只有审批闸门的阶段不算）。
		for i, st := range p.Stages {
			if st.Blocking == 0 {
				continue
			}
			if st.Done || p.CurrentIndex != i {
				t.Errorf("%s：空数据应停在第一个有阻塞闸门的阶段：%+v current=%d", m.Key, st, p.CurrentIndex)
			}
			break
		}
		if len(p.Stages) != len(m.Stages) {
			t.Errorf("%s：阶段快照数量 %d", m.Key, len(p.Stages))
		}
		// 任务结束且有产出时，写了「或任务终态」的闸门都该过。
		done := m.Derive(Signals{Assets: 2, Facts: 2, Findings: 2, Confirmed: 2, Evidenced: 2, Reported: 2, Intents: 2, IntentDone: 2, TaskTerminal: true}, nil)
		for _, st := range done.Stages {
			for _, g := range st.Gates {
				if g.When != "" && strings.Contains(g.When, "task_terminal") && !g.Passed {
					t.Errorf("%s/%s：任务终态下应通过：%+v", m.Key, g.ID, g)
				}
			}
		}
	}
}

func TestGateLookupAndAppendBrief(t *testing.T) {
	src := builtinMode(t, "src")
	idx, g, ok := src.Gate("src-verify-proof")
	if !ok || idx != 3 || g.Label != "漏洞证据完整" {
		t.Fatalf("找闸门：%d %+v %v", idx, g, ok)
	}
	if _, _, ok := src.Gate("nope"); ok {
		t.Fatal("不存在的闸门不该找到")
	}
	evo, ok := src.Evolution("src-evo-shell")
	if !ok || evo.ToStage != "src-verify" || evo.ToMode != "" {
		t.Fatalf("找演进：%+v %v", evo, ok)
	}
	if _, ok := src.Evolution("nope"); ok {
		t.Fatal("不存在的演进不该找到")
	}
	brief := "【作战模式】测试\n\n内容"
	if got := AppendBrief("描述", brief); got != "描述\n\n"+brief+"\n" {
		t.Fatalf("追加简报：%q", got)
	}
	if got := AppendBrief("已有\n\n"+brief, brief); got != "已有\n\n"+brief {
		t.Fatalf("已有简报不应重复追加：%q", got)
	}
	if got := AppendBrief("描述  \n", ""); got != "描述  \n" {
		t.Fatalf("没有简报时描述应原样：%q", got)
	}
}

func TestBuiltinGateCoverage(t *testing.T) {
	set, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	// 40 个闸门：31 个有数据条件，其余 9 个只能人工（其中 3 个是审批）。
	var withWhen, approval, manualOnly []string
	for _, m := range set.List() {
		for _, st := range m.Stages {
			for _, g := range st.Gates {
				switch {
				case g.When != "":
					withWhen = append(withWhen, g.ID)
				case g.Kind == "approval":
					approval = append(approval, g.ID)
				default:
					manualOnly = append(manualOnly, g.ID)
				}
			}
		}
	}
	if len(withWhen) != 31 {
		t.Errorf("有数据条件的闸门：%d %v", len(withWhen), withWhen)
	}
	if !reflect.DeepEqual(approval, []string{"src-recon-serial", "ct-mopup-time", "cp-asset-done"}) {
		t.Errorf("审批闸门：%v", approval)
	}
	if !reflect.DeepEqual(manualOnly, []string{"ct-scope-types", "rt-persist-done", "rt-lateral-target", "rt-report-done", "ctf-exploit-flag", "ctf-writeup-done"}) {
		t.Errorf("只能人工确认的闸门：%v", manualOnly)
	}
}

// TestCTFStaysInExploitUntilHumanConfirms 「利用」到「Writeup」只能人工确认（任务 #30 复盘 R9：此前是
// 「有一个已确认的发现就算」，第一个发现一出阶段就翻到 Writeup）。有已确认的发现也留在「利用」。
func TestCTFStaysInExploitUntilHumanConfirms(t *testing.T) {
	ctf := builtinMode(t, "ctf")
	progress := ctf.Derive(Signals{Facts: 1, Intents: 1, Confirmed: 3, GoalsMet: 1}, nil)
	if progress.CurrentStage != "ctf-exploit" || progress.AllDone {
		t.Fatalf("没有人工确认时应留在「利用」：%s all_done=%v", progress.CurrentStage, progress.AllDone)
	}
	// manual 必须为真：没有数据条件、又不能人工确认的闸门谁也过不了，状态提示还会把它算成「等数据」的闸门，
	// 让规划者去追一个追不到的条件。
	if gate := progress.Stages[1].Gates[0]; gate.ID != "ctf-exploit-flag" || !gate.Manual || gate.Passed || gate.By != ByNone {
		t.Fatalf("flag 闸门不该被数据条件自动放过，且要能人工确认：%+v", gate)
	}
	progress = ctf.Derive(Signals{Facts: 1, Intents: 1, Confirmed: 3}, map[string]bool{"ctf-exploit-flag": true})
	if progress.CurrentStage != "ctf-writeup" {
		t.Fatalf("人工确认后应进入 Writeup：%s", progress.CurrentStage)
	}
}

// 采纳了带 to_stage 的演进：当前阶段以人定的为准，各阶段过没过仍按数据算；不认识的阶段不改。
func TestProgressWithStage(t *testing.T) {
	src := builtinMode(t, "src")
	progress := src.Derive(Signals{}, nil)
	if progress.CurrentStage != src.Stages[0].ID {
		t.Fatalf("空任务应在第一阶段：%s", progress.CurrentStage)
	}
	stages := make([]string, 0, len(progress.Stages))
	for _, st := range progress.Stages {
		stages = append(stages, st.ID)
	}
	moved := progress.WithStage(stages[len(stages)-1])
	if moved.CurrentStage != stages[len(stages)-1] || moved.CurrentIndex != len(stages)-1 {
		t.Fatalf("应定到最后一个阶段：%s %d", moved.CurrentStage, moved.CurrentIndex)
	}
	if moved.AllDone || !reflect.DeepEqual(moved.Stages, progress.Stages) || moved.Signals != progress.Signals {
		t.Fatalf("只改当前阶段，别的原样：all_done=%v", moved.AllDone)
	}
	if progress.CurrentStage != stages[0] {
		t.Fatal("不应改动原值")
	}
	if same := progress.WithStage("no-such-stage"); same.CurrentStage != stages[0] || same.CurrentIndex != 0 {
		t.Fatalf("不认识的阶段应原样返回：%+v", same)
	}
}
