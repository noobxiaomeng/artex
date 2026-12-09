package engagement

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// 阶段状态渲染器：只吃 Progress，不碰库；文案按设计 §3.1 的规则生成。

func TestStatusHintEmptyProgress(t *testing.T) {
	if got := StatusHint(Progress{}, DefaultStatusMax); got != "" {
		t.Fatalf("空进度不该渲染：%q", got)
	}
	if got := StatusHint(Progress{Stages: nil}, DefaultStatusMax); got != "" {
		t.Fatalf("没有阶段不该渲染：%q", got)
	}
}

func TestStatusHintFirstStage(t *testing.T) {
	src := builtinMode(t, "src")
	got := StatusHint(src.Derive(Signals{}, nil), DefaultStatusMax)
	for _, want := range []string{StatusMarker, "SRC 漏洞挖掘", "第 1/5", "清单解析与队列建立",
		src.Stages[0].Intent, "下一步建议"} {
		if !strings.Contains(got, want) {
			t.Fatalf("第一阶段的状态里应有 %q：\n%s", want, got)
		}
	}
	if strings.Contains(got, "上一阶段") {
		t.Fatalf("第一阶段没有上一阶段：\n%s", got)
	}
}

func TestStatusHintPreviousStagePassed(t *testing.T) {
	src := builtinMode(t, "src")
	got := StatusHint(src.Derive(Signals{Assets: 2}, nil), DefaultStatusMax)
	if !strings.Contains(got, "第 2/5") || !strings.Contains(got, "上一阶段「清单解析与队列建立」：已通过") {
		t.Fatalf("有资产后应停在分诊、上一阶段已通过：\n%s", got)
	}
}

func TestStatusHintCurrentStageFailingGates(t *testing.T) {
	src := builtinMode(t, "src")
	p := src.Derive(Signals{Assets: 2}, nil)
	if p.CurrentStage != "src-triage" {
		t.Fatalf("前置：应停在分诊，实际 %s", p.CurrentStage)
	}
	got := StatusHint(p, DefaultStatusMax)
	// 「未通过 + 原因」落在当前阶段未过的阻塞闸门上：两道分诊闸门的 label 与 criterion 都要有。
	for _, want := range []string{"当前阶段未通过的闸门", "有效 URL 已完成分类", "每个有效 URL 都有可达性",
		"验证队列已按优先级排序", "高收益且容易验证的 URL 排前面"} {
		if !strings.Contains(got, want) {
			t.Fatalf("分诊阶段的未过闸门里应有 %q：\n%s", want, got)
		}
	}
	if strings.Contains(got, "需人工确认") {
		t.Fatalf("这两道闸门带数据条件，不是人工专属：\n%s", got)
	}
}

// 上一阶段「未通过」只有人定的阶段覆盖（WithStage）可达：把当前阶段跳到末段，中间阶段仍未 Done。
func TestStatusHintPreviousStageFailedViaOverride(t *testing.T) {
	src := builtinMode(t, "src")
	p := src.Derive(Signals{}, nil).WithStage("src-report")
	if p.CurrentStage != "src-report" {
		t.Fatalf("前置：当前阶段应被定到末段，实际 %s", p.CurrentStage)
	}
	got := StatusHint(p, DefaultStatusMax)
	if !strings.Contains(got, "上一阶段「逐 URL 漏洞验证」：未通过，原因：") ||
		!strings.Contains(got, "当前 URL 有结论") {
		t.Fatalf("上一阶段未通过时要写明原因：\n%s", got)
	}
}

// 人工专属闸门（manual、没有数据条件）：说明 planner 无自助通道，建议去造证据而不是死等。
func TestStatusHintManualOnlyGate(t *testing.T) {
	redteam := builtinMode(t, "redteam")
	p := redteam.Derive(Signals{Findings: 1, Evidenced: 1}, nil)
	if p.CurrentStage != "rt-persist" {
		t.Fatalf("前置：应停在权限维持，实际 %s", p.CurrentStage)
	}
	got := StatusHint(p, DefaultStatusMax)
	if !strings.Contains(got, "稳定通道可用（需人工确认，planner 无自助通道）") {
		t.Fatalf("人工专属闸门要标明需人工确认：\n%s", got)
	}
	for _, want := range []string{"不要空转等它自动通过", "稳定通道可用", "prove_goal", "add_intent"} {
		if !strings.Contains(got, want) {
			t.Fatalf("建议里应有 %q：\n%s", want, got)
		}
	}
	if strings.Contains(got, "补齐上述闸门") {
		t.Fatalf("人工专属闸门不该给 planner 一个它做不到的指令：\n%s", got)
	}
}

// 建议里点名的工具必须是 planner 工具表里真有的：record_fact 只发给 worker / mainagent
// （agent/tools_insert.go:677,708），PlannerTools 里没有它（agent/tools.go:2435-2461），
// server/tools_wire_test.go:66-69 还断言 planner 拿不到它。planner 调它会拿到 unknown tool。
func TestStatusHintManualOnlyGateNamesOnlyPlannerTools(t *testing.T) {
	// planner 能推进证据的工具就这两个：add_intent（派验证动作给 worker）与 prove_goal（标记目标达成）。
	plannerTools := map[string]bool{"add_intent": true, "prove_goal": true}
	// 除 worker / mainagent 专属之外，容易被顺手写进文案的工具名。
	notPlannerTools := []string{"record_fact", "record_intelligence", "insert_assets", "report_finding"}

	for _, key := range []string{"redteam", "ctf", "crowdtest"} {
		mode := builtinMode(t, key)
		// 把任务推到第一个含 manual-only 闸门的阶段。
		p := firstManualOnlyStage(t, mode)
		got := StatusHint(p, DefaultStatusMax)
		for _, name := range notPlannerTools {
			if strings.Contains(got, name) && !plannerTools[name] {
				t.Fatalf("%s：建议里点了 planner 没有的工具 %q：\n%s", key, name, got)
			}
		}
	}
}

// firstManualOnlyStage 找一个能渲染出 manual-only 闸门的进度：逐个阶段把人定覆盖定过去，
// 直到当前阶段有 manual && when=="" 且未通过的阻塞闸门。
func firstManualOnlyStage(t *testing.T, mode *Mode) Progress {
	t.Helper()
	base := mode.Derive(Signals{}, nil)
	for _, st := range base.Stages {
		for _, g := range st.Gates {
			if g.Manual && g.When == "" && g.Kind != "approval" {
				return base.WithStage(st.ID)
			}
		}
	}
	t.Fatalf("%s：找不到 manual-only 闸门", mode.Key)
	return Progress{}
}

// manual-only 的建议文案不能带任何模式专属举例：StatusHint 对 7 个内置模式通用。
// 旧文案的「回连通道登记、连通性验证」是 redteam 场景的括注，落到 CTF「writeup 可复现」、
// 众测「类型清单已排序」上就成了一条错方向指令。
func TestStatusHintManualOnlyGateNoModeSpecificWording(t *testing.T) {
	// 只查「下一步建议」那一行：阶段目标 / 闸门名与 criterion 是模式自己的文本，本来就可能
	// 出现这些词（如红队 rt-persist 的 intent 就是「建立稳定的回连通道」），不算硬编码。
	redteamOnly := []string{"回连通道", "连通性验证", "据点", "横向", "内网"}

	for _, key := range []string{"redteam", "ctf", "crowdtest"} {
		mode := builtinMode(t, key)
		p := firstManualOnlyStage(t, mode)
		got := StatusHint(p, DefaultStatusMax)
		suggestion := nextStepLineOf(t, got)
		for _, word := range redteamOnly {
			if strings.Contains(suggestion, word) {
				t.Fatalf("%s：建议文案里不该出现 redteam 专属的 %q：\n%s", key, word, suggestion)
			}
		}
		// CTF / 众测的闸门名仍要如实出现在整段里（不能为了通用把内容也丢了）。
		cur := p.Stages[p.CurrentIndex]
		var manualLabel string
		for _, g := range cur.Gates {
			if g.Manual && g.When == "" && g.Kind != "approval" {
				manualLabel = g.Label
			}
		}
		if manualLabel == "" || !strings.Contains(got, manualLabel) {
			t.Fatalf("%s：闸门名 %q 该渲染出来：\n%s", key, manualLabel, got)
		}
	}
}

// nextStepLineOf 从整段里取出「下一步建议」那一行（末尾固定免责之前）。
func nextStepLineOf(t *testing.T, hint string) string {
	t.Helper()
	for _, line := range strings.Split(hint, "\n") {
		if strings.HasPrefix(line, "下一步建议") {
			return line
		}
	}
	t.Fatalf("找不到下一步建议：\n%s", hint)
	return ""
}

// 逐个内置模式跑一遍：manual-only 分支的文案里不许出现 planner 工具表外的工具名。
func TestStatusHintManualOnlyGateEveryBuiltinMode(t *testing.T) {
	set, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range set.List() {
		base := mode.Derive(Signals{}, nil)
		var target string
		for _, st := range base.Stages {
			for _, g := range st.Gates {
				if g.Manual && g.When == "" && g.Kind != "approval" {
					target = st.ID
					break
				}
			}
			if target != "" {
				break
			}
		}
		if target == "" {
			continue // 没有 manual-only 闸门的模式不涉及这条文案
		}
		got := StatusHint(base.WithStage(target), DefaultStatusMax)
		if !strings.Contains(got, "下一步建议") {
			t.Fatalf("%s：应有下一步建议：\n%s", mode.Key, got)
		}
		for _, name := range []string{"record_fact", "record_intelligence", "insert_assets", "report_finding"} {
			if strings.Contains(got, name) {
				t.Fatalf("%s：建议里点了 planner 没有的工具 %q：\n%s", mode.Key, name, got)
			}
		}
	}
}

func TestStatusHintAllDoneWording(t *testing.T) {
	src := builtinMode(t, "src")
	p := src.Derive(Signals{Assets: 2, SRCTriageDone: true, Findings: 3, Confirmed: 3, Evidenced: 3,
		Reported: 3, Intents: 4, IntentDone: 4}, nil)
	if !p.AllDone {
		t.Fatalf("前置：应全部走完：%+v", p.Stages)
	}
	got := StatusHint(p, DefaultStatusMax)
	if !strings.Contains(got, "全部阶段已由数据通过") {
		t.Fatalf("全部走完时要说清是按数据通过的：\n%s", got)
	}
	if strings.Contains(got, "第 5/5") || strings.Contains(got, "进行中") {
		t.Fatalf("全部走完不该再写成「第 N/N 进行中」：\n%s", got)
	}
}

func TestStatusHintStageAdvancesChangeContent(t *testing.T) {
	src := builtinMode(t, "src")
	first := StatusHint(src.Derive(Signals{}, nil), DefaultStatusMax)
	second := StatusHint(src.Derive(Signals{Assets: 2}, nil), DefaultStatusMax)
	if first == second || !strings.Contains(first, "第 1/5") || !strings.Contains(second, "第 2/5") ||
		!strings.Contains(second, "全清单轻量分诊") {
		t.Fatalf("阶段推进后内容应跟着变：\nfirst=%s\nsecond=%s", first, second)
	}
}

func TestStatusHintTruncation(t *testing.T) {
	src := builtinMode(t, "src")
	got := StatusHint(src.Derive(Signals{Assets: 2}, nil), 60)
	if n := utf8.RuneCountInString(got); n > 60 {
		t.Fatalf("截断后不应超过 60 字，实际 %d：\n%s", n, got)
	}
	if !strings.HasSuffix(got, "…（已截断）") {
		t.Fatalf("截断后应以标记结尾：\n%s", got)
	}
	if got := StatusHint(src.Derive(Signals{Assets: 2}, nil), 0); got != "" {
		t.Fatalf("max<=0 是防御性返回空，不是回落默认：%q", got)
	}
	if got := StatusHint(src.Derive(Signals{Assets: 2}, nil), -1); got != "" {
		t.Fatalf("负数同样是空：%q", got)
	}
}

// 任务已终态但阶段没走完：段首说明任务已结束（避免 planner 以为还能推进）。
func TestStatusHintTerminalNotAllDone(t *testing.T) {
	src := builtinMode(t, "src")
	p := src.Derive(Signals{TaskTerminal: true}, nil)
	if p.AllDone {
		t.Fatalf("前置：空数据不该全部走完")
	}
	got := StatusHint(p, DefaultStatusMax)
	if !strings.HasPrefix(got, StatusMarker+"\n任务已结束（终态）。") {
		t.Fatalf("终态任务要段首说明：\n%s", got)
	}
}
