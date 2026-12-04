package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// 「只做中高危」三件套：add_intent 的优先级闸、report_finding 的入库门槛、conclude_no_high_impact 收束工具，
// 外加一段代码级的影响优先文案（走系统提示）。都只在 highImpactOnly() 为真时生效——「按档位可配」
// 落在档位的 low_severity_gate（现为 SRC 档）加任务级「SRC 收录规则」上，这里不另设开关。
// 取向与硬闸门是一套的：文案让模型照做，闸门兜住不照做的那一部分。

// impactMinPriority 是「只做中高危」的任务里一条意图的最低优先级：5 = medium。
const impactMinPriority = 5

// highImpactOnly 报告本任务是不是「只做中高危」：server 注入的判定为真。每个 ToolSet（每轮）只读一次。
// server 没注入（主 agent 的直投工具集、没挂任务的平台对话）时为 false——人做的决定不设闸。
func (t *ToolSet) highImpactOnly() bool {
	if t.highImpact == nil {
		on := t.srcLowGate != nil && t.srcLowGate()
		t.highImpact = &on
	}
	return *t.highImpact
}

// intentMeetsImpactFloor 是 add_intent 的优先级闸：闸开时意图必须显式声明 medium 及以上的价值。
// priority 不强制的话模型省略它就默认成 5，闸等于没有。
func intentMeetsImpactFloor(it intentItem, highImpactOnly bool) error {
	if !highImpactOnly {
		return nil
	}
	if it.Priority == 0 {
		return errors.New("priority 必填：medium=5 / high=7 / critical=9（按该方向最终可能达到的最高影响定级）")
	}
	if it.Priority < impactMinPriority {
		return fmt.Errorf("priority=%d 低于 %d：本任务只做中高危，低危 / 无实际影响的方向不派发；"+
			"若它是中高危链的前置，按整条链的最终影响定级（medium=5 / high=7 / critical=9）。"+
			"确实要查低危，请在任务「SRC 收录规则」里正向写明（如「收录低危」）", it.Priority, impactMinPriority)
	}
	return nil
}

// concludeNoHighImpact 是「只做中高危」任务的饱和出口：规划器通盘研判后确认范围内已无 medium 及以上的
// 可行方向时调用，任务以「已收束」结束——而不是为了不空转硬派低危意图，或者留着 open 目标被心跳
// 一遍遍唤醒（token 白烧）。改动都在存储层的一个事务里落库（见 ExplorationStore.Conclude）；这里只管
// 模型给的 reason 与本轮的收尾标记。只在闸开时进 PlannerTools。
func (t *ToolSet) concludeNoHighImpact() actool.CoreTool {
	return t.writeExpTool(db.ConcludeToolName,
		"【收束任务（终局判断）】通盘研判后确认：范围内已没有任何 medium 及以上的可行方向——剩余方向都只是低危 / 无实际影响、重复、或依赖缺失且没有新证据可解除——时调用。"+
			"它会把未开始的意图停掉、未达成的目标标为「已放弃」、写一条结论事实留痕，然后任务以「已收束」结束，不再为凑数硬派低危意图、也不再被心跳一遍遍唤醒。\n"+
			"⚠️这是任务级的终局判断，不是「本轮没有新意图」的出口：本轮没有新方向要派、或在等 worker 产出时，直接结束本轮即可（0 个意图完全正常），不要调本工具。"+
			"还有意图在跑时不能收束：先等它完成，确认方向整个错了可用 kill_work 止损。"+
			"任务还没有任何跑过或被停掉的意图时也不能收束：先验证，再说没有方向。\n"+
			"reason 写清排除了哪些方向、各自的依据是什么（会原样存成结论事实，供人工复核）。",
		obj(map[string]any{
			"reason": str("收束理由：逐条写明排除了哪些方向、各自的依据是什么（原样存成结论事实，供人工复核）"),
		}, "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			reason := strings.TrimSpace(a.Reason)
			if reason == "" {
				return actool.Errorf("reason 必填：写清排除了哪些方向、各自的依据是什么（会原样存成结论事实，供人工复核）"), nil
			}
			if t.concluded != "" {
				return actool.Errorf("任务已收束，不再重复收束：" + t.concluded), nil
			}
			res, err := t.ts.Conclude(map[string]any{
				"summary":    "无中高危可行方向：" + truncateRunes(reason, 120),
				"detail":     reason,
				"evidence":   "规划器全局研判",
				"confidence": "inferred",
			})
			switch {
			case errors.Is(err, db.ErrConcludeNoOpenGoal):
				return actool.Errorf("没有 open 目标可收束：本工具用来了结未达成的目标，目标都已 met 时不用调它"), nil
			case errors.Is(err, db.ErrConcludeNothingTried):
				return actool.Errorf("任务还没开始探索（没有任何跑过或被停掉的意图）：先派发并完成至少一条 medium 及以上的方向再判断；目标确实不可达，也先把验证可达性的那条意图跑完"), nil
			case errors.Is(err, db.ErrConcludeIntentRunning):
				return actool.Errorf("还有意图在 running：收束会让在跑的 work 作废，先等它完成（确认方向整个错了可用 kill_work 止损）再收束"), nil
			case err != nil:
				// 库的原始错误里有表名、约束名、驱动报错：只进日志，不回给模型。
				log.Printf("[impact] task %d 收束写入失败: %v", t.taskID, err)
				return actool.Errorf("收束写入失败，请稍后重试（重试若提示「已收束」，说明上一次其实已经成功）"), nil
			}
			t.concluded = fmt.Sprintf("已收束：范围内无中高危可行方向（停止 %d 条未开始意图，放弃 %d 个目标）", res.StoppedIntents, res.AbandonedGoals)
			return actool.Text(t.concluded + fmt.Sprintf("。\n结论事实 #%d：%s\n本轮可以结束了：不再派发意图，也不用再调 prove_goal / goal_met。", res.FactID, reason)), nil
		})
}

// planOutcome 是一轮规划的收官判定：规划器判了目标达成、或者收束了任务，都回 met，引擎据此把任务
// 落 done。两者都发生时以收束说明为准——被放弃的目标并没有达成。
func planOutcome(tsx *ToolSet) (met bool, reason string) {
	if tsx.concluded != "" {
		return true, tsx.concluded
	}
	return tsx.GoalMet, tsx.Reason
}

// impactGuidance 是「只做中高危」的代码级取向，闸开时拼进系统提示（规划器、worker 各一段，紧跟
// SRC 收录标准之后）。文案让模型照做，闸门兜住不照做的那一部分。
//
// 不走工具描述：内置工具的描述与参数说明最终取自 tools 行（DecorateTool），写进 add_intent /
// report_finding 里的话模型根本看不到。提到的每个工具都以最终工具表里确实有它为前提——被解绑、
// 停用或被档位禁掉的工具不提，免得模型去找一个不存在的工具。
func (t *ToolSet) impactGuidance(role string, tools []actool.CoreTool) string {
	if !t.highImpactOnly() {
		return ""
	}
	switch role {
	case "planner":
		b := "\n\n【只做中高危（本任务的派发口径）】本任务只把可能造成实际危害的方向当作探索目标：低危、无实际影响、只为凑数量的方向不派发。"
		if hasTool(tools, "add_intent") {
			b += "\n- 定级：add_intent 的 priority 必须显式给（省略会被拒），按该方向最终可能达到的最高影响定级——" +
				"medium=5、high=7、critical=9；串行利用链的垫脚石按整条链的最终影响定级。低于 5 的方向直接被拒。"
		}
		if hasTool(tools, "report_finding") {
			b += "\n- 上报：report_finding 的 severity 按【泄露了什么 / 能做到什么】如实定级；low 不入库" +
				"（门槛是过滤条件，不是定级依据，严禁为了通过门槛上调级别）" + lowFindingOutlet(tools) + "。"
		}
		if hasTool(tools, db.ConcludeToolName) {
			b += "\n- 收尾：任务至少跑过一条意图之后，通盘研判确认剩余方向都只能通向 low / 无实际影响时，调 conclude_no_high_impact 收束任务，" +
				"reason 写清排除了哪些方向、依据是什么——不要为了不空转硬派低危意图，也不要让任务靠 0 意图的心跳一轮轮空转。"
		}
		return b
	case "worker":
		if !hasTool(tools, "report_finding") {
			return ""
		}
		return "\n\n【只做中高危（本任务的上报口径）】report_finding 的 severity 按【泄露了什么 / 能做到什么】如实定级：" +
			"门槛是过滤条件，不是定级依据——严禁因为任务只收中高危就上调级别。确实只是 low 的观察不要调 report_finding（会被打回）" +
			lowFindingOutlet(tools) + "，留给人工复核。"
	}
	return ""
}

// lowFindingOutlet 是被门槛拦下的 low 观察的去处；没有 record_fact 就不指这条路。
func lowFindingOutlet(tools []actool.CoreTool) string {
	if hasTool(tools, "record_fact") {
		return "，改用 record_fact 记一条事实（summary 带漏洞类别与影响线索、evidence 留证据原文）"
	}
	return ""
}
