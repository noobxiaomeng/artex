package server

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/Autumn-27/norma/harness"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// 终态反思：意图到终态时由引擎写下的一条教训。不调模型——终态、为什么停、这次写回了
// 什么、这条意图自己的工具调用数，已经够规划者和执行者判断「这个方向还能不能走」。
// 写进意图节点自己的 payload（db.SetIntentReflection），排在唤醒规划者之前。

// reflectionWriteTimeout bounds the reflection write: it runs on the settle path
// of a worker and must not hold it up.
const reflectionWriteTimeout = 5 * time.Second

// settleOutcome is what the end of one intent run looked like; it decides the
// short reason code stored with the reflection.
type settleOutcome struct {
	State          string
	Reason         string // harness 收尾原因（completed / max_turns / …）
	BudgetSpent    bool   // 4.3：被这条意图自己的预算掐断
	Refused        bool   // 模型连续拒答
	QuotaExhausted bool   // 任务的模型配置链额度耗尽
}

// settleReflectionReason is pure: the reason code explains why the intent
// stopped, most specific cause first. A normal end reads as completed; any
// other harness reason is kept as-is so an unknown one is shown, not hidden.
func settleReflectionReason(o settleOutcome) string {
	switch {
	case o.Refused:
		return "refused"
	case o.QuotaExhausted:
		return "llm_quota_exhausted"
	case o.State == "blocked":
		return "model_error"
	case o.BudgetSpent:
		return "budget"
	}
	if o.Reason != "" && o.Reason != string(harness.ReasonCompleted) {
		return o.Reason
	}
	return "completed"
}

// recordIntentReflection writes one deterministic lesson for an intent that has
// just reached a terminal state. Failures are logged and dropped — a lesson
// must never change how the intent settles or whether the planner is woken.
func (e *Engine) recordIntentReflection(
	ctx context.Context,
	t *Task,
	intent *db.Node,
	reason string,
	wrote agent.WriteCounts,
) {
	if t == nil || t.Store == nil || intent == nil {
		return
	}
	node, err := t.Store.GetNode(intent.ID)
	if err != nil || node == nil || !db.IntentIsTerminal(node.State) {
		log.Printf("[reflection] task %s 意图 #%d 不在终态（%v），不写反思", t.ID, intent.ID, err)
		return
	}
	var p struct {
		Summary   string `json:"summary"`
		Dimension string `json:"dimension"`
	}
	_ = json.Unmarshal(node.Payload, &p)
	dimension := agent.IntentDimension(p.Dimension, p.Summary)
	if dimension == "" {
		dimension = agent.DimOther
	}
	calls, failures, err := t.Store.ActivityStatsForIntent(intent.ID)
	if err != nil {
		log.Printf("[reflection] task %s 意图 #%d 活动统计失败（按 0 计）: %v", t.ID, intent.ID, err)
	}
	yield, err := t.Store.IntentYieldCount(intent.ID)
	if err != nil {
		log.Printf("[reflection] task %s 意图 #%d 产出计数失败（按 0 计）: %v", t.ID, intent.ID, err)
	}
	reflection := db.IntentReflection{
		Dimension: dimension, Reason: reason, Wrote: wrote.WriteBack(),
		ToolCalls: calls, ToolErrors: failures, Yield: yield,
	}
	reflection.Lesson = agent.BuildReflectionLesson(agent.ReflectionInput{
		Summary: p.Summary, Dimension: dimension, State: node.State, Reason: reason,
		Wrote: reflection.Wrote, Yield: yield, ToolCalls: calls, ToolErrors: failures,
	})
	// 收尾路径的 ctx 可能已经随任务取消：反思的写入用它自己的短超时。
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), reflectionWriteTimeout)
	defer cancel()
	if err := t.Store.SetIntentReflection(writeCtx, intent.ID, reflection); err != nil {
		log.Printf("[reflection] task %s 意图 #%d 终态反思落库失败: %v", t.ID, intent.ID, err)
	}
}
