// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"regexp"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules

	// 范围闸门字段（见 scope.go）。全部零值 = 无闸门，与改前逐字节一致。
	scopeSrc       ScopeSource
	scopePolicy    func(context.Context) (*ScopePolicy, error)
	scopeSelf      func() []string
	scopeSelfOnce  sync.Once
	scopeSelfAddrs []string
	scopeAudit     ScopeAudit

	// 档位禁用项的磁盘路径闸门来源（见 profile_path.go）。nil = 不判，与改前逐字节一致；
	// 只有挂了档位路径来源的任务 Guard 才装它（server/manager.go 的 taskFromPG）。
	profilePathSrc ProfilePathSource
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// ExecuteExtraTool 是模型调用延迟工具（MCP/自定义工具）的唯一入口，而 SDK 解包后
	// 直接执行内层工具（.custom/norma/tool/deferred.go:269），内层调用不再经过钩子——
	// 不解包就等于给 MCP 开一条绕过规则与审批的通道。这里先拆出内层名与入参，再以
	// 内层事件递归走一遍本函数：内层调用与同名工具的直接调用**逐项同判**，包括
	// IsToolEnabled 白名单（见 applyIntercept）。
	if ev.ToolName == DeferredToolWrapper {
		name, params, err := UnwrapDeferred(ev.Input)
		if err != nil {
			reason := "ExecuteExtraTool 包装非法：" + err.Error()
			// 被拒的包装必须留痕，且与合法包装被规则 deny 时对等：都落一条 denied 到
			// intercept_pending（拦截历史页的数据源）。只写 g.audit（内存环形缓冲）时
			// 历史页看不到这些拒绝，两边的可观测性就不对等了。interceptor 为空时维持
			// 现状——没有规则层，也就没有历史可写。
			if g.interceptor != nil {
				ctx = intercept.WithCall(ctx, DeferredToolWrapper, ev.Input)
				g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx),
					intercept.Decision{Action: "deny", Message: reason},
					DeferredToolWrapper, historySafeInput(ev.Input), "denied")
			}
			return g.block(DeferredToolWrapper, systemBlockMessage(reason), "")
		}
		// 递归深度恒为 1：UnwrapDeferred 已拒绝内层名等于包装名，递归进去的事件不会
		// 再命中这个分支。审计记的是内层名（g.record 用 ev.ToolName），合法包装不额外
		// 留一行包装器——历史页要看的是真正被调用的工具。
		return g.preToolUse(ctx, hook.Event{Type: ev.Type, ToolName: name, Input: params})
	}
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Text
	}
	g.record(ev.ToolName, "allow", "", cmd)
	// 档位禁用项的文件路径闸门排在 applyIntercept 之前：它不依赖 interceptor 是否存在、
	// 不看工具白名单、也排在规则匹配与人工审批之前——被禁的东西不该先进审批队列。
	if res, decided := g.profilePathGate(ctx, ev); decided {
		return res
	}
	return g.applyIntercept(ctx, ev)
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	// 范围闸门先于拦截器早退与工具白名单：结构上保证「在白名单之前」，且与拦截器彻底
	// 解耦（NewWithScope(nil, …) 没有拦截器也能判范围）。只有 block 时 decided=true，
	// 放行/record 返回 false 让规则链继续跑。
	if res, decided := g.scopeGate(ctx, ev); decided {
		return res
	}
	if g.interceptor == nil {
		return hook.Result{}
	}
	// 白名单判定按 **工具名** 走，解包来的内层调用与同名工具的直接调用完全同判：
	// 内层名在 intercept_enabled_tools 里才进规则与审批，不在就只过资产闸门。
	//
	// 为什么不给解包内层调用开豁免：/system/intercept 页的契约是「只有启用拦截的
	// 工具才会进入规则匹配；其余工具直接放行」（web/src/app/(main)/system/intercept/
	// page.tsx:1048）。给内层调用强制过判，等于让「缩小拦截范围」这个管理动作对
	// 包装路径失效——管理员关不掉 MCP 的拦截，通用档的行为也无故变严。要让 MCP 或
	// 自定义工具进规则，由管理员把它们加进白名单。
	// 唯一的例外是下面白名单外分支里的几条宿主自保规则（v9 平台配置文件、v10 别的工具的配置文件，以及
	// 只对 Read / Grep 判的 v5 两条）：那几条对白名单外的工具也判，开关仍在规则表那一处。
	//
	// 白名单外的工具（含不在白名单的内层调用）**必须过资产闸门**：MCP 工具同样能
	// 发起网络交互（playwright 导航、HTTP MCP 调用等），按工具名白名单整体放行会让
	// 全局资产黑名单对它们失效（CTI 审计指出的"按名字门控"缺陷——管控应在连接
	// 发生层）。
	if !g.interceptor.IsToolEnabled(ev.ToolName) {
		if reason, hit := g.interceptor.CheckAssetGate(ev.ToolName, ev.Input); hit {
			return g.block(ev.ToolName, systemBlockMessage("目标资产被拦截："+reason), "")
		}
		// 白名单外的工具照样读得到本机的凭据文件（Read / Grep 默认都不在名单里）：几条宿主自保规则对它们
		// 照判（Interceptor.HostSelfDecision）——否则不 cat config.json、改用 Read 工具就整条绕过。按解析出来
		// 的路径判的 v9 / v10 对所有白名单外的工具都判；对命令文本判的 v5 两条只对不经 shell 就读得到文件内容
		// 的 Read / Grep 判（record_fact 这类入参是素材的工具不判）。别的规则照旧不管白名单外；
		// 白名单外的工具也不走人工审批，规则动作不是 allow 的一律按拒绝。
		if dec, hit := g.interceptor.HostSelfDecision(ctx, ev.ToolName, ev.Input); hit && dec.Action != "allow" {
			// 与白名单内路径一样先认领这次调用：拦截历史的审计才能对上模型的哪一次调用（correlation）。
			ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
			g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
			return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
		}
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)

	// 资产闸门：先于规则匹配执行。
	// 资产黑名单原本只在 add_intent / insert_assets 时校验，属于「计划期约束」；
	// agent 跳过建资产、直接 curl 拉黑域名就绕过去了。这一层把它下沉到执行前。
	if reason, hit := g.interceptor.CheckAssetGate(ev.ToolName, ev.Input); hit {
		return g.block(ev.ToolName, systemBlockMessage("目标资产被拦截："+reason), "")
	}

	// MatchExpanded：规则 miss 后展开命令引用的本地脚本内容二次匹配
	// （激活原本只在 L3 judge 路径存活的 2100 行静态分析——堵"干净命令+恶意
	// 脚本"绕过，零 LLM 成本；快路径命中不受影响）。
	dec, matched := g.interceptor.MatchExpanded(ctx, ev.ToolName, ev.Input)
	if !matched {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow.
		d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		if !judged {
			return hook.Result{}
		}
		dec = d
	}
	switch dec.Action {
	case "deny":
		// 观测:deny 命中不阻塞审批,直接记一条 denied（历史/任务拦截页可见）。
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// historySafeInput 把工具入参转成能进 intercept_pending.tool_input（JSONB）的形态。
// 非法包装的入参可能根本不是 JSON（"not json"），原样交给 Interceptor.Log 会让
// INSERT 因 JSONB 解析失败而静默丢行——留痕要求把原始字节保留下来，所以非 JSON
// 的入参重新编码成一个 JSON 字符串，而不是丢弃。
func historySafeInput(input []byte) []byte {
	if len(input) == 0 {
		return []byte(`{}`)
	}
	if json.Valid(input) {
		return input
	}
	b, err := json.Marshal(string(input))
	if err != nil {
		return []byte(`{}`)
	}
	return b
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "【ARTEX 平台管控·非目标防御】此调用被平台拦截。" +
		"原因：" + reason + "。此操作被禁止。"
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
