package guard

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/taskprofile"
	"github.com/Autumn-27/norma/hook"
)

// 范围闸门（档位范围判定，设计 §10.8）：每次工具调用在 applyIntercept 的第一行判
// 「这次调用将要触达的目标在不在本任务已登记范围内」。判定字段的真值来源是 DB 里的
// 当前快照（通过 scopePolicy 回调读取），不是内嵌 yaml。
//
// 本文件只新增范围闸门；不碰规则匹配（MatchExpanded 原样留在闸门之后）。

// ScopeSource 提供任务的范围行。production 实现是 server 侧的 assetScopeSource
// （包 db.AssetStore.ListTaskScopeWithSources）；测试用内存假件。
type ScopeSource interface {
	ListTaskScope(taskID int64) ([]intercept.ScopeRow, error)
}

// ScopePolicy 是范围闸门需要的判定字段（取自档位定义的 Scope + Approval）。
type ScopePolicy struct {
	OutOfScopeAction  string
	LoadFailureAction string
	ExemptDomains     []string
	AskTimeoutSeconds int
	AskTimeoutAction  string
	// RequireInitialScope：档位要求「先登记范围才启动」（红队档）。为真而任务一条可判边界
	// 都没有时，范围闸门把落空的候选按越界处理，见 scopeGate。
	RequireInitialScope bool
}

// ScopePolicyFromDefinition 从快照定义派生策略（DB 快照路径）。def==nil → nil。
func ScopePolicyFromDefinition(def *taskprofile.Definition) *ScopePolicy {
	if def == nil {
		return nil
	}
	return &ScopePolicy{
		OutOfScopeAction:    def.Scope.OutOfScopeAction,
		LoadFailureAction:   def.Scope.LoadFailureAction,
		ExemptDomains:       append([]string(nil), def.Scope.ExemptDomains...),
		AskTimeoutSeconds:   def.Approval.AskTimeoutSeconds,
		AskTimeoutAction:    def.Approval.AskTimeoutAction,
		RequireInitialScope: def.Scope.RequireInitialScope,
	}
}

// ScopePolicyFromRuntime 从 ctx 后备 Runtime 派生策略（DB 读失败时的 fallback 路径）。
// pr==nil → nil。与 FromDefinition 只差数据来源。
func ScopePolicyFromRuntime(pr *taskprofile.Runtime) *ScopePolicy {
	if pr == nil {
		return nil
	}
	return &ScopePolicy{
		OutOfScopeAction:    pr.Scope.OutOfScopeAction,
		LoadFailureAction:   pr.Scope.LoadFailureAction,
		ExemptDomains:       append([]string(nil), pr.Scope.ExemptDomains...),
		AskTimeoutSeconds:   pr.Approval.AskTimeoutSeconds,
		AskTimeoutAction:    pr.Approval.AskTimeoutAction,
		RequireInitialScope: pr.Scope.RequireInitialScope,
	}
}

// ScopeGateDecision 是范围闸门的动作。
type ScopeGateDecision int

const (
	// ScopeGatePass：放行（继续走规则链）。
	ScopeGatePass ScopeGateDecision = iota
	// ScopeGateRecord：记一条 record（继续走规则链）。
	ScopeGateRecord
	// ScopeGateDeny：直接拒绝。
	ScopeGateDeny
	// ScopeGateAsk：转人工审批。
	ScopeGateAsk
)

// ScopeDecisionFor 把范围判定 + 策略映射成闸门动作（导出纯函数，矩阵测试直接打）。
//
//   - ScopeIn / ScopeUnknown → Pass。Unknown 的定义是「这个任务没有任何可判边界行」
//     （root_domain/subdomain/ip/cidr 全无），即没定义主机/网络边界；通用与 SRC 的空范围
//     照常启动，把 Unknown 当 Out 会让通用档每次都记一条、SRC 每次都拒。**注意**：任务
//     一旦声明过边界（哪怕只有 root_domain），网段候选与裸 IP 同等判 Out，不会落到
//     Unknown（见 intercept.ScopeMatcher.CheckNetwork / hasJudgeableRows，安全复核问题 1）。
//   - ScopeOut → 按 p.OutOfScopeAction：deny→Deny；ask→Ask；record/空/未知→Record。
//     p==nil → Deny（fail-closed 护栏，正常路径到不了）。
func ScopeDecisionFor(v intercept.ScopeVerdict, p *ScopePolicy) ScopeGateDecision {
	switch v {
	case intercept.ScopeIn, intercept.ScopeUnknown:
		return ScopeGatePass
	case intercept.ScopeOut:
		if p == nil {
			return ScopeGateDeny
		}
		switch p.OutOfScopeAction {
		case "deny":
			return ScopeGateDeny
		case "ask":
			return ScopeGateAsk
		default: // record / 空串 / 未知：宽松默认（但空 policy 不宽松，已由 p==nil 兜住）
			return ScopeGateRecord
		}
	default:
		return ScopeGatePass
	}
}

// ScopeAudit 是范围闸门记录落点。status 只能是 "allowed"/"denied"（intercept_pending
// 的 status CHECK 只收四值，见 db/schema.sql；写别的值会被静默丢弃）。原因写 dec.Message。
type ScopeAudit func(ctx context.Context, dec intercept.Decision, toolName string, input []byte, status string)

// NewWithScope 构造带范围闸门的 Guard。New()/NewWithInterceptor() 的签名与行为不变；
// src==nil → 无闸门（与改前逐字节一致）。构造顺序：先 newGuard 再填字段，保证既有两个
// 构造器不受影响。
//
// selfAddrs 是「本机地址提供者」函数；本任务装配传 nil（只豁免回环与 localhost），任务 13
// 会把 manager.go 里构造 Guard 的那一行第 4 个实参换成 intercept.LocalAddresses。
func NewWithScope(
	ic *intercept.Interceptor,
	src ScopeSource,
	policy func(context.Context) (*ScopePolicy, error),
	selfAddrs func() []string,
) *Guard {
	g := newGuard(ic)
	g.scopeSrc = src
	g.scopePolicy = policy
	g.scopeSelf = selfAddrs
	g.scopeAudit = g.perimeterLog
	return g
}

// scopeGate 判范围。第二个返回值的语义钉死：true 只表示「这里已给出最终结果，
// applyIntercept 必须立刻 return res」；**只有 block 才返回 true**，放行 / record 一律
// 返回 (hook.Result{}, false)，否则会让这次调用跳过全部规则与判官（MatchExpanded 的
// deny/ask 都失效）。
func (g *Guard) scopeGate(ctx context.Context, ev hook.Event) (hook.Result, bool) {
	// 1) 无闸门：与改前逐字节一致。
	if g.scopeSrc == nil {
		return hook.Result{}, false
	}
	// 2) 没有 task id（chat 会话与老路径）→ 不判。
	taskID := intercept.TaskIDFromContext(ctx)
	if taskID == 0 {
		return hook.Result{}, false
	}
	// 3) 取当前档位策略。回调报错 → fail-closed 拒绝（nil,nil 才是放行）。
	if g.scopePolicy == nil {
		return hook.Result{}, false
	}
	pol, err := g.scopePolicy(ctx)
	if err != nil {
		return g.block(ev.ToolName, systemBlockMessage("档位定义读取失败："+err.Error()), ""), true
	}
	// 4) 老任务（GetTaskProfile.Key==""）→ 放行。
	if pol == nil {
		return hook.Result{}, false
	}
	// 5) 读范围行。读失败按 LoadFailureAction：allow→记一条后放行；其它（含空）→ 拒绝。
	rows, err := g.scopeSrc.ListTaskScope(taskID)
	if err != nil {
		if pol.LoadFailureAction == "allow" {
			dec := intercept.Decision{Action: "allow", Message: "范围读取失败：" + err.Error()}
			g.scopeAudit(ctx, dec, ev.ToolName, ev.Input, "allowed")
			return hook.Result{}, false
		}
		return g.block(ev.ToolName, systemBlockMessage("范围读取失败："+err.Error()), ""), true
	}
	// 6) 提取候选 + 逐个判定并归并。
	cands := intercept.ExtractScopeCandidates(intercept.ScopeSubject(ev.ToolName, ev.Input))
	matcher := intercept.NewScopeMatcher(rows, g.selfAddrsOnce())
	// 档位要求「先登记范围才启动」（红队档）而任务一条可判边界都没有时，落空的候选不能按
	// Unknown 放行：这样的任务本来就不该在跑，但主 Agent 聊天、恢复入口这些旁路仍可能让它
	// 执行工具。这里把 Unknown 当 Out，交给档位自己的越界动作处理（红队是审批）。回环、
	// 本机与豁免域名在查范围行之前就判 In，不受影响。
	unknownIsOut := pol.RequireInitialScope && !matcher.HasJudgeableRows()

	outHost, hasOut := "", false
	hosts := make([]string, 0, len(cands.Hosts)+len(cands.IPs))
	hosts = append(hosts, cands.Hosts...)
	hosts = append(hosts, cands.IPs...)
	for _, h := range hosts {
		verdict := intercept.ScopeIn
		if !exemptMatch(h, pol.ExemptDomains) {
			verdict = matcher.Check(h)
		}
		if verdict == intercept.ScopeUnknown && unknownIsOut {
			verdict = intercept.ScopeOut
		}
		if verdict == intercept.ScopeOut {
			outHost, hasOut = h, true
			break
		}
	}
	if !hasOut {
		for _, n := range cands.Networks {
			verdict := intercept.ScopeIn
			if !exemptMatch(n, pol.ExemptDomains) {
				verdict = matcher.CheckNetwork(n)
			}
			if verdict == intercept.ScopeUnknown && unknownIsOut {
				verdict = intercept.ScopeOut
			}
			if verdict == intercept.ScopeOut {
				outHost, hasOut = n, true
				break
			}
		}
	}
	// 归并规则只有两句话：任一候选 Out → 按 Out 处理；否则（全 In / 全 Unknown / In+Unknown
	// 混合 / 没有候选）→ 放行。
	if !hasOut {
		return hook.Result{}, false
	}

	// 8) Out：按策略分流。
	switch ScopeDecisionFor(intercept.ScopeOut, pol) {
	case ScopeGateDeny:
		return g.block(ev.ToolName,
			systemBlockMessage(fmt.Sprintf("目标 %s 不在本任务已登记范围内，此操作被禁止", outHost)), ""), true
	case ScopeGateRecord:
		dec := intercept.Decision{Action: "allow", Message: "范围外目标 " + outHost + "（已记录）"}
		g.scopeAudit(ctx, dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}, false // 记完继续走规则链
	case ScopeGateAsk:
		return g.scopeAsk(ctx, ev, outHost, pol)
	default:
		return hook.Result{}, false
	}
}

// ScopeHostVerdict 判一个主机相对某任务的范围，给「人直接发包」的入口（Repeater 留档）用：
// 那里没有工具输入可提取候选，也没有审批可挂，只需要对一个明确的主机拿到与 scopeGate
// 一致的判定。
//
// 判据与 scopeGate 对单个候选主机的判法相同：非目标表（ExemptDomains）算范围内；档位要求
// 「先登记范围才启动」而任务一条可判边界都没有时，落空按越界算。pol==nil（老任务）或
// src==nil（没装范围源）不算，直接判 In、不读范围行。读范围行失败原样报错，由调用方按
// 档位的读失败动作决定怎么办。空主机名判不出来，回 Unknown。
func ScopeHostVerdict(src ScopeSource, pol *ScopePolicy, taskID int64, host string) (intercept.ScopeVerdict, error) {
	if src == nil || pol == nil {
		return intercept.ScopeIn, nil
	}
	if host == "" {
		return intercept.ScopeUnknown, nil
	}
	rows, err := src.ListTaskScope(taskID)
	if err != nil {
		return intercept.ScopeUnknown, err
	}
	matcher := intercept.NewScopeMatcher(rows, intercept.LocalAddresses())
	verdict := intercept.ScopeIn
	if !exemptMatch(host, pol.ExemptDomains) {
		verdict = matcher.Check(host)
	}
	if verdict == intercept.ScopeUnknown && pol.RequireInitialScope && !matcher.HasJudgeableRows() {
		verdict = intercept.ScopeOut
	}
	return verdict, nil
}

// scopeAsk 处理 Out + ask 策略。返回 (res, true) 仅当要 block。
func (g *Guard) scopeAsk(ctx context.Context, ev hook.Event, host string, pol *ScopePolicy) (hook.Result, bool) {
	// 工作已取消不建孤儿审批（照 applyIntercept 的既有做法）。
	if ctx.Err() != nil {
		return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), ""), true
	}
	// 没有拦截器就造不出待审批记录，只能 fail-closed。这是 NewWithScope(nil, …) 的正式语义。
	if g.interceptor == nil {
		return g.block(ev.ToolName, systemBlockMessage("审批通道不可用（无拦截器）"), ""), true
	}
	dec := buildScopeAsk(host, pol)
	// 不在 ask 之前调 intercept.WithCall：guard.applyIntercept 的规则路径稍后会 claim 同一次
	// 调用，先 claim 会让规则路径的审计关联退化成 ambiguous。代价是范围审批的
	// audit.correlation=unavailable（intercept/trace.go），decision_source=unknown。
	if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input) {
		return g.block(ev.ToolName,
			systemBlockMessage("范围外目标 "+host+" 的审批未通过（用户拒绝或审批超时）"), ""), true
	}
	return hook.Result{}, false
}

// buildScopeAsk 造一条范围审批 Decision（未导出纯函数，便于矩阵测试）。
func buildScopeAsk(host string, p *ScopePolicy) intercept.Decision {
	// ScopeTarget 只记这次点名的那一个越界目标：「本任务一直放行」据此只落这一个范围
	// 条目，不带入同一条命令里提取到的其它候选（安全复核问题 1）。
	dec := intercept.Decision{
		Action:         "ask",
		RuleName:       intercept.ScopeAskRuleName,
		Message:        "目标 " + host + " 不在本任务已登记范围内，需要人工审批",
		ScopeTarget:    host,
		TimeoutEnabled: true,
		RuleID:         0,
	}
	if p != nil {
		dec.TimeoutSeconds = p.AskTimeoutSeconds
		dec.TimeoutAction = p.AskTimeoutAction
	}
	return dec
}

// perimeterLog 是默认 ScopeAudit：有拦截器时经 Interceptor.Log 落 intercept_pending
// （任务页可查、重启不丢）；没有拦截器时退到进程内 ring buffer（仅测试/无拦截器路径）。
//
// 为什么不能只落 g.record：ring buffer 只被 GET /api/audit 读一处、重启即丢、任务页看不到。
// Interceptor.Log → db.CreateDecidedIntercept 写一条 status='allowed'、decided_at=now() 的行，
// 正好出现在 GET /api/intercept/task/{taskID}。
func (g *Guard) perimeterLog(ctx context.Context, dec intercept.Decision, toolName string, input []byte, status string) {
	if g.interceptor != nil {
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, toolName, input, status)
		return
	}
	g.record(toolName, status, dec.Message, string(input))
}

// selfAddrsOnce 返回本机地址（首次调用取一次并缓存；net.InterfaceAddrs/Interfaces 是
// 系统调用，不该每次工具调用都做）。g.scopeSelf==nil → nil。
func (g *Guard) selfAddrsOnce() []string {
	if g.scopeSelf == nil {
		return nil
	}
	g.scopeSelfOnce.Do(func() {
		g.scopeSelfAddrs = g.scopeSelf()
	})
	return g.scopeSelfAddrs
}

// exemptMatch 判候选是否命中非目标表（ExemptDomains）。归一（去端口/去尾点；/32、/128 的
// CIDR 取其 IP）后等于表项或以 "."+表项 结尾 → true。这条在 Check 之前判，表里的公网
// 镜像/DNS 才不会被当成范围外。
func exemptMatch(candidate string, exempt []string) bool {
	if len(exempt) == 0 {
		return false
	}
	h := normalizeExempt(candidate)
	if h == "" {
		return false
	}
	for _, e := range exempt {
		e = normalizeExempt(e)
		if e == "" {
			continue
		}
		if h == e || strings.HasSuffix(h, "."+e) {
			return true
		}
	}
	return false
}

// normalizeExempt 归一一个候选/表项：/32、/128 的 CIDR 取其 IP，再走去端口/小写/去尾点。
func normalizeExempt(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexByte(s, '/'); i > 0 {
		suffix := s[i+1:]
		// 只把形如 x.x.x.x/32 或单主机 /128 当 IP 取；其余网段不以表项匹配。
		if suffix == "32" || suffix == "128" {
			s = s[:i]
		}
	}
	return normalizeHostPort(s)
}

// normalizeHostPort 去掉 host:port（与 db.stripHostPort 同口径），去尾点。
func normalizeHostPort(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if strings.HasPrefix(v, "[") {
		if i := strings.IndexByte(v, ']'); i > 0 {
			v = v[1:i]
		}
	}
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = host
	}
	return strings.TrimSuffix(strings.ToLower(v), ".")
}
