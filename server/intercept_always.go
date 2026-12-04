package server

import (
	"context"
	"log"
	"net"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// recordAlwaysAllowScope 是「本任务一直放行」的落范围钩子（任务 14），由 Manager 在
// 构造时通过 interceptor.SetAlwaysAllowHook 装上。只有范围闸门发出的审批才落条目：
// 其它审批（破坏类规则、判官提问）的「一直放行」只等于「允许本次」，不写范围——否则
// curl https://mirror/x.sh | bash 这类审批输入里的主机就会被写进人工范围。
//
// 只落**这次审批点名的那一个目标**，不按入参里提取到的全部候选落库（安全复核问题 1）：
// 闸门在 guard/scope.go 先判 Hosts、命中第一个 Out 就 break，后续候选（尤其 CIDR）根本
// 没被判过，审批文案也只说了那一个主机；把同一命令里顺带提取到的其它主机/网段一起落成
// manual，等于让一次以单个主机为由的点击把授权面扩到任意多个目标。同理，agent 自己
// add_task_scope 写下的 source='pending' 扩充行，只有恰好就是这次被点名的目标时才会被
// 转正，不会因为「这次审批顺带点了同类候选」被转正。
//
// 点名目标的来源优先用持久化的 pending.Audit.ScopeTarget（闸门在 buildScopeAsk 里写入）。
// 老记录没有这个字段（空串）：只有在本次提取结果**恰好只有一个候选**时才落这一个——
// 不唯一就无从判断闸门当时点了哪一个，宁可不落（返回 false），也绝不退回「全部候选」。
func (m *Manager) recordAlwaysAllowScope(ctx context.Context, pending *db.InterceptDetail) (bool, error) {
	// 只认范围闸门的审批。判据用 pending.Audit.RuleName（auditFor 从 dec.RuleName 复制），
	// 不是 pending.RuleName——后者来自 LEFT JOIN intercept_rules，范围闸门 rule_id 为 NULL
	// 时恒为空串。
	if pending.Audit == nil || pending.Audit.RuleName != intercept.ScopeAskRuleName {
		return false, nil
	}
	// DecideAlways 已校验过 task id，这里只取数。
	taskID, err := strconv.ParseInt(strings.TrimSpace(*pending.TaskID), 10, 64)
	if err != nil {
		return false, err
	}
	// 必须先过 ScopeSubject（剥写盘正文 + 纯数据/声明类工具豁免），再交给
	// ExtractScopeCandidates——这是 12 的提取器契约，与 guard 侧同款。
	cands := intercept.ExtractScopeCandidates(intercept.ScopeSubject(pending.ToolName, pending.ToolInput))

	target := strings.TrimSpace(pending.Audit.ScopeTarget)
	if target == "" {
		// 老记录没有点名目标：仅当候选唯一时按它落一条，否则不落（见函数头注释）。
		if !singleScopeCandidate(cands) {
			return false, nil
		}
		switch {
		case len(cands.Hosts) > 0:
			target = cands.Hosts[0]
		case len(cands.IPs) > 0:
			target = cands.IPs[0]
		default:
			target = cands.Networks[0]
		}
	}
	// 点名目标必须确实是这次调用的候选之一，避免把审计里的任意值直接当目标落库。
	kind, ok := scopeCandidateKind(target, cands)
	if !ok {
		log.Printf("[intercept] 一直放行：审批点名目标 %q 不在本次候选里，不写范围", target)
		return false, nil
	}

	// as 必须取 m.PG().Assets()：m.assets 只在 NewManager 里赋值，手搓 Manager 时是 nil，
	// nil 接收者会在 RecordManualScope 的 s.db 处 panic。
	as := m.PG().Assets()
	ts, rerr := as.ResolveScope(db.TaskScope{TaskID: taskID, Kind: kind}, kind, target, "审批放行", "manual")
	if rerr != nil {
		return false, rerr
	}
	added, rerr := as.RecordManualScope(taskID, ts)
	if rerr != nil {
		return false, rerr
	}
	return added, nil
}

// singleScopeCandidate 报告一次提取结果是否恰好只有一个候选（不论落在哪一类）。
// 老记录缺点名目标时用它决定「能否明确是谁」。
func singleScopeCandidate(c intercept.ScopeCandidates) bool {
	n := len(c.Hosts) + len(c.IPs) + len(c.Networks)
	return n == 1
}

// scopeCandidateKind 报告 target 落在候选集合的哪一类，并返回对应的 task_scope kind：
// Networks → "cidr"、IPs → "ip"、Hosts → "subdomain"。
//
// Hosts 是原始主机（api.corp.internal、db01），不是根域：任务 12 的提取器只收集不归一，
// 根域归一化只存在于 ResolveScope/AddAgentScope。存精确 subdomain 既兑现「同一个误报只
// 处理一次」，又不把整个根域写进人工范围。
func scopeCandidateKind(target string, c intercept.ScopeCandidates) (string, bool) {
	norm := strings.ToLower(strings.TrimSpace(target))
	for _, n := range c.Networks {
		if strings.ToLower(strings.TrimSpace(n)) == norm {
			return "cidr", true
		}
	}
	for _, ip := range c.IPs {
		if strings.ToLower(strings.TrimSpace(ip)) == norm {
			return "ip", true
		}
	}
	for _, h := range c.Hosts {
		if strings.ToLower(strings.TrimSpace(h)) == norm {
			return "subdomain", true
		}
	}
	// 兜底：点名目标写成 host:port / 带 scheme 时按归一后的主机再比一次。
	if host := normalizeAlwaysTarget(norm); host != "" {
		for _, h := range c.Hosts {
			if strings.ToLower(strings.TrimSpace(h)) == host {
				return "subdomain", true
			}
		}
	}
	return "", false
}

// normalizeAlwaysTarget 去端口/去 scheme 后返回主机，与提取器归一态度一致。
func normalizeAlwaysTarget(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
		if j := strings.IndexByte(v, '/'); j >= 0 {
			v = v[:j]
		}
	}
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = host
	}
	return strings.ToLower(strings.TrimSuffix(v, "."))
}
