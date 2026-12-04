package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// scopeGate 是 agent 侧范围写入的门面：把派生候选通过 db 侧唯一的落库入口
// AddTaskScopeWithAction 写进去（判定与落库在 db 包内一次做完）。
//
// 刻意不缓存 def、也不缓存「有没有档位」：判定全在 AddTaskScopeWithAction 里。
// 构造只判有没有落库能力（as/taskID）——**ctx 没有 Runtime 不返回 nil gate**：
// 改前老任务的范围写入是无条件的（insert_assets / worker 意图资产），返回 nil 会把
// 老任务的范围累积整个抹掉。
type scopeGate struct {
	as     *db.AssetStore
	taskID int64
}

// newScopeGate 构造 gate。as==nil || taskID<=0（真的没有落库能力）→ nil, nil。
// 其余一律返回非 nil gate；ctx 参数保留在签名里，将来要读档位时不必改所有调用点。
func newScopeGate(ctx context.Context, as *db.AssetStore, taskID int64) (*scopeGate, error) {
	if as == nil || taskID <= 0 {
		return nil, nil
	}
	return &scopeGate{as: as, taskID: taskID}, nil
}

// record 把一条候选范围落库。g==nil（无落库能力）→ "in_scope"（不落库）。判定与落库是
// 一次调用，不再有「先 decide 再 commit」的两次窗口。读取失败的分流已在 db 侧按
// LoadFailureAction 做完，这里只把错误透给调用方。
func (g *scopeGate) record(ts db.TaskScope) (string, error) {
	if g == nil {
		return "in_scope", nil
	}
	ts.TaskID = g.taskID
	return g.as.AddTaskScopeWithAction(g.taskID, ts)
}

// recordIntentScope 是 worker 执行意图时「意图点名的资产纳入任务测试范围」的那一步（与 insertAssets
// 同一套保守粒度；upsertTaskScope 的 ON CONFLICT DO NOTHING 保证重跑/重试幂等）。
// 写入失败不影响这一轮执行，但必须报给调用方去记日志：SRC / 红队档读档位失败时 db 侧拒绝写入，
// 吞掉错误等于任务的范围边界静默缺失。
func recordIntentScope(ctx context.Context, as *db.AssetStore, taskID int64, assets []*db.Asset) error {
	gate, err := newScopeGate(ctx, as, taskID)
	if err != nil {
		return err
	}
	var errs []error
	for _, cand := range scopeIntentAssets(as, taskID, assets) {
		cand.Source = "auto"
		if _, err := gate.record(cand); err != nil {
			target := cand.Domain
			if target == "" {
				target = cand.Net
			}
			errs = append(errs, fmt.Errorf("%s %s: %w", cand.Kind, target, err))
		}
	}
	return errors.Join(errs...)
}

// scopeIntentAssets 是 AddAutoScope 删除后的唯一派生实现：从一批资产派生保守的候选范围
// （只产候选、Source 留空，由调用方填 auto）。粒度随资产自身类型：
//   - root_domain → root_domain(根域)
//   - subdomain → subdomain(精确域)
//   - service/endpoint → subdomain(URL/域名主机，去端口)；IP 字面量主机或无主机时回退 ip(/32)
//   - ip → ip(/32 或 /128)
func scopeIntentAssets(as *db.AssetStore, taskID int64, assets []*db.Asset) []db.TaskScope {
	out := []db.TaskScope{}
	for _, a := range assets {
		if a == nil {
			continue
		}
		cand, ok := scopeCandidateForAsset(a)
		if !ok {
			continue
		}
		cand.TaskID = taskID
		out = append(out, cand)
	}
	return out
}

// scopeCandidateForAsset 按资产类型派生一条候选（Kind/Domain/Net 与旧 AddAutoScope 逐项一致）。
func scopeCandidateForAsset(a *db.Asset) (db.TaskScope, bool) {
	switch a.Type {
	case "root_domain":
		if d := db.DomainKey(a.Domain); d != "" {
			return db.TaskScope{Kind: "root_domain", Domain: d}, true
		}
	case "subdomain":
		if d := db.DomainKey(a.Domain); d != "" {
			return db.TaskScope{Kind: "subdomain", Domain: d}, true
		}
	case "service", "endpoint":
		host := a.Domain
		if host == "" && a.URL != "" {
			host = scopeURLHost(a.URL)
		}
		host = db.DomainKey(host)
		if host != "" && net.ParseIP(host) == nil {
			return db.TaskScope{Kind: "subdomain", Domain: host}, true
		}
		// IP 字面量主机或无主机 → 回退 ip 范围（如有可用 IP）。
		if c := scopeHostCIDR(a.IP); c != "" {
			return db.TaskScope{Kind: "ip", Net: c}, true
		}
	case "ip":
		if c := scopeHostCIDR(a.IP); c != "" {
			return db.TaskScope{Kind: "ip", Net: c}, true
		}
	}
	return db.TaskScope{}, false
}

// scopeURLHost 取 URL 的主机（小写、去端口）。
func scopeURLHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// scopeHostCIDR 把裸 IP 变成单主机 CIDR（/32 或 /128）。无效返回空串。
func scopeHostCIDR(ip string) string {
	p := net.ParseIP(strings.TrimSpace(ip))
	if p == nil {
		return ""
	}
	if p.To4() != nil {
		return p.String() + "/32"
	}
	return p.String() + "/128"
}
