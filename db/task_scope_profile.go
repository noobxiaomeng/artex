package db

import (
	"fmt"
	"log"
	"net"
	"strings"

	"github.com/Autumn-27/artex/taskprofile"
)

// 本文件是「初始范围冻结 + 范围扩充判定」的数据层：冻结读写、跨包档位定义读取，以及
// 三条自动派生/agent 登记路径的唯一落库入口。范围判定的执行侧（工具输入里的主机是否在
// 范围内）在 guard/intercept，两者不是同一件事：这里判「范围条目 A 是否被范围条目 B 覆盖」。

// FreezeTaskScope 冻结任务的初始范围边界：把 scope_frozen_at 写成 now()，仅当当前为 NULL。
// frozen=(受影响行数==1)。已冻结一律返回 false 且时间不变——这是幂等闸，不是每次启动重算。
func (d *DB) FreezeTaskScope(taskID int64) (bool, error) {
	res, err := d.Exec(`UPDATE tasks SET scope_frozen_at=now() WHERE id=$1 AND scope_frozen_at IS NULL`, taskID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// scanTaskScopeRows 把范围查询结果扫成 []TaskScope（与 ListTaskScope 同列序）。
func scanTaskScopeRows(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close() error
}, taskID int64) ([]TaskScope, error) {
	defer rows.Close()
	out := []TaskScope{}
	for rows.Next() {
		var t TaskScope
		var cid int64
		if err := rows.Scan(&t.ID, &t.Kind, &cid, &t.CompanyName, &t.Domain, &t.Net, &t.Value, &t.Source, &t.Reason); err != nil {
			return nil, err
		}
		t.TaskID = taskID
		if cid > 0 {
			t.CompanyID = &cid
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

const taskScopeSelectCols = `ts.id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,'')`

// ListFrozenScope 返回冻结集：任务已冻结时「冻结那一刻及之前的范围行」。从未冻结 → 空切片
// （不是全部行——「全部行」在未冻结时有害：红队会把自己的登记当成授权边界）。
func (d *DB) ListFrozenScope(taskID int64) ([]TaskScope, error) {
	rows, err := d.Query(`
SELECT `+taskScopeSelectCols+`
FROM task_scope ts
JOIN tasks t ON t.id=ts.task_id
LEFT JOIN companies c ON c.id=ts.company_id
WHERE ts.task_id=$1 AND t.scope_frozen_at IS NOT NULL AND ts.created_at <= t.scope_frozen_at
ORDER BY ts.id`, taskID)
	if err != nil {
		return nil, err
	}
	return scanTaskScopeRows(rows, taskID)
}

// ListEffectiveInitialScope 是启动判点用的有效初始范围：
//   - 已冻结：冻结集 ∪ 「created_at > scope_frozen_at 且 source='manual'」的行（用户事后在
//     任务页手工补的范围 —— 这是「空范围被拦后能否解封」的通路，也是任务 14 「一直放行」）。
//   - 未冻结：退化为「全部 manual 行」，无冻结边界可依。
func (d *DB) ListEffectiveInitialScope(taskID int64) ([]TaskScope, error) {
	rows, err := d.Query(`
SELECT `+taskScopeSelectCols+`
FROM task_scope ts
JOIN tasks t ON t.id=ts.task_id
LEFT JOIN companies c ON c.id=ts.company_id
WHERE ts.task_id=$1 AND (
    (t.scope_frozen_at IS NOT NULL AND (ts.created_at <= t.scope_frozen_at
        OR (ts.created_at > t.scope_frozen_at AND ts.source = 'manual')))
    OR (t.scope_frozen_at IS NULL AND ts.source = 'manual')
)
ORDER BY ts.id`, taskID)
	if err != nil {
		return nil, err
	}
	return scanTaskScopeRows(rows, taskID)
}

// scopeRowCovers 判「范围条目 row 是否覆盖候选 cand」。
//
// 判定按 Kind 收紧（安全复核问题 1）：候选**比行更宽**时一律 false，否则一次
// add_task_scope / insert_assets 调用就能同时绕过写入侧的待授权与执行侧的范围闸门。
//   - 行 root_domain 覆盖同根/下级域的候选（root_domain 或 subdomain）。
//   - 行 subdomain 只覆盖**同为 subdomain** 的精确同名候选；同名 root_domain 候选覆盖整个
//     子树、比单条子域更宽，不能算“在内”。
//   - 行 ip/cidr 覆盖候选网段的条件与任务 12 的 CheckNetwork 一致：同族、同位宽、
//     行前缀长度 ≤ 候选前缀长度、且候选的**首地址与末地址**都落在行网段内。只拿候选首地址喂
//     net.Contains 会把 /8 判成被 /24 覆盖（10.0.0.0/8 的首地址 10.0.0.0 确实在 /24 里）。
func scopeRowCovers(row, cand TaskScope) bool {
	switch row.Kind {
	case "root_domain":
		if cand.Kind != "root_domain" && cand.Kind != "subdomain" {
			return false
		}
		d := DomainKey(cand.Domain)
		root := DomainKey(row.Domain)
		if d == "" || root == "" {
			return false
		}
		return d == root || strings.HasSuffix(d, "."+root)
	case "subdomain":
		if cand.Kind != "subdomain" {
			return false
		}
		d := DomainKey(cand.Domain)
		return d != "" && d == DomainKey(row.Domain)
	case "ip", "cidr":
		if cand.Kind != "ip" && cand.Kind != "cidr" {
			return false
		}
		rowNet, ok := parseScopeNet(row.Net)
		if !ok {
			return false
		}
		candNet, ok := parseScopeNet(cand.Net)
		if !ok {
			return false
		}
		return netCoversNet(rowNet, candNet)
	}
	return false
}

// parseScopeNet 把 Net 列解析成规范网段：CIDR 取注册前缀（10.0.0.5/8 → 10.0.0.0/8），
// 裸 IP 按其地址族折算成单主机 /32、/128。空串/不可解析 → false。
func parseScopeNet(s string) (*net.IPNet, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	if _, n, err := net.ParseCIDR(s); err == nil {
		return &net.IPNet{IP: n.IP, Mask: n.Mask}, true
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, false
	}
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}, true
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, true
}

// netCoversNet 判 rowNet 是否完整覆盖 candNet（同族、同位宽、行前缀不长于候选前缀、
// 候选首末地址都在行内）。与 intercept.ScopeMatcher.CheckNetwork 同一判据，两处必须一致：
// 写入侧判「候选条目是否在初始范围内」，执行侧判「候选主机/网段是否在范围内」。
func netCoversNet(rowNet, candNet *net.IPNet) bool {
	if rowNet == nil || candNet == nil || rowNet.IP == nil || candNet.IP == nil {
		return false
	}
	if (rowNet.IP.To4() != nil) != (candNet.IP.To4() != nil) {
		return false
	}
	rowOnes, rowBits := rowNet.Mask.Size()
	candOnes, candBits := candNet.Mask.Size()
	if rowBits != candBits || rowOnes > candOnes {
		// 位宽不同（v4/v6 混算）或行比候选更窄（更具体）→ 覆盖不了。
		return false
	}
	return rowNet.Contains(candNet.IP) && rowNet.Contains(lastAddrOf(candNet))
}

// lastAddrOf 返回网段的末地址（广播地址），用于「候选首末地址都在行内」的判定。
func lastAddrOf(n *net.IPNet) net.IP {
	last := make(net.IP, len(n.IP))
	for i := range n.IP {
		last[i] = n.IP[i] | ^n.Mask[i]
	}
	if v4 := last.To4(); v4 != nil {
		return v4
	}
	return last
}

// ScopeContains 报告候选范围条目 cand 是否落在初始范围 initial 内（true=在范围内）。
// 按 Kind 判：root_domain 看同根/下级域，subdomain 只认精确同名子域，ip/cidr 看网段覆盖；
// 无任何可比行 → false。名字如实：true 表示「在范围内」。
func ScopeContains(initial []TaskScope, candidate TaskScope) bool {
	for _, row := range initial {
		if scopeRowCovers(row, candidate) {
			return true
		}
	}
	return false
}

// TaskProfileDefinition 读任务行的档位定义：Key=="" 的老任务返回 (nil, nil)；快照缺失/不可解
// 返回 ErrTaskProfileSnapshotMissing（已由 GetTaskProfile 包好）。跨包（agent）拿 Definition
// 的唯一入口，不新增任何 JSON 解析（快照解析全归 taskprofile/db 既有实现）。
func (s *AssetStore) TaskProfileDefinition(taskID int64) (*taskprofile.Definition, error) {
	tp, err := s.db.GetTaskProfile(taskID)
	if err != nil {
		return nil, err
	}
	if tp.Key == "" {
		return nil, nil
	}
	return tp.Definition, nil
}

// FrozenScope 是 s.db.ListFrozenScope 的薄包装：agent 只拿得到 *AssetStore，这是它读冻结行
// 构造范围匹配器的唯一入口。
func (s *AssetStore) FrozenScope(taskID int64) ([]TaskScope, error) {
	return s.db.ListFrozenScope(taskID)
}

// writeOnProfileReadFailure 处理「读档位失败」的那一次读取（安全复核问题 2）。
//
// 读档位失败最常见的形态是快照被写坏（`ErrTaskProfileSnapshotMissing`），此时拿不到
// Definition，但**不代表这条任务没有档位**：profile 列仍是权威的档位 key。这里只读 profile
// 列，再按该档位的 LoadFailureAction 分流：
//
//   - profile 列为空（真正的老任务）→ 按 allow 原样写、返回 in_scope（改前行为不变）。
//   - 该档 LoadFailureAction=="allow"（通用档）→ 记日志后原样写、返回 in_scope。
//   - 否则（SRC / 红队，含内嵌目录里读不到该 key）→ 返回错误、不写该行。
//
// 为什么不用 GetTaskProfile 的返回值里“能不能读到定义”：它报错时根本不给结构体。
// 为什么这里读内嵌 yaml 而不读快照：快照正是读不出来的东西；LoadFailureAction 是档位的
// 声明性策略，快照与内嵌定义同源（快照由 MarshalProfileSnapshot 从内嵌定义生成）。
func (s *AssetStore) writeOnProfileReadFailure(taskID int64, ts TaskScope, readErr error) (string, error) {
	var profileKey string
	if err := s.db.QueryRow(`SELECT COALESCE(profile,'') FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&profileKey); err != nil {
		// 连 profile 列都读不到（任务行不存在或库不可用）：不放行，把原因透给调用方。
		return "", fmt.Errorf("读取任务 %d 的档位失败（且读不到 profile 列）: %w", taskID, readErr)
	}
	if profileKey == "" {
		// 真正的老任务：没有 LoadFailureAction 可读，按 allow 处理（改前不做这次读取）。
		if wErr := s.upsertTaskScope(ts); wErr != nil {
			return "", wErr
		}
		return "in_scope", nil
	}
	def, loadErr := taskprofile.Load(profileKey)
	if loadErr != nil {
		return "", fmt.Errorf("读取任务 %d 的档位失败且档位 %q 不可装载，拒绝写入范围: %w", taskID, profileKey, readErr)
	}
	if def.Scope.LoadFailureAction != "allow" {
		return "", fmt.Errorf("读取任务 %d 的档位失败（档位 %q，load_failure_action=%q 不放行）: %w",
			taskID, profileKey, def.Scope.LoadFailureAction, readErr)
	}
	log.Printf("[taskprofile] task %d 读档位失败（档位 %q，load_failure_action=allow，按未挂档位原样写入）: %v",
		taskID, profileKey, readErr)
	if wErr := s.upsertTaskScope(ts); wErr != nil {
		return "", wErr
	}
	return "in_scope", nil
}

// AddTaskScopeWithAction 是三条自动派生/agent 登记路径的唯一落库入口，返回
// status ∈ {"in_scope","expanded","pending"}。幂等：重复写同一行不报错、按同一判定返回同一 status。
//
// 判定（def 与冻结行都在本包内用 s.db 读）：
//   - def==nil（未挂档位的老任务）→ 不判，按 ts.Source 原样写，in_scope（与改前一致）。
//   - 尚未冻结（goals 阶段初始登记）→ 按 ts.Source 原样写，in_scope。
//   - 已冻结且在 ListFrozenScope 内（ScopeContains）→ 按 ts.Source 原样写，in_scope。
//   - 已冻结且在外面、ts.Source=="manual" → 原样写（任何档都不拦），expanded。
//   - 已冻结且在外面、def.Scope.ExpansionAction=="pending" → source=pending，pending。
//   - 已冻结且在外面、其余（record）→ 按 ts.Source 原样写，expanded。
//
// 读失败分流（安全复核问题 2 + 设计 §10.8:513「SRC 与红队读取失败不放行」）：
//   - 读档位本身失败（GetTaskProfile 报错，典型是快照被写坏）**不能当成「没有档位」**：
//     先读一次任务的 profile 列拿到档位 key，再按该档位的 LoadFailureAction 分流——allow
//     （通用档）→ 记日志后按「老任务」原样写并返回 in_scope；否则（SRC/红队）→ 返回错误、
//     不写该行。连 profile 列都读不到（任务行不存在/库不可用）→ 返回错误，不放行。
//   - 读冻结行失败按同一份 def 的 LoadFailureAction 分流（allow → 原样写；否则报错）。
//   - def==nil（profile 列为空的老任务）没有 LoadFailureAction 可读，一律按 allow。
func (s *AssetStore) AddTaskScopeWithAction(taskID int64, ts TaskScope) (string, error) {
	if taskID <= 0 || ts.Kind == "" {
		return "in_scope", nil
	}
	ts.TaskID = taskID

	tp, err := s.db.GetTaskProfile(taskID)
	if err != nil {
		return s.writeOnProfileReadFailure(taskID, ts, err)
	}
	def := tp.Definition
	if def == nil || tp.ScopeFrozenAt == nil {
		// 老任务（未挂档位）或尚未冻结（goals 阶段初始登记）：原样写。
		if wErr := s.upsertTaskScope(ts); wErr != nil {
			return "", wErr
		}
		return "in_scope", nil
	}

	frozenRows, fErr := s.db.ListFrozenScope(taskID)
	if fErr != nil {
		if def.Scope.LoadFailureAction == "allow" {
			log.Printf("[taskprofile] task %d 读冻结范围失败（load_failure_action=allow，按未冻结原样写入）: %v", taskID, fErr)
			if wErr := s.upsertTaskScope(ts); wErr != nil {
				return "", wErr
			}
			return "in_scope", nil
		}
		return "", fmt.Errorf("读取任务 %d 的冻结范围失败: %w", taskID, fErr)
	}

	if ScopeContains(frozenRows, ts) {
		if wErr := s.upsertTaskScope(ts); wErr != nil {
			return "", wErr
		}
		return "in_scope", nil
	}

	// 范围外：manual 永远直接进范围；其余按档位 ExpansionAction。
	if ts.Source == "manual" {
		if wErr := s.upsertTaskScope(ts); wErr != nil {
			return "", wErr
		}
		return "expanded", nil
	}
	if def.Scope.ExpansionAction == "pending" {
		pending := ts
		pending.Source = "pending"
		if wErr := s.upsertTaskScope(pending); wErr != nil {
			return "", wErr
		}
		return "pending", nil
	}
	if wErr := s.upsertTaskScope(ts); wErr != nil {
		return "", wErr
	}
	return "expanded", nil
}
