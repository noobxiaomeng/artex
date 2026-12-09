package db

import (
	"database/sql"
	"fmt"
	"net"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// TaskScope is one row of a task's test scope — the coverage denominator and the
// per-task authorization edge. Rows come either from insertAssets (source='auto',
// conservative, one per explicitly-inserted asset) or from the add_task_scope tool
// (source='agent', for company / domain / network / ICP / keyword scope).
type TaskScope struct {
	ID        int64  `json:"id"`
	TaskID    int64  `json:"task_id"`
	Kind      string `json:"kind"` // company|root_domain|subdomain|ip|cidr|icp|keyword
	CompanyID *int64 `json:"company_id,omitempty"`
	// CompanyName is resolved for kind=company so callers can label a scope row
	// without a second lookup. Empty when the row is not a company reference.
	CompanyName string `json:"company_name,omitempty"`
	Domain      string `json:"domain,omitempty"`
	Net         string `json:"net,omitempty"`
	Value       string `json:"value,omitempty"`
	Source      string `json:"source"`
	Reason      string `json:"reason,omitempty"`
}

// stripHostPort drops a trailing :port from a host:port / ip:port / [ipv6]:port
// value, returning the bare host. Bare hosts, bare IPs (v4 or v6, whose colons make
// them ambiguous), and anything not in host:port form are returned unchanged. Scope
// is host/net based, so the port from a target like "10.0.188.136:3000" or
// "api.example.com:8080" is simply discarded rather than baked into the key.
func stripHostPort(v string) string {
	v = strings.TrimSpace(v)
	if host, _, err := net.SplitHostPort(v); err == nil {
		return host
	}
	return v
}

// ipToHostCIDR turns a bare IP into its single-host CIDR (/32 or /128). "" if invalid.
// 用 p.String() 而不是原样输入：IPv4-mapped 写法（::ffff:10.0.0.1）拼上原串的 "/32" 会被
// ParseCIDR 当成 128 位掩码的 ::/32，落库后一条主机都匹配不到（范围闸门静默失效）。
func ipToHostCIDR(ip string) string {
	ip = strings.TrimSpace(ip)
	p := net.ParseIP(ip)
	if p == nil {
		return ""
	}
	if p.To4() != nil {
		return p.String() + "/32"
	}
	return p.String() + "/128"
}

// normalizeIPv4MappedCIDR 处理 IPv4-mapped 网段（::ffff:a.b.c.d/n）：
//   - n≥96：归一成 IPv4 网段（::ffff:10.0.0.0/120 → 10.0.0.0/24）。这种写法在 128 位掩码里 ones 是
//     96 而不是 0，会绕过 /0 守卫；而 ipnet.String() 又会把它归一成 0.0.0.0/0 落库，一次写入就把
//     整个 IPv4 变成授权范围。
//   - n<96：128 位掩码会把地址抹成 ::/n（ParseCIDR 返回的网段 IP 已是 ::），落库后一条 IPv4 主机都
//     匹配不到——范围闸门静默失效。这种写法没有对应的 IPv4 网段，直接报错，不静默变形。
//
// addr 是 ParseCIDR 返回的**未抹码**地址（mapped 判据只能看它：n<96 时网段 IP 已经是 ::）。
// 不是 mapped 写法（普通 IPv4 / IPv6 网段）原样返回。
func normalizeIPv4MappedCIDR(addr net.IP, ipnet *net.IPNet) (*net.IPNet, error) {
	if ipnet == nil || len(ipnet.Mask) != net.IPv6len || addr == nil {
		return ipnet, nil
	}
	v4 := addr.To4()
	if v4 == nil {
		return ipnet, nil
	}
	ones, _ := ipnet.Mask.Size()
	if ones < 96 {
		return nil, fmt.Errorf("IPv4-mapped 网段的前缀必须 >= /96（%s）", ipnet)
	}
	return &net.IPNet{IP: v4.Mask(ipnet.Mask[12:]), Mask: ipnet.Mask[12:]}, nil
}

// guardTaskScopeNet 是所有写入路径（资产登记、agent 登记、人工审批）在落库前的最后一道闸：
// 把 kind=ip/cidr 的 net 归一（IPv4-mapped → IPv4，非规范网段 → 网络地址）并拒掉 /0。
//
// 为什么放在这里而不是逐个入口：同一条审计发现有三条写入路径（ResolveScope、
// RecordManualScope、RegisterTaskAssetScopes→upsertTaskScopeResult），逐个补总会漏一条——
// 实测「新增测试资产」入口就把 ::ffff:0:0/96 原样落成 0.0.0.0/0。upsertTaskScopeResult 是
// 所有路径的汇合点，在这里统一过一遍，新增入口自动被覆盖。
func guardTaskScopeNet(ts TaskScope) (TaskScope, error) {
	if (ts.Kind != "ip" && ts.Kind != "cidr") || ts.Net == "" {
		return ts, nil
	}
	addr, ipnet, err := net.ParseCIDR(ts.Net)
	if err != nil {
		// 解析不了的原样交给数据库（与改前一致：cidr 列自己会拒掉真正的坏值）。
		return ts, nil
	}
	if ipnet, err = normalizeIPv4MappedCIDR(addr, ipnet); err != nil {
		return ts, fmt.Errorf("无效 ip/cidr: %s（%v）", ts.Net, err)
	}
	// /0（0.0.0.0/0、::/0）覆盖全部地址空间：匹配器对任何地址都判 In，等于一次写入解除范围边界。
	if ones, _ := ipnet.Mask.Size(); ones == 0 {
		return ts, fmt.Errorf("无效 ip/cidr: %s（/0 覆盖全部地址空间，不允许登记为范围）", ts.Net)
	}
	ts.Net = ipnet.String()
	return ts, nil
}

// upsertTaskScope inserts one scope row idempotently (uq_task_scope). A duplicate is
// silently ignored. taskID<=0 or empty kind → no-op.
func (s *AssetStore) upsertTaskScopeResult(ts TaskScope) (bool, error) {
	if ts.TaskID <= 0 || ts.Kind == "" {
		return false, nil
	}
	var err error
	if ts, err = guardTaskScopeNet(ts); err != nil {
		return false, err
	}
	var domainVal, netVal, companyVal, valueVal any
	if ts.Domain != "" {
		domainVal = ts.Domain
	}
	if ts.Net != "" {
		netVal = ts.Net
	}
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		companyVal = *ts.CompanyID
	}
	if ts.Value != "" {
		valueVal = ts.Value
	}
	src := ts.Source
	if src == "" {
		src = "auto"
	}
	query := `
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,NULLIF($8,''))
ON CONFLICT DO NOTHING`
	var (
		result sql.Result
	)
	if s.tx != nil {
		result, err = s.tx.Exec(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, src, ts.Reason)
	} else {
		result, err = s.db.Exec(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, src, ts.Reason)
	}
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows > 0, err
}

func (s *AssetStore) upsertTaskScope(ts TaskScope) error {
	_, err := s.upsertTaskScopeResult(ts)
	return err
}

// ResolveScope 把 (kind,value) 解析成一条 TaskScope（只解析、不落库）。kind 是权威入参，
// 函数内回写 ts.Kind；解析结果覆写 Kind/Domain/Net/Value/CompanyID，其余字段（TaskID/Source/
// Reason）原样保留。source 由调用方在 ts.Source 里给好（agent/manual），本函数不读它。
//
// company: value = company name or id (must already exist). root_domain/subdomain: value = a
// domain (a bare public suffix such as com is rejected). ip/cidr: value = an IP or CIDR
// (bare IP → /32,/128).
func (s *AssetStore) ResolveScope(ts TaskScope, kind, value, reason, source string) (TaskScope, error) {
	ts.Kind = kind
	if source != "" {
		ts.Source = source
	}
	if reason != "" {
		ts.Reason = reason
	}
	if ts.TaskID <= 0 {
		return ts, fmt.Errorf("需要 task_id")
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return ts, fmt.Errorf("value 不能为空")
	}
	switch kind {
	case "company":
		if s.company == nil {
			return ts, fmt.Errorf("company store 未启用")
		}
		var comp *Company
		var err error
		if id, e := strconv.ParseInt(value, 10, 64); e == nil {
			comp, err = s.company.GetCompany(id)
		} else {
			comp, err = s.company.GetCompanyByName(value)
		}
		if err != nil {
			return ts, err
		}
		if comp == nil {
			return ts, fmt.Errorf("company 不存在: %s（先用 list_companies 确认，或建好企业）", value)
		}
		ts.CompanyID = &comp.ID
	case "root_domain":
		d := DomainKey(stripHostPort(value))
		root, _ := RootDomain(d)
		if root == "" {
			root = d
		}
		if root == "" {
			return ts, fmt.Errorf("无效根域: %s", value)
		}
		if isBarePublicSuffix(root) {
			return ts, fmt.Errorf("无效根域: %s（公共后缀不是具体域名，不能登记为范围；请登记 example.com 这样的域名）", value)
		}
		ts.Domain = root
	case "subdomain":
		d := DomainKey(stripHostPort(value))
		if d == "" {
			return ts, fmt.Errorf("无效子域: %s", value)
		}
		if isBarePublicSuffix(d) {
			return ts, fmt.Errorf("无效子域: %s（公共后缀不是具体域名，不能登记为范围；请登记 a.example.com 这样的域名）", value)
		}
		ts.Domain = d
	case "ip", "cidr":
		v := value
		if !strings.Contains(v, "/") {
			v = ipToHostCIDR(stripHostPort(v))
			ts.Kind = "ip"
		} else {
			ts.Kind = "cidr"
		}
		if v == "" {
			return ts, fmt.Errorf("无效 ip/cidr: %s", value)
		}
		addr, ipnet, err := net.ParseCIDR(v)
		if err != nil {
			return ts, fmt.Errorf("无效 ip/cidr: %s", value)
		}
		// IPv4-mapped 网段（::ffff:10.0.0.0/120）先按 IPv4 归一：128 位掩码里 ones=120≠0 会绕过下面的
		// /0 守卫，而 String() 又会把它归一成 0.0.0.0/0 落库（整个 IPv4 变成授权范围）；前缀 <96 的
		// 写法没有对应的 IPv4 网段，直接报错（否则会静默落成匹配不到任何主机的 ::/n）。
		if ipnet, err = normalizeIPv4MappedCIDR(addr, ipnet); err != nil {
			return ts, fmt.Errorf("无效 ip/cidr: %s（%v）", value, err)
		}
		// /0（0.0.0.0/0、::/0）覆盖全部地址空间，任何主机/网段都会被判为「范围内」。
		// 让它在写入侧就进不来（安全复核问题 2）：一次以单个主机为由的审批，或一条
		// agent 的 add_task_scope，都不得顺手把全网段变成授权范围。合法企业/内网
		// 范围是 /8 及以上，不受影响。
		if ones, _ := ipnet.Mask.Size(); ones == 0 {
			return ts, fmt.Errorf("无效 ip/cidr: %s（/0 覆盖全部地址空间，不允许登记为范围）", value)
		}
		// 落网络地址而不是原样输入：ParseCIDR 接受 10.0.0.1/24（掩码右侧有置位），PostgreSQL 的
		// cidr 类型拒绝，原样写库会以 22P02 报错收场。
		ts.Net = ipnet.String()
	case "icp", "keyword":
		parsed, err := ParseScopeInput(ScopeInput{Kind: kind, Value: value})
		if err != nil {
			return ts, err
		}
		ts.Value = parsed.Value
	default:
		return ts, fmt.Errorf("不支持的 kind: %s（company/root_domain/subdomain/ip/cidr/icp/keyword）", kind)
	}
	return ts, nil
}

// isBarePublicSuffix 报告 d 本身是不是一个公共后缀（com、com.cn、co.uk）。登记成范围等于把
// 整个后缀下的主机都划进来（root_domain=com 时任何 .com 主机都算范围内），也足以让红队任务
// 通过「空范围不启动」的检查。PublicSuffix 的第二个返回值说明命中的是不是 ICANN 那一节的
// 显式规则：corp、internal 这类内网单段名只由默认规则兜住，不算公共后缀。判据与
// ParseScopeInput（company_scope.go）一致。
func isBarePublicSuffix(d string) bool {
	suffix, icann := publicsuffix.PublicSuffix(d)
	return icann && suffix == d
}

// AddAgentScope parses a (kind,value) pair and records it as task scope.
// source is "agent" when called from an LLM tool, "manual" from the UI.
// company: value = company name or id (must already exist). root_domain/subdomain:
// value = a domain. ip/cidr: value = an IP or CIDR (bare IP → /32,/128).
//
// 签名与行为逐字节不变：内部改为 ResolveScope + upsertTaskScope。人工添加路径
// （server/server.go 的 AddAgentScope(..., "manual")）直接进范围、不经扩充判定。
func (s *AssetStore) AddAgentScope(taskID int64, kind, value, reason, source string) (TaskScope, error) {
	if source == "" {
		source = "agent"
	}
	ts, err := s.ResolveScope(TaskScope{TaskID: taskID}, kind, value, reason, source)
	if err != nil {
		return ts, err
	}
	if err := s.upsertTaskScope(ts); err != nil {
		return ts, err
	}
	return ts, nil
}

// RecordManualScope 是人工授权范围条目的唯一写入点（「本任务一直放行」的落库路径）。
// source 恒为 "manual"、reason 取 ts.Reason。两步：
//  1. 先把同键的 source='pending' 行原地转正为 manual（保留原 id 与 created_at）。
//     uq_task_scope_v2 不含 source，配合 INSERT 的 ON CONFLICT DO NOTHING，若不先转正，
//     任务 13 已写下的 pending 行会把 manual 行静默吞掉，用户点了「一直放行」也毫无效果。
//  2. 没有可转正的 pending 行时才插入一条新 manual 行；同键已在 auto/agent/manual →
//     added=false（那行本来就在判定里生效，不是本次新增）。
//
// 不复用 AddTaskScopeWithAction：把「转正」塞进去会让 agent 的 add_task_scope / 资产派生
// 路径把 pending 行升成 auto/agent，等于绕过审批。本函数只从人工审批调用。
func (s *AssetStore) RecordManualScope(taskID int64, ts TaskScope) (bool, error) {
	if taskID <= 0 || ts.Kind == "" {
		return false, nil
	}
	// 纵深防御：即使调用方绕开 ResolveScope 直接构造 ts（Kind/Net 手填），也不许把 /0
	// 落成 manual 行——它会让匹配器对任何地址都判 In，一次点击永久解除范围边界
	// （安全复核问题 2）。IPv4-mapped 写法（::ffff:0:0/96）的 128 位掩码 ones=96 会绕过
	// 朴素的 /0 判法，guardTaskScopeNet 先归一（顺带把非规范网段写成网络地址，与
	// upsertTaskScopeResult 的口径一致）。
	var err error
	if ts, err = guardTaskScopeNet(ts); err != nil {
		return false, err
	}
	// 绑定口径照 upsertTaskScopeResult：空值传 nil；唯一例外是转正语句的 $5（company）
	// ——那里显式 $5::bigint，无企业时传 int64(0) 才能与 NULL 列 COALESCE 后对上。
	var domainVal, netVal, valueVal any
	if ts.Domain != "" {
		domainVal = ts.Domain
	}
	if ts.Net != "" {
		netVal = ts.Net
	}
	if ts.Value != "" {
		valueVal = ts.Value
	}
	exec := s.db.Exec
	if s.tx != nil {
		exec = s.tx.Exec
	}

	// 1) 转正同键 pending 行。WHERE 逐列照抄唯一索引 uq_task_scope_v2 的表达式
	//    （COALESCE 而非 IS NOT DISTINCT FROM），历史上 domain='' 与 NULL 两种写法才都找得到。
	var companyPromote any = int64(0)
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		companyPromote = *ts.CompanyID
	}
	promote, err := exec(`
UPDATE task_scope SET source='manual', reason=NULLIF($7::text,'')
 WHERE task_id=$1 AND kind=$2
   AND COALESCE(domain,'')     = COALESCE($3::text,'')
   AND COALESCE(net::text,'')  = COALESCE($4::text,'')
   AND COALESCE(company_id,0)  = COALESCE($5::bigint,0)
   AND COALESCE(value,'')      = COALESCE($6::text,'')
   AND source='pending'`,
		taskID, ts.Kind, domainVal, netVal, companyPromote, valueVal, ts.Reason)
	if err != nil {
		return false, err
	}
	if n, _ := promote.RowsAffected(); n == 1 {
		return true, nil
	}

	// 2) 插入新 manual 行（转正 0 行时才走到这）。
	var companyVal any
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		companyVal = *ts.CompanyID
	}
	ins, err := exec(`
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason)
VALUES ($1,$2,$3,$4,$5::cidr,$6,'manual',NULLIF($7::text,''))
ON CONFLICT DO NOTHING`,
		taskID, ts.Kind, companyVal, domainVal, netVal, valueVal, ts.Reason)
	if err != nil {
		return false, err
	}
	n, err := ins.RowsAffected()
	return n == 1, err
}

// DeleteTaskScope removes a single scope row by id, scoped to the given task.
// Returns whether a row was actually deleted.
func (s *AssetStore) DeleteTaskScope(taskID, scopeID int64) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM task_scope WHERE id=$1 AND task_id=$2`, scopeID, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListTaskScope returns all scope rows for a task.
func (s *AssetStore) ListTaskScope(taskID int64) ([]TaskScope, error) {
	rows, err := s.db.Query(`
SELECT ts.id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,'')
FROM task_scope ts
LEFT JOIN companies c ON c.id=ts.company_id
WHERE ts.task_id=$1 ORDER BY ts.id`, taskID)
	if err != nil {
		return nil, err
	}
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

// CoverageAsset is one in-scope asset (used for the untested backlog sample).
type CoverageAsset struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// CoverageByType is per-asset-type coverage: total in scope vs tested.
type CoverageByType struct {
	Type   string `json:"type"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

// Coverage is a task's rough asset test coverage — a reference figure for the agent,
// NOT a precise metric. Denominator = assets matching any active task_scope row;
// Tested = those anchored to at least one fact node in the exploration.
type Coverage struct {
	Enabled     bool             `json:"enabled"`     // 资产覆盖度功能是否开启；false 时其余字段为零值
	ScopeRows   int              `json:"scope_rows"`  // 0 → 范围未锚定
	Denominator int              `json:"denominator"` // 范围内资产数
	Tested      int              `json:"tested"`      // 已测(约)
	Pct         *float64         `json:"pct"`         // 覆盖度；分母 0 时 null
	ByType      []CoverageByType `json:"by_type"`     // 按资产类型的 总数/已测
}

// CoverageEnabled reports whether a task has the asset-coverage feature turned on
// (tasks.coverage_enabled). Missing row / error → true (fail open to the default),
// so unknown/legacy tasks keep the historical behavior. taskID<=0 → true.
func (s *AssetStore) CoverageEnabled(taskID int64) bool {
	if taskID <= 0 {
		return true
	}
	var enabled bool
	if err := s.db.QueryRow(`SELECT COALESCE(coverage_enabled,true) FROM tasks WHERE id=$1`, taskID).Scan(&enabled); err != nil {
		return true
	}
	return enabled
}

// task_scope→assets match predicate, reused by the count / by-type / untested queries. $1=taskID.
const covTargetCTE = directTaskContextCTE + taskAssetVisibilityCTE + `,
target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON ts.task_id = $1 AND (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  WHERE a.id IN (SELECT id FROM visible_assets)
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
  WHERE en.exploration_id = $2 AND en.kind = 'fact'
)`

// TaskCoverage computes rough per-type coverage for a task. taskID indexes
// task_scope + assets; expID indexes the fact anchors. Reference figure only.
func (s *AssetStore) TaskCoverage(taskID, expID int64) (*Coverage, error) {
	cov := &Coverage{ByType: []CoverageByType{}}
	_ = s.db.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID).Scan(&cov.ScopeRows)
	rows, err := s.db.Query(`WITH `+covTargetCTE+`
SELECT t.type, count(*) AS total,
       count(*) FILTER (WHERE t.id IN (SELECT asset_id FROM tested)) AS tested
FROM target t GROUP BY t.type ORDER BY t.type`, taskID, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var bt CoverageByType
		if err := rows.Scan(&bt.Type, &bt.Total, &bt.Tested); err != nil {
			return nil, err
		}
		cov.ByType = append(cov.ByType, bt)
		cov.Denominator += bt.Total
		cov.Tested += bt.Tested
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if cov.Denominator > 0 {
		p := float64(cov.Tested) / float64(cov.Denominator)
		cov.Pct = &p
	}
	return cov, nil
}

// ---------------------------------------------------------------------------
// Coverage graph — a force-directed view of a task's in-scope assets.
// ---------------------------------------------------------------------------

// CoverageGraphNode is one node of the asset coverage graph. Node identity is a
// string key: an asset row is "a:<id>", a company is "c:<id>", and a root domain
// with no asset row of its own is the synthetic "r:<domain>". Out-of-scope
// connector nodes (roots pulled in only to link subdomains, and the companies
// above them) carry InScope=false and are rendered gray.
type CoverageGraphNode struct {
	Key         string `json:"key"`
	Kind        string `json:"kind"` // company|root_domain|subdomain|ip|service|app|endpoint
	Label       string `json:"label"`
	Tested      bool   `json:"tested"`
	InScope     bool   `json:"in_scope"`
	AssetID     int64  `json:"asset_id,omitempty"` // 0 for company / synthetic root
	CompanyID   int64  `json:"company_id,omitempty"`
	Domain      string `json:"domain,omitempty"`
	RootDomain  string `json:"root_domain,omitempty"`
	IP          string `json:"ip,omitempty"`
	URL         string `json:"url,omitempty"`
	Port        int    `json:"port,omitempty"`
	ServiceType string `json:"service_type,omitempty"`
	AppName     string `json:"app_name,omitempty"`
	PageTitle   string `json:"page_title,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
	Zone        string `json:"zone,omitempty"` // internet|boundary|internal
	ZoneReason  string `json:"zone_reason,omitempty"`
}

// CoverageGraphEdge is a child→parent containment link (endpoint→service→
// subdomain/ip→root_domain→company, app→company).
type CoverageGraphEdge struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

// CoverageGraphData is the whole graph for one task. Truncated reports that the
// in-scope asset rows were cut at coverageGraphNodeLimit (ordered by asset id),
// so the caller must tell the user the graph is a prefix rather than the whole
// scope; connector root-domain / company nodes are still appended for whatever
// was read.
type CoverageGraphData struct {
	Nodes     []CoverageGraphNode `json:"nodes"`
	Edges     []CoverageGraphEdge `json:"edges"`
	Truncated bool                `json:"truncated,omitempty"`
}

// coverageGraphNodeLimit caps how many in-scope asset rows BuildCoverageGraph
// pulls and serializes. The graph is a whole-scope snapshot with no paging, so
// an unbounded read makes the response body and the client-side walk grow
// linearly with the asset count; 4000 keeps a large task's graph under a few
// hundred KiB gzipped while still showing every realistic scope. A variable so
// tests can lower it instead of inserting thousands of rows; it is only ever
// rewritten by serial tests (db/coverage_graph_limit_test.go restores it in
// Cleanup), so do not add t.Parallel to a test that reads or writes it.
var coverageGraphNodeLimit = 4000

func assetKey(id int64) string   { return "a:" + strconv.FormatInt(id, 10) }
func companyKey(id int64) string { return "c:" + strconv.FormatInt(id, 10) }

// hostPortOf returns the (host, port) a service / endpoint node hangs off — the
// domain if set, otherwise the URL host, otherwise the IP.
func hostPortOf(n *CoverageGraphNode) (string, int) {
	host, port := n.Domain, n.Port
	if host == "" && n.URL != "" {
		h, p, _ := parseURL(normalizeURL(n.URL))
		host = h
		if port == 0 {
			port = p
		}
	}
	if host == "" {
		host = n.IP
	}
	return host, port
}

// coverageZone assigns a conservative, evidence-based network layer. Public
// domains and public IPs are internet-facing; services/apps/endpoints with a
// public host are boundary exposure; private-address assets are internal.
// Asset kind alone is not sufficient: a public endpoint must not be placed in
// the internal zone merely because its kind is "endpoint".
func coverageZone(n *CoverageGraphNode) {
	if n == nil {
		return
	}
	host := strings.TrimSpace(n.IP)
	if host == "" {
		host = strings.TrimSpace(n.Domain)
	}
	if host == "" && n.URL != "" {
		parsed, _, _ := parseURL(normalizeURL(n.URL))
		host = parsed
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			n.Zone, n.ZoneReason = "internal", "私有、回环或链路本地地址"
			return
		}
	}
	switch n.Kind {
	case "company", "root_domain", "subdomain":
		n.Zone, n.ZoneReason = "internet", "公网域名或外部入口"
	case "service", "app", "endpoint":
		if host != "" {
			n.Zone, n.ZoneReason = "boundary", "存在可访问的域名、IP或URL暴露面"
		} else {
			n.Zone, n.ZoneReason = "internal", "未发现公网主机证据，按业务资产处理"
		}
	case "ip":
		n.Zone, n.ZoneReason = "internet", "未识别为私有地址的IP入口"
	default:
		n.Zone, n.ZoneReason = "internal", "按业务资产默认归类"
	}
}

// BuildCoverageGraph assembles the full coverage graph for a task and its direct
// read-only sources: every in-scope asset plus connector root domains/companies,
// with current-or-source fact anchors reflected in Tested. The legacy expID
// argument is retained for API compatibility; the task registry is authoritative.
// In-scope asset rows are capped at coverageGraphNodeLimit (ordered by asset id);
// when the cap is hit, CoverageGraphData.Truncated is set so callers can say so.
func (s *AssetStore) BuildCoverageGraph(taskID, _ int64) (*CoverageGraphData, error) {
	g := &CoverageGraphData{Nodes: []CoverageGraphNode{}, Edges: []CoverageGraphEdge{}}
	if taskID <= 0 {
		return g, nil
	}
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT a.id, a.type, COALESCE(a.company_id,0),
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''),
       COALESCE(a.app_name,''), COALESCE(a.page_title,''), COALESCE(a.status_code,0),
       (a.id IN (SELECT asset_id FROM tested)) AS tested
FROM assets a JOIN target t ON t.id = a.id
ORDER BY a.id
LIMIT $2`, taskID, coverageGraphNodeLimit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byKey := map[string]*CoverageGraphNode{}
	rootByDomain := map[string]string{} // root domain → node key
	subByDomain := map[string]string{}  // subdomain    → node key
	ipByAddr := map[string]string{}     // ip literal   → node key
	svcByHostPort := map[string]string{}
	svcByHost := map[string]string{}
	companyIDs := map[int64]bool{} // referenced company ids (need a node)

	add := func(n CoverageGraphNode) *CoverageGraphNode {
		if n.Zone == "" {
			coverageZone(&n)
		}
		if _, ok := byKey[n.Key]; ok {
			return byKey[n.Key]
		}
		g.Nodes = append(g.Nodes, n)
		p := &g.Nodes[len(g.Nodes)-1]
		byKey[n.Key] = p
		return p
	}

	read := 0
	for rows.Next() {
		if read >= coverageGraphNodeLimit {
			// 多读的一行（LIMIT N+1）只用来判定「还有更多」，不进图。
			g.Truncated = true
			break
		}
		read++
		var n CoverageGraphNode
		var companyID int64
		if err := rows.Scan(&n.AssetID, &n.Kind, &companyID,
			&n.Domain, &n.RootDomain, &n.IP, &n.URL, &n.Port, &n.ServiceType,
			&n.AppName, &n.PageTitle, &n.StatusCode, &n.Tested); err != nil {
			return nil, err
		}
		n.Key = assetKey(n.AssetID)
		n.CompanyID = companyID
		n.InScope = true
		n.Label = coverageNodeLabel(&n)
		p := add(n)
		switch n.Kind {
		case "root_domain":
			if n.Domain != "" {
				rootByDomain[n.Domain] = p.Key
			}
		case "subdomain":
			if n.Domain != "" {
				subByDomain[n.Domain] = p.Key
			}
		case "ip":
			if n.IP != "" {
				ipByAddr[n.IP] = p.Key
			}
		case "service":
			host, port := hostPortOf(p)
			if host != "" {
				svcByHost[host] = p.Key
				svcByHostPort[host+"|"+strconv.Itoa(port)] = p.Key
			}
		}
		if companyID > 0 {
			companyIDs[companyID] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Connector root domains: any subdomain whose root domain is not itself an
	// in-scope node. Pull the real asset row if one exists (so the drawer shows
	// real detail), else synthesize a bare "r:<domain>" placeholder. Both gray.
	missingRoots := map[string]bool{}
	for _, n := range g.Nodes {
		if n.Kind == "subdomain" && n.RootDomain != "" {
			if _, ok := rootByDomain[n.RootDomain]; !ok {
				missingRoots[n.RootDomain] = true
			}
		}
	}
	for root := range missingRoots {
		var id, companyID int64
		err := s.db.QueryRow(`WITH `+scopeTargetCTE+` SELECT id, COALESCE(company_id,0) FROM assets
WHERE type='root_domain' AND domain=$2 AND id IN (SELECT id FROM target) LIMIT 1`, taskID, root).Scan(&id, &companyID)
		var node CoverageGraphNode
		if err == nil && id > 0 {
			node = CoverageGraphNode{Key: assetKey(id), Kind: "root_domain", AssetID: id,
				CompanyID: companyID, Domain: root, Label: root}
			if companyID > 0 {
				companyIDs[companyID] = true
			}
		} else {
			node = CoverageGraphNode{Key: "r:" + root, Kind: "root_domain", Domain: root, Label: root}
		}
		add(node)
		rootByDomain[root] = node.Key
	}

	// Company nodes for every referenced company id — always gray context.
	for id := range companyIDs {
		key := companyKey(id)
		if _, ok := byKey[key]; ok {
			continue
		}
		var name string
		if err := s.db.QueryRow(`SELECT name FROM companies WHERE id=$1`, id).Scan(&name); err != nil {
			continue
		}
		add(CoverageGraphNode{Key: key, Kind: "company", CompanyID: id,
			Label: name, AssetID: 0})
	}

	// Derived containment edges (only when the parent node exists).
	link := func(childKey, parentKey string) {
		if parentKey == "" || parentKey == childKey {
			return
		}
		if _, ok := byKey[parentKey]; !ok {
			return
		}
		g.Edges = append(g.Edges, CoverageGraphEdge{Src: childKey, Dst: parentKey})
	}
	firstOf := func(keys ...string) string {
		for _, k := range keys {
			if k != "" {
				if _, ok := byKey[k]; ok {
					return k
				}
			}
		}
		return ""
	}
	for i := range g.Nodes {
		n := &g.Nodes[i]
		switch n.Kind {
		case "subdomain":
			link(n.Key, rootByDomain[n.RootDomain])
		case "root_domain", "app", "ip":
			if n.CompanyID > 0 {
				link(n.Key, companyKey(n.CompanyID))
			}
		case "service":
			host, _ := hostPortOf(n)
			link(n.Key, firstOf(
				subByDomain[n.Domain], subByDomain[host],
				ipByAddr[n.IP], ipByAddr[host],
				rootByDomain[n.RootDomain],
			))
		case "endpoint":
			host, port := hostPortOf(n)
			parent := firstOf(
				svcByHostPort[host+"|"+strconv.Itoa(port)], svcByHost[host],
				subByDomain[host], subByDomain[n.Domain], ipByAddr[host], ipByAddr[n.IP],
				rootByDomain[n.RootDomain])
			link(n.Key, parent)
		}
	}
	return g, nil
}

// coverageNodeLabel picks the human label for a coverage-graph node.
func coverageNodeLabel(n *CoverageGraphNode) string {
	switch n.Kind {
	case "endpoint", "service":
		if n.URL != "" {
			return n.URL
		}
	case "app":
		if n.AppName != "" {
			return n.AppName
		}
	}
	for _, v := range []string{n.URL, n.Domain, n.IP, n.AppName, n.RootDomain} {
		if v != "" {
			return v
		}
	}
	return n.Key
}

// ListUntestedAssets returns a task's in-scope, not-yet-tested assets, optionally
// filtered by asset type, paginated. Returns the page + the total count. limit<=0 → 10.
func (s *AssetStore) ListUntestedAssets(taskID, expID int64, typ string, limit, offset int) ([]CoverageAsset, int, error) {
	if limit <= 0 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	typeFilter := ""
	args := []any{taskID, expID}
	if typ != "" {
		typeFilter = " AND t.type = $3"
		args = append(args, typ)
	}
	var total int
	_ = s.db.QueryRow(`WITH `+covTargetCTE+`
SELECT count(*) FROM target t WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter, args...).Scan(&total)
	pageArgs := append(append([]any{}, args...), limit, offset)
	limPos := strconv.Itoa(len(args) + 1)
	offPos := strconv.Itoa(len(args) + 2)
	rows, err := s.db.Query(`WITH `+covTargetCTE+`
SELECT t.id, t.type, t.label FROM target t
WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter+`
ORDER BY t.id LIMIT $`+limPos+` OFFSET $`+offPos, pageArgs...)
	if err != nil {
		return nil, total, err
	}
	defer rows.Close()
	out := []CoverageAsset{}
	for rows.Next() {
		var a CoverageAsset
		if err := rows.Scan(&a.ID, &a.Type, &a.Label); err != nil {
			return nil, total, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}
