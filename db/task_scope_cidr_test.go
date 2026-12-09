package db

import "testing"

// TestResolveScopeNormalizesCIDR 非规范网段（10.0.0.1/24，掩码右侧有置位）Go 的 ParseCIDR 接受，
// PostgreSQL 的 cidr 类型拒绝。ResolveScope 解析出来就该是网络地址（10.0.0.0/24），否则登记网段
// 会以数据库报错收场；范围判定（intercept.ScopeMatcher）归一后的口径也是网络地址。
func TestResolveScopeNormalizesCIDR(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("cidr normalize scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()

	cases := []struct{ in, want string }{
		{"10.0.0.1/24", "10.0.0.0/24"},
		{"10.0.0.255/24", "10.0.0.0/24"},
		{"192.168.1.0/24", "192.168.1.0/24"},
		{"fd00::1/64", "fd00::/64"},
		{"fd12:3456:789a:1::/48", "fd12:3456:789a::/48"},
	}
	for _, tc := range cases {
		ts, err := as.AddAgentScope(task.ID, "cidr", tc.in, "", "manual")
		if err != nil {
			t.Fatalf("cidr=%q 登记失败: %v", tc.in, err)
		}
		if ts.Net != tc.want {
			t.Fatalf("cidr=%q 解析出 %q，want %q", tc.in, ts.Net, tc.want)
		}
		var stored string
		err = d.QueryRow(`SELECT net::text FROM task_scope WHERE task_id=$1 AND net=$2::cidr`, task.ID, tc.want).Scan(&stored)
		if err != nil || stored != tc.want {
			t.Fatalf("cidr=%q 回读库: net=%q err=%v，want %q", tc.in, stored, err, tc.want)
		}
	}

	// 单个 IP 照旧是主机位 /32、/128。
	for in, want := range map[string]string{"10.0.0.7": "10.0.0.7/32", "fd00::7": "fd00::7/128"} {
		ts, err := as.ResolveScope(TaskScope{TaskID: task.ID}, "ip", in, "", "manual")
		if err != nil || ts.Net != want || ts.Kind != "ip" {
			t.Fatalf("ip=%q 解析出 %q（kind=%s err=%v），want %q", in, ts.Net, ts.Kind, err, want)
		}
	}
}

// TestResolveScopeRejectsIPv4Mapped 钉住 IPv4-mapped 写法（::ffff:a.b.c.d）不能绕过 /0 守卫、
// 也不能登记成匹配不到任何主机的范围：
//   - 裸 ::ffff:10.0.0.1 拼原样串 "/32" 会让 ParseCIDR 得到 ::/32（128 位掩码的前 32 位全零），
//     落库后一条主机都匹配不到——范围闸门静默失效。
//   - ::ffff:0:0/96 的 128 位掩码 ones=96≠0，绕过 /0 守卫；ipnet.String() 归一成 0.0.0.0/0 落库，
//     一次写入就把整个 IPv4 变成授权范围。
func TestResolveScopeRejectsIPv4Mapped(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("ipv4-mapped scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()

	// 裸 IPv4-mapped 地址：按 IPv4 主机位登记，匹配得到 10.0.0.1。
	ts, err := as.ResolveScope(TaskScope{TaskID: task.ID}, "ip", "::ffff:10.0.0.1", "", "manual")
	if err != nil {
		t.Fatalf("::ffff:10.0.0.1 应当能登记成 IPv4 主机位: %v", err)
	}
	if ts.Net != "10.0.0.1/32" || ts.Kind != "ip" {
		t.Fatalf("::ffff:10.0.0.1 应当归一成 10.0.0.1/32，得到 %q（kind=%s）", ts.Net, ts.Kind)
	}

	// 等价于整个 IPv4 的 /0：必须被 /0 守卫拒掉，不能落成 0.0.0.0/0。
	if ts, err := as.ResolveScope(TaskScope{TaskID: task.ID}, "cidr", "::ffff:0:0/96", "", "manual"); err == nil {
		t.Fatalf("::ffff:0:0/96 覆盖整个 IPv4，应当被 /0 守卫拒绝，得到 net=%q", ts.Net)
	}

	// 合法的 IPv4-mapped 网段：归一成 IPv4 网段。
	ts, err = as.AddAgentScope(task.ID, "cidr", "::ffff:10.0.0.0/120", "", "manual")
	if err != nil {
		t.Fatalf("::ffff:10.0.0.0/120 应当能登记: %v", err)
	}
	if ts.Net != "10.0.0.0/24" {
		t.Fatalf("::ffff:10.0.0.0/120 应当归一成 10.0.0.0/24，得到 %q", ts.Net)
	}
	// 落库的确实是 IPv4 网段（不是 0.0.0.0/0、也不是匹配不到的怪网段）。
	var stored string
	if err := d.QueryRow(`SELECT net::text FROM task_scope WHERE task_id=$1 AND kind='cidr' AND net IS NOT NULL`, task.ID).Scan(&stored); err != nil {
		t.Fatalf("回读库: %v", err)
	}
	if stored != "10.0.0.0/24" {
		t.Fatalf("库里应当只有 10.0.0.0/24 这一条网段，得到 %q", stored)
	}

	// 纵深防御：即使调用方绕开 ResolveScope 直接构造 ts（Kind/Net 手填），RecordManualScope 也不许把
	// IPv4-mapped 的 /0 等价物落成 manual 行——128 位掩码 ones=96 会绕过那里的 /0 守卫。
	if ok, err := as.RecordManualScope(task.ID, TaskScope{Kind: "cidr", Net: "::ffff:0:0/96"}); err == nil || ok {
		t.Fatalf("RecordManualScope 应当拒掉 ::ffff:0:0/96（等价 0.0.0.0/0），得到 ok=%v err=%v", ok, err)
	}

	// 前缀 <96 的 mapped 写法：128 位掩码会把地址抹成 ::，ipnet.String() 得到 ::/32、::/64、::/95
	// ——ones 都不是 0，既不撞 /0 守卫、也匹配不到任何 IPv4 主机（范围闸门静默失效）。必须报错，
	// 不能静默变形落库。
	for _, in := range []string{"::ffff:10.0.0.1/32", "::ffff:10.0.0.0/64", "::ffff:10.0.0.0/95"} {
		if ts, err := as.ResolveScope(TaskScope{TaskID: task.ID}, "cidr", in, "", "manual"); err == nil {
			t.Fatalf("prefix<96 的 mapped 写法 %q 应当报错（否则会静默落成匹配不到主机的 IPv6 网段），得到 net=%q", in, ts.Net)
		}
		if ok, err := as.RecordManualScope(task.ID, TaskScope{Kind: "cidr", Net: in}); err == nil || ok {
			t.Fatalf("RecordManualScope 应当拒掉 prefix<96 的 mapped 写法 %q，得到 ok=%v err=%v", in, ok, err)
		}
	}
	// 这三条都不许落库（task 上只有前面那条合法的 10.0.0.0/24）。
	var cidrNets []string
	rows, err := d.Query(`SELECT net::text FROM task_scope WHERE task_id=$1 AND kind='cidr' AND net IS NOT NULL ORDER BY net`, task.ID)
	if err != nil {
		t.Fatalf("回读库: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatalf("回读库: %v", err)
		}
		cidrNets = append(cidrNets, s)
	}
	if len(cidrNets) != 1 || cidrNets[0] != "10.0.0.0/24" {
		t.Fatalf("库里应当只有合法的 10.0.0.0/24 这一条网段，得到 %v", cidrNets)
	}
}

// TestRegisterTaskAssetScopesRejectsIPv4Mapped 钉住「新增测试资产」入口（POST /api/tasks/{id}/assets →
// RegisterTaskAssetScopes）：它不经过 ResolveScope，而是 ParseScopeInput → ParseScopeLine，后者只按
// 字面位数判宽度（mapped 写法是 128 位 /96，轻松通过），随后原样交给 upsertTaskScopeResult 落库。
// 修复前 ::ffff:0:0/96 在这里会被 ipnet.String() 归一成 0.0.0.0/0 落成 manual 行——一次写入就把
// 整个 IPv4 变成授权范围。
func TestRegisterTaskAssetScopesRejectsIPv4Mapped(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("manual asset mapped scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()

	// 整个 IPv4 的等价物：必须整条请求失败（原子），库里不留任何 /0 行。
	if _, err := as.RegisterTaskAssetScopes(task.ID, []ScopeInput{{Kind: "cidr", Value: "::ffff:0:0/96"}}); err == nil {
		t.Fatal("::ffff:0:0/96 覆盖整个 IPv4，RegisterTaskAssetScopes 应当报错")
	}
	var wide int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND kind IN ('ip','cidr') AND net='0.0.0.0/0'::cidr`, task.ID).Scan(&wide); err != nil {
		t.Fatalf("回读库: %v", err)
	}
	if wide != 0 {
		t.Fatalf("「新增测试资产」入口把整个 IPv4 落成了 %d 条 0.0.0.0/0 范围行", wide)
	}
	// prefix<96 的 mapped 写法同样不许静默落成匹配不到主机的 IPv6 网段。
	if _, err := as.RegisterTaskAssetScopes(task.ID, []ScopeInput{{Kind: "cidr", Value: "::ffff:10.0.0.0/64"}}); err == nil {
		t.Fatal("::ffff:10.0.0.0/64（prefix<96）应当报错")
	}

	// 合法的 mapped 网段照旧能登记，且落成 IPv4 网段（说明守卫没把正常写法一起拦掉）。
	if _, err := as.RegisterTaskAssetScopes(task.ID, []ScopeInput{{Kind: "cidr", Value: "::ffff:10.0.0.0/120"}}); err != nil {
		t.Fatalf("::ffff:10.0.0.0/120 应当能登记: %v", err)
	}
	var stored string
	if err := d.QueryRow(`SELECT net::text FROM task_scope WHERE task_id=$1 AND kind='cidr'`, task.ID).Scan(&stored); err != nil {
		t.Fatalf("回读库: %v", err)
	}
	if stored != "10.0.0.0/24" {
		t.Fatalf("::ffff:10.0.0.0/120 应当落成 10.0.0.0/24，得到 %q", stored)
	}
}

// TestUpsertTaskScopeRejectsUnboundedAndMappedNet 钉住所有写入路径的汇合点 upsertTaskScopeResult：
// 它不只服务 RegisterTaskAssetScopes，agent 侧 hand-built 的 TaskScope（Kind/Net 手填，不经
// ResolveScope）也从这里落库。守卫放在这里，新增入口自动被覆盖；绕过它（把 guardTaskScopeNet
// 撤掉）时本用例必红。
func TestUpsertTaskScopeRejectsUnboundedAndMappedNet(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("upsert scope guard", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()

	for _, net := range []string{"0.0.0.0/0", "::/0", "::ffff:0:0/96", "::ffff:10.0.0.0/64"} {
		if _, err := as.upsertTaskScopeResult(TaskScope{TaskID: task.ID, Kind: "cidr", Net: net}); err == nil {
			t.Fatalf("upsertTaskScopeResult 应当拒掉 %q（/0 等价物或匹配不到主机的 mapped 网段）", net)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, task.ID).Scan(&n); err != nil {
		t.Fatalf("回读库: %v", err)
	}
	if n != 0 {
		t.Fatalf("被拒的网段落了 %d 条范围行", n)
	}

	// 正常网段照旧：非规范写法归一成网络地址，mapped 写法归一成 IPv4。
	if _, err := as.upsertTaskScopeResult(TaskScope{TaskID: task.ID, Kind: "cidr", Net: "10.0.0.1/24"}); err != nil {
		t.Fatalf("10.0.0.1/24 应当能落库: %v", err)
	}
	if _, err := as.upsertTaskScopeResult(TaskScope{TaskID: task.ID, Kind: "cidr", Net: "::ffff:10.0.0.0/120"}); err != nil {
		t.Fatalf("::ffff:10.0.0.0/120 应当能落库: %v", err)
	}
	var stored string
	if err := d.QueryRow(`SELECT net::text FROM task_scope WHERE task_id=$1 AND kind='cidr' AND net='10.0.0.0/24'::cidr`, task.ID).Scan(&stored); err != nil {
		t.Fatalf("非规范网段应当归一成 10.0.0.0/24 落库: %v", err)
	}
}
