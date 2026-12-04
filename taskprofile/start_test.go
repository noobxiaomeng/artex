package taskprofile

import "testing"

// TestStartBlockedMatrix 钉住「红队空初始范围不启动、通用/SRC 空范围照常启动」的判定矩阵。
// 判定只看两件事：档位是否要求初始范围 + 执行侧能判定的初始范围行数是否为 0。
//
// 安全复核问题 3：company / icp / keyword 行满足「行数 1」，但执行侧把 company 行整条丢弃、
// icp 行永不命中、keyword 行只放宽不限主机，matcher 落到 ScopeUnknown 而闸门对 Unknown
// 一律放行。所以空范围闸门只数可判定的 root_domain/subdomain/ip/cidr 行。
func TestStartBlockedMatrix(t *testing.T) {
	cases := []struct {
		name  string
		def   *Definition
		rows  int
		block bool
	}{
		{
			name:  "general 空范围不拦",
			def:   &Definition{Key: "general", Scope: Scope{RequireInitialScope: false}},
			rows:  0,
			block: false,
		},
		{
			name:  "src 空范围不拦",
			def:   &Definition{Key: "src", Scope: Scope{RequireInitialScope: false}},
			rows:  0,
			block: false,
		},
		{
			name:  "redteam 空范围拦",
			def:   &Definition{Key: "redteam", Scope: Scope{RequireInitialScope: true}},
			rows:  0,
			block: true,
		},
		{
			name:  "redteam 有范围不拦",
			def:   &Definition{Key: "redteam", Scope: Scope{RequireInitialScope: true}},
			rows:  1,
			block: false,
		},
		{
			name:  "def 为 nil 不拦",
			def:   nil,
			rows:  0,
			block: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := StartBlocked(c.def, c.rows); got != c.block {
				t.Fatalf("StartBlocked = %v, want %v", got, c.block)
			}
		})
	}
}

// TestJudgeableInitialScopeRows 钉住「哪些初始范围行算数」：company/icp/keyword 不算，
// root_domain/subdomain/ip/cidr 算，三 + 三者皆空的坏行不算；来源侧 pending 行不算。
func TestJudgeableInitialScopeRows(t *testing.T) {
	cid := int64(7)
	rows := []JudgeableScopeRow{
		{Kind: "company", CompanyID: &cid},
		{Kind: "icp", Value: "京ICP备12345号"},
		{Kind: "keyword", Value: "acme"},
		{Kind: "root_domain", Domain: "corp.internal"},
		{Kind: "subdomain", Domain: "api.corp.internal"},
		{Kind: "ip", Net: "10.0.0.5/32"},
		{Kind: "cidr", Net: "10.0.0.0/24"},
		{Kind: "root_domain"},             // 坏行：Domain 空
		{Kind: "cidr", Source: "pending"}, // 待授权条目不算
		{Kind: "root_domain", Domain: "pending.test", Source: "pending"},
	}
	if got := CountJudgeableInitialScopeRows(rows); got != 4 {
		t.Fatalf("可判定行数 = %d, want 4", got)
	}

	cases := []struct {
		name  string
		rows  []JudgeableScopeRow
		count int
	}{
		{"空切片 0", nil, 0},
		{"只有 company 0", []JudgeableScopeRow{{Kind: "company", CompanyID: &cid}}, 0},
		{"只有 icp 0", []JudgeableScopeRow{{Kind: "icp", Value: "京ICP备1号"}}, 0},
		{"只有 keyword 0", []JudgeableScopeRow{{Kind: "keyword", Value: "acme"}}, 0},
		{"一条 ip 1", []JudgeableScopeRow{{Kind: "ip", Net: "10.0.0.5/32"}}, 1},
		{"一条 root_domain 1", []JudgeableScopeRow{{Kind: "root_domain", Domain: "a.test"}}, 1},
		{"只有 pending 行 0", []JudgeableScopeRow{{Kind: "root_domain", Domain: "p.test", Source: "pending"}}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := CountJudgeableInitialScopeRows(c.rows); got != c.count {
				t.Fatalf("CountJudgeableInitialScopeRows = %d, want %d", got, c.count)
			}
		})
	}
}

// TestStartBlockedIgnoresUnjudgeableOnly 安全复核问题 3 的核心：只有 company/icp/keyword
// 行时，红队档仍须拦（否则一条 company 行就能让红队任务启动，之后对任意公网主机都不触发
// out_of_scope_action=ask）。
func TestStartBlockedIgnoresUnjudgeableOnly(t *testing.T) {
	redteam := &Definition{Key: "redteam", Scope: Scope{RequireInitialScope: true}}
	cid := int64(7)
	unjudgeable := []JudgeableScopeRow{
		{Kind: "company", CompanyID: &cid},
		{Kind: "icp", Value: "京ICP备12345号"},
		{Kind: "keyword", Value: "acme"},
	}
	if got := StartBlocked(redteam, CountJudgeableInitialScopeRows(unjudgeable)); !got {
		t.Fatal("只有 company/icp/keyword 行的红队任务不该被当成「有初始范围」")
	}
	withHost := append(append([]JudgeableScopeRow{}, unjudgeable...), JudgeableScopeRow{Kind: "root_domain", Domain: "a.test"})
	if got := StartBlocked(redteam, CountJudgeableInitialScopeRows(withHost)); got {
		t.Fatal("含可判定主机行的红队任务不该被拦")
	}
}
