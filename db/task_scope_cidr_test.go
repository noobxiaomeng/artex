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
