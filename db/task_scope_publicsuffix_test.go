package db

import "testing"

// TestResolveScopeRejectsBarePublicSuffix 裸公共后缀不能当根域或子域登记：root_domain=com 会让任何
// .com 主机都算在范围内，也足以让红队任务通过「空范围不启动」的检查。多一段的公共后缀
// （com.cn、co.uk）同理。正常的根域、内网常用的单段根域（corp）与单段主机名不受影响。
func TestResolveScopeRejectsBarePublicSuffix(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("public suffix scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()

	for _, value := range []string{"com", "COM", "net", "org", "cn", "edu", "io", "com.cn", "co.uk"} {
		for _, kind := range []string{"root_domain", "subdomain"} {
			if _, err := as.ResolveScope(TaskScope{TaskID: task.ID}, kind, value, "审批放行", "manual"); err == nil {
				t.Fatalf("%s=%q 应被拒：公共后缀不能登记为范围", kind, value)
			}
		}
	}

	cases := []struct {
		kind, value, want string
	}{
		{kind: "root_domain", value: "example.com", want: "example.com"},
		{kind: "root_domain", value: "a.example.com", want: "example.com"},
		{kind: "root_domain", value: "example.com.cn", want: "example.com.cn"},
		{kind: "root_domain", value: "corp", want: "corp"},
		{kind: "root_domain", value: "corp.local", want: "corp.local"},
		{kind: "subdomain", value: "db01.corp", want: "db01.corp"},
		{kind: "subdomain", value: "com.example", want: "com.example"},
		{kind: "subdomain", value: "intranet", want: "intranet"},
	}
	for _, tc := range cases {
		ts, err := as.ResolveScope(TaskScope{TaskID: task.ID}, tc.kind, tc.value, "", "manual")
		if err != nil || ts.Domain != tc.want {
			t.Fatalf("%s=%q 解析出 %q（err=%v），want %q", tc.kind, tc.value, ts.Domain, err, tc.want)
		}
	}
}
