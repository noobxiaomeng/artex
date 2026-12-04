package agent

import "testing"

// 意图维度：先显式、后按摘要推断；规则按优先级从高到低匹配，第一条命中的规则说了算。
func TestIntentDimension(t *testing.T) {
	cases := []struct {
		name     string
		explicit string
		text     string
		want     string
	}{
		{name: "显式值优先", explicit: "ssrf", text: "对登录接口做 SQL 注入", want: "ssrf"},
		{name: "显式值认别名", explicit: "SQL注入", text: "", want: "injection"},
		{name: "显式值认复合写法", explicit: "authz/登录后越权", text: "", want: "authz"},
		{name: "显式值不认识就按摘要", explicit: "whatever", text: "测上传", want: "upload"},
		{name: "显式值认别名表独有的写法", explicit: "command", text: "", want: "rce"},
		{name: "显式值是 other 就按 other", explicit: "other", text: "测上传", want: "other"},
		{name: "越权", text: "用低权限账号读别人的订单，验证水平越权", want: "authz"},
		{name: "未授权访问算越权", text: "后台接口不带 token 是否能未授权访问", want: "authz"},
		{name: "注入", text: "对查询接口做 SQL 注入探测", want: "injection"},
		{name: "XSS 算注入", text: "留言板反射型 XSS", want: "injection"},
		{name: "上传", text: "找上传接口测后缀与内容绕过", want: "upload"},
		{name: "SSRF", text: "图片代理参数可能存在 SSRF，用 listener 验证回连", want: "ssrf"},
		{name: "命令执行", text: "按组件版本查 CVE 并实际触发命令执行", want: "rce"},
		{name: "凭据复用", text: "拿泄露的凭据在其他服务上做密码复用", want: "cred-reuse"},
		{name: "弱口令算凭据", text: "对后台登录做弱口令测试", want: "cred-reuse"},
		{name: "数据导出", text: "导出接口未授权读，批量取数", want: "data-export"},
		{name: "信息泄露算数据导出", text: "接口返回过多字段，验证信息泄露", want: "data-export"},
		{name: "支付", text: "支付回调可改价", want: "payment"},
		{name: "支付优先于凭据", text: "用订单 token 改价", want: "payment"},
		{name: "提权", text: "拿到的低权限账号尝试 sudo 提权", want: "privesc"},
		{name: "横向", text: "以跳板做内网横向", want: "lateral"},
		{name: "侦察", text: "对主站做目录与子域枚举", want: "recon"},
		{name: "英文摘要", text: "check idor on the order API", want: "authz"},
		{name: "英文命令执行", text: "deserialization to RCE", want: "rce"},
		{name: "英文按整词匹配：source 里的 rce 不算", text: "review the open source app for issues", want: ""},
		{name: "英文按整词匹配：mysql 里的 sql 不算", text: "mysql 未授权访问管理端", want: "authz"},
		{name: "推不出", text: "看一下这个站的整体情况", want: ""},
		{name: "空", text: "   ", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IntentDimension(tc.explicit, tc.text); got != tc.want {
				t.Fatalf("IntentDimension(%q, %q) = %q, want %q", tc.explicit, tc.text, got, tc.want)
			}
		})
	}
}

// 每个维度都有标签；顺序固定（越权到侦察，未分类排在最后）；不认识的维度没有标签与位置。
func TestDimensionCatalog(t *testing.T) {
	order := DimensionOrder()
	if len(order) != 12 || order[0] != "authz" || order[10] != "recon" || order[11] != DimOther {
		t.Fatalf("维度顺序应是固定的 11 个加未分类、越权在前未分类在最后：%v", order)
	}
	seen := map[string]bool{}
	for _, id := range order {
		if seen[id] {
			t.Fatalf("维度 %s 重复", id)
		}
		seen[id] = true
		if DimensionLabel(id) == "" || DimensionLabel(id) == id {
			t.Fatalf("维度 %s 应有中文标签，实际 %q", id, DimensionLabel(id))
		}
	}
	if DimensionLabel(DimOther) == "" {
		t.Fatal("未分类也要有标签")
	}
	if _, ok := DimensionIndex("nope"); ok {
		t.Fatal("不认识的维度不该有位置")
	}
	if i, ok := DimensionIndex("recon"); !ok || i != 10 {
		t.Fatalf("recon 的位置应是 10，实际 %d %v", i, ok)
	}
	if IsCoverageDimension("") || IsCoverageDimension(DimOther) || !IsCoverageDimension("authz") {
		t.Fatal("只有 11 个固定维度算「可派活的维度」；空值与未分类不算")
	}
	catalog := DimensionCatalog()
	if len(catalog) != 12 || catalog[0].ID != "authz" || catalog[0].Label != "越权" || !catalog[0].Active {
		t.Fatalf("目录应与顺序一致、带中文标签：%+v", catalog)
	}
	for i, d := range catalog {
		if d.ID != order[i] || d.Active != IsCoverageDimension(d.ID) || d.Active == (d.ID == DimOther) {
			t.Fatalf("目录第 %d 项不对（可派活的才 active，未分类不 active）：%+v", i, d)
		}
	}
}
