package db

import "testing"

// 锚定表回归：只压不抬、命中序、表外类别不动。
func TestCapSeverity(t *testing.T) {
	cases := []struct {
		name      string
		vulnclass string
		model     string
		want      string
		wantHit   bool
	}{
		{"验证码类虚高压回", "认证缺陷 / 无频控在线口令猜测（验证码缺失）", "medium", "low", true},
		{"验证码绕走medium组", "登录验证码绕过（OCR 自动识别）", "high", "medium", true},
		{"验证码缺失命中low组", "图形验证码缺失", "medium", "low", true},
		{"验证码类自报low保留", "登录无验证码", "low", "low", true},
		{"账号枚举high压回", "用户枚举 oracle", "high", "low", true},
		{"一般信息泄露压medium", "接口信息泄露", "high", "medium", true},
		{"敏感泄露自报medium保留", "敏感信息泄露", "medium", "medium", true},
		{"未授权critical压high", "未授权访问管理面板", "critical", "high", true},
		{"越权high保留", "水平越权", "high", "high", true},
		{"注入类不锚定", "SQL注入", "critical", "critical", false},
		{"RCE不锚定", "远程代码执行 RCE", "critical", "critical", false},
		{"反射XSS压medium", "反射型XSS", "high", "medium", true},
		{"英文枚举关键词", "User Enumeration", "medium", "low", true},
		{"大小写不敏感", "BRUTE FORCE", "high", "low", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, hit := CapSeverity(tc.vulnclass, tc.model)
			if got != tc.want || hit != tc.wantHit {
				t.Fatalf("CapSeverity(%q, %q) = (%q, %v), want (%q, %v)",
					tc.vulnclass, tc.model, got, hit, tc.want, tc.wantHit)
			}
		})
	}
}

func TestSeverityRank(t *testing.T) {
	for s, want := range map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4, "": 0, "urgent": 0} {
		if got := severityRank(s); got != want {
			t.Errorf("severityRank(%q) = %d, want %d", s, got, want)
		}
	}
}
