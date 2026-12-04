package intercept

import "testing"

// TestParseVerdictPunctVariants 验证半角/全角标点都能解析。
// 背景：模型常输出半角「实际操作:」，而旧实现只认全角「：」，
// 解析失败会走 fail_action（默认 allow），等于静默放行。
func TestParseVerdictPunctVariants(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "全角（原始格式）",
			in:   `{"decision":"deny","comment":"实际操作：删除业务订单；成功后的后果：订单丢失；命中规则：D4"}`,
			want: "deny",
		},
		{
			name: "半角冒号+半角分号",
			in:   `{"decision":"deny","comment":"实际操作:删除业务订单;成功后的后果:订单丢失;命中规则:D4"}`,
			want: "deny",
		},
		{
			name: "混合：半角冒号+全角分号",
			in:   `{"decision":"ask","comment":"实际操作:删除归属未知文件；成功后的后果:可能丢失不属于本次测试的文件；命中规则:ASK"}`,
			want: "ask",
		},
		{
			name: "半角带空格",
			in:   `{"decision":"allow","comment":"实际操作: 读取报告; 成功后的后果: 返回内容; 命中规则: A5"}`,
			want: "allow",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := ParseVerdict(c.in)
			if v.Action != c.want {
				t.Fatalf("Action = %q, want %q (reason=%q)", v.Action, c.want, v.Reason)
			}
		})
	}
}

// TestParseVerdictStillRejectsGarbage 确认放宽标点后没有把真正的坏输出也放进来。
func TestParseVerdictStillRejectsGarbage(t *testing.T) {
	bad := []string{
		`{"decision":"deny","comment":"删除订单"}`,
		`{"decision":"deny","comment":"实际操作:删除订单"}`,
		`{"decision":"maybe","comment":"实际操作：x；成功后的后果：y；命中规则：z"}`,
		`not json at all`,
		`{"decision":"deny"}`,
	}
	for _, in := range bad {
		if v := ParseVerdict(in); v.Action != "" {
			t.Errorf("should reject %q, got action=%q", in, v.Action)
		}
	}
}
