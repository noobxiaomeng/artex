package agent

import "testing"

// C 证据门槛回归：结构化证据过、纯断言打回；工具名只在带命令行形态时才算证据。
func TestHasVerifiableEvidence(t *testing.T) {
	ok := []string{
		"GET /api/user?id=1 HTTP/1.1 返回 200，id=2 返回他人手机号",
		"curl -s https://t.example.com/admin | grep root",
		"对照实验：带权限返回 {\"code\":0}，不带 Cookie 返回 403",
		"$ nmap -p 6379 t.example.com\n6379/tcp open redis",
		"两次请求：正常 120ms，注入 sleep(5) 后 5120ms，稳定 3 次",
		// 纯命令输出类证据（没有 shell 提示符、没有 URL）：靠命令名 / 响应头的词分支过。
		"dig t.example.com\nt.example.com. IN A 10.0.0.5",
		"nmap -sV t.example.com\n22/tcp open ssh",
		"Content-Type: text/html\n<html><body>ok</body></html>",
		"Set-Cookie: sid=abc; Path=/\nadmin page rendered",
		// 每一条都只靠一个分支过（其余分支都不命中），三组词分支各自被钉住：
		// 只有命令名 curl、没有 URL / 提示符 / 状态码 → 只能由 reEvidenceHTTP 的 curl 分支放行。
		"curl -s -I 10.0.0.5/admin",
		// 只有响应头、没有状态码行 / 命令名 / URL → 只能由 reEvidenceResp 的响应头分支放行。
		"www-authenticate: Basic realm=admin",
		// 只有命令名、没有提示符 / URL / 响应头 → 只能由 reEvidenceShell 的命令名分支放行。
		"ffuf -w dict.txt -u 10.0.0.5/FUZZ",
	}
	for _, ev := range ok {
		if !hasVerifiableEvidence(ev) {
			t.Errorf("应通过: %q", ev)
		}
	}
	bad := []string{
		"存在SQL注入漏洞", "该站点有越权问题", "接口未授权可访问",
		// 词分支按词边界匹配、不是子串：含命令名片段但不是命令/响应头的句子仍然打回。
		"pythonista 风格的脚本写得不错",
		"whoisdata 字段格式不对",
	}
	for _, ev := range bad {
		if hasVerifiableEvidence(ev) {
			t.Errorf("应打回: %q", ev)
		}
	}
}
