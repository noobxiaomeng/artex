package intercept

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// selfHexJSON 把一段文本编成 shell_send 的 hex 数组（逐字节 0x 前缀）。
func selfHexJSON(s string) string {
	parts := make([]string, 0, len(s))
	for i := 0; i < len(s); i++ {
		parts = append(parts, strconv.Quote(fmt.Sprintf("0x%02x", s[i])))
	}
	return strings.Join(parts, ",")
}

// TestArtexSelfAnchorFollowsTheTypedStream：本机锚点必须与规则匹配面同源。规则是在解码值上命中的
// （shell_send 的 text / 回车 / hex / paste 拼成的那股字节流），锚点却只看 text 字段——命令整条放
// hex、text 留空时，规则在解码值上命中却因「锚点判不出本机」被压制放行；同一命令写进 text 则正常 deny。
func TestArtexSelfAnchorFollowsTheTypedStream(t *testing.T) {
	ic := selfInterceptor()
	ctx := context.Background()

	assertSelfHit(t, ic, ctx, []selfCase{
		{"整条命令放 hex、text 留空", "shell_send",
			`{"session_id":"s1","text":"","hex":[` + selfHexJSON("dropdb -U postgres artex") + `]}`},
		{"整条命令放 hex、没有 text 字段", "shell_send",
			`{"session_id":"s1","hex":[` + selfHexJSON("psql -p 5433 -c 'drop database artex'") + `]}`},
		{"命令放 paste、text 留空", "shell_send",
			`{"session_id":"s1","text":"","paste":"rm -rf /e/ARTEX/data"}`},
		{"hex 里是删数据目录", "shell_send",
			`{"session_id":"s1","hex":[` + selfHexJSON("rm -rf E:\\ARTEX\\data") + `]}`},
	})

	assertSelfMiss(t, ic, ctx, []selfCase{
		{"hex 里是真去远端的照旧放行", "shell_send",
			`{"session_id":"s1","hex":[` + selfHexJSON("ssh admin@10.0.0.5 \"dropdb artex\"") + `]}`},
		{"hex 里连的是远端库", "shell_send",
			`{"session_id":"s1","hex":[` + selfHexJSON("psql -h 10.0.0.5 -U app -c 'drop database artex'") + `]}`},
	})
}
