package intercept

// 解码值匹配的适用面（2026-11-26 评审裁定，问题 8）：
//
// 解码值（把 tool_input JSON 解成字符串值再匹配，见 inputStrings）是为了堵
// 「换行 / 制表符 / heredoc / \u003e 转义之后才现形」的绕过，只应作用于
// **会被执行、会发起操作**的输入面。纯数据面（搜索词、抓取提示词）不参与解码值
// 匹配，否则查资料会成片误拦。
//
// 2026-11-27 裁定（换人复核后）：把「纯数据 heredoc 正文从匹配面剔除」整体撤销。
// 靠静态分析判断「这段 heredoc 正文会不会被执行」每收紧一轮就冒出新的可执行形态
// （cat 的 &>/&>>/>& 输出目标、tee 自己的 stdout 重定向、执行方路径是变量/通配/
// $PWD/python -c 内联、source 进来的同名函数……），是方向本身的问题。故 Bash /
// shell_open / shell_send 的 heredoc 正文一律照改动前的口径参与匹配：原始匹配面与
// 解码值都包含它。写文档时的误拦由改用 Write 工具避免（其正文本就不参与匹配，
// 2026-11-18 起就是这个口径）。这里只保留「不做解码值匹配」的工具清单。

import (
	"encoding/json"
	"strconv"
	"strings"
)

// noDecodedValueTools：纯数据/取数工具，不做解码值匹配（只按原始匹配面判）。
var noDecodedValueTools = map[string]bool{
	"web_search": true,
	"WebFetch":   true,
}

// decodedMatchValues 返回一次 Match 的解码值匹配面（只作用在 tool_input 规则上，
// 见 matchAnyRule）：
//   - 纯数据工具（web_search / WebFetch）返回 nil，等于不做解码值匹配；
//   - shell_send 多带一股实际写进终端的内容，见 shellSendStream；
//   - 其它工具照旧取全部字符串值（与改造前一致）。
func decodedMatchValues(toolName string, subject []byte) []string {
	if noDecodedValueTools[toolName] {
		return nil
	}
	values := inputStrings(subject)
	if toolName == "shell_send" {
		values = append([]string{shellSendStream(subject)}, values...)
	}
	return values
}

// shellSendStream 按 SDK 的顺序拼出 shell_send 实际写进终端的内容：text、回车（submit）、
// keys、hex 解出的字节、paste（.custom/norma/tool/shell_tools.go:206-229 的写入顺序）。
// 它们进的是同一个终端，逐个字段看是几段无害的文字，拼起来才是一条命令；hex 的内容更是
// 只有解码后才看得见。
//
// keys 也要拼：space / tab / enter 正是构造主机实参所需的分隔符，`text:"ssh"` +
// `keys:["space"]` + `hex:[db09\r]` 在终端里是 `ssh db09`。把 keys 漏掉，同一次调用就能
// 既给出命令又给出分隔符而提取不到目标。
func shellSendStream(subject []byte) string {
	var in struct {
		Text   string   `json:"text"`
		Submit bool     `json:"submit"`
		Keys   []string `json:"keys"`
		Hex    []string `json:"hex"`
		Paste  string   `json:"paste"`
	}
	if json.Unmarshal(subject, &in) != nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(in.Text)
	if in.Submit {
		b.WriteByte('\n') // 回车之后的内容另起一行
	}
	for _, k := range in.Keys {
		if v, ok := shellSendKeyBytes(k); ok {
			b.WriteString(v)
		}
	}
	for _, h := range in.Hex {
		if v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "0x"), 16, 8); err == nil {
			b.WriteByte(byte(v))
		}
	}
	b.WriteString(in.Paste)
	return b.String()
}

// shellSendNamedKeys 与 SDK 的 namedKeys 同口径（.custom/norma/tool/shell_session.go:420-425）。
var shellSendNamedKeys = map[string]string{
	"enter": "\r", "return": "\r", "tab": "\t", "esc": "\x1b", "escape": "\x1b",
	"backspace": "\x7f", "space": " ", "up": "\x1b[A", "down": "\x1b[B",
	"right": "\x1b[C", "left": "\x1b[D", "home": "\x1b[H", "end": "\x1b[F",
	"pageup": "\x1b[5~", "pagedown": "\x1b[6~", "delete": "\x1b[3~", "insert": "\x1b[2~",
}

// shellSendKeyBytes 与 SDK 的 keyToBytes 同口径：具名键 → 字节；ctrl+<字母> → 控制字节；
// 未知按键在 SDK 侧会让整次调用报错（不会写入），这里按「不写入」处理。
func shellSendKeyBytes(k string) (string, bool) {
	k = strings.ToLower(strings.TrimSpace(k))
	if v, ok := shellSendNamedKeys[k]; ok {
		return v, true
	}
	if strings.HasPrefix(k, "ctrl+") && len(k) == 6 {
		c := k[5]
		switch {
		case c >= 'a' && c <= 'z':
			return string([]byte{c & 0x1f}), true
		case c == '[':
			return "\x1b", true
		case c == '\\':
			return "\x1c", true
		}
	}
	return "", false
}
