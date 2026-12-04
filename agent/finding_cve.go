package agent

import (
	"github.com/Autumn-27/artex/vulnintel"
)

// FindingCVESchema 是 report_finding 的 cve 参数：可选，这条漏洞对应的 CVE 编号。server 启动时也把它补进老库的工具定义里
// （与 reproduction 同一个做法，见 server 的 seedFindingCVETool）。
func FindingCVESchema() map[string]any {
	return str("可选：这条漏洞对应的 CVE 编号（如 CVE-2021-44228），确定对应时再填——返回里会标出它在不在 CISA 的在野利用目录里。不确定就不要填，不要猜。")
}

// decodeFindingCVE 规范 report_finding 的 cve 参数：没给、空串都当没给（空串、nil 错误）；写了但形态不对的返回原因。
// 调用方照常登记漏洞，只是不存编号、在回包里说明——不让一个填错的编号丢掉一条已确认的漏洞。
func decodeFindingCVE(raw string) (string, error) {
	return vulnintel.ParseCVEID(raw)
}
