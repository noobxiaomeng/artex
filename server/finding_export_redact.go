package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/redact"
)

// 导出脱敏：漏洞导出（md / md-zip / src / csv / json）、单条导出、任务报告，在带出系统之前
// 把凭据换掉——证据原文、详细报告、摘要里的报文与 curl 命令，流量绑定的地址与头，证据包里的
// request.http / request.bin 与 manifest。库里的原文不动，只改这份导出副本。
//
// 默认开。请求里带 redact=0 才原样导出（自己拿去复测时用），响应头 X-ARTEX-Redacted 如实标出
// 这份文件是哪一种。

// exportRedacted 报告这次导出要不要脱敏：默认开，redact=0 关。
func exportRedacted(r *http.Request) bool {
	return r.URL.Query().Get("redact") != "0"
}

// markExport 在响应头上标出这次导出有没有脱敏。
func markExport(w http.ResponseWriter, redacted bool) {
	value := "1"
	if !redacted {
		value = "0"
	}
	w.Header().Set("X-ARTEX-Redacted", value)
}

// exportRedactionNotice 是脱敏导出开头的一行说明。Markdown 里是注释，渲染时不显示。
const exportRedactionNotice = "<!-- ARTEX 导出已脱敏：凭据头（Cookie、Authorization 等）、地址与表单里的凭据参数已替换为 [REDACTED]。需要原始报文请在 ARTEX 里查看，或导出时带 redact=0。 -->\n\n"

// exportNoticeMarkdown 给导出的 Markdown 加上脱敏说明（只在脱敏时加）。
func exportNoticeMarkdown(text string, redacted bool) string {
	if !redacted {
		return text
	}
	return exportRedactionNotice + text
}

// redactEvidence 脱一段证据原文（裸的请求 / curl 命令，或「说明 + 围栏代码块」），
// 规则在 redact.Evidence，与交付报告的推导共用。
func redactEvidence(text string) string {
	next, _ := redact.Evidence(text)
	return next
}

// redactFindingsForExport 就地脱敏一批漏洞的导出副本。响应正文不在这里——它可能是泄露类漏洞
// 的证据，要原样带出；证据包里的请求正文另见 finding_traffic_export.go。
//
// Name / VulnClass 也脱：导出的标题（md/src/csv 的标题、json 的 name、md-zip 的条目名、
// src 的「漏洞地址」）都取自 Name，标题里带 ?token=… 会原样带出系统。
func redactFindingsForExport(fs []*db.DBFinding) {
	for _, f := range fs {
		if f == nil {
			continue
		}
		f.Name, _ = redact.Markdown(f.Name)
		f.VulnClass, _ = redact.URLTokens(f.VulnClass)
		f.Summary, _ = redact.Markdown(f.Summary)
		f.IntakeReason, _ = redact.URLTokens(f.IntakeReason)
		f.Evidence = redactEvidence(f.Evidence)
		f.Report, _ = redact.Markdown(f.Report)
		for i := range f.TrafficBindings {
			b := &f.TrafficBindings[i]
			b.Note, _ = redact.URLTokens(b.Note)
			b.Snapshot.URL = redact.URL(b.Snapshot.URL)
			b.Snapshot.ReqHead, _ = redact.HTTPMessage(b.Snapshot.ReqHead)
			b.Snapshot.RespHead, _ = redact.HTTPMessage(b.Snapshot.RespHead)
		}
	}
}

// redactReportNodes 给任务报告用的漏洞节点副本：摘要、名称与 PoC 里的凭据已脱敏。库里的节点不动。
func redactReportNodes(nodes []*db.Node) []*db.Node {
	out := make([]*db.Node, len(nodes))
	for i, n := range nodes {
		copied := *n
		if payload, ok := redactNodePayload(n.Payload); ok {
			copied.Payload = payload
		}
		out[i] = &copied
	}
	return out
}

// redactNodePayload 脱敏一个节点的 payload；没有可脱的内容时 ok 为 false（原样用），
// 免得把数字重新格式化一遍。
func redactNodePayload(raw []byte) ([]byte, bool) {
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, false
	}
	changed := false
	// name / vulnclass：任务报告的标题行取自这两个字段，标题里带 ?token=… 会原样带出。
	if name, ok := payload["name"].(string); ok {
		if next, _ := redact.Markdown(name); next != name {
			payload["name"], changed = next, true
		}
	}
	if vulnclass, ok := payload["vulnclass"].(string); ok {
		if next, _ := redact.URLTokens(vulnclass); next != vulnclass {
			payload["vulnclass"], changed = next, true
		}
	}
	if summary, ok := payload["summary"].(string); ok {
		if next, _ := redact.URLTokens(summary); next != summary {
			payload["summary"], changed = next, true
		}
	}
	if evidence, ok := payload["evidence"].(map[string]any); ok {
		if poc, ok := evidence["poc"].(string); ok {
			if next := redactEvidence(poc); next != poc {
				evidence["poc"], changed = next, true
			}
		}
	}
	if !changed {
		return nil, false
	}
	out, err := json.Marshal(payload)
	return out, err == nil
}

// redactExchange 把一条报文（头 + 正文）整体脱敏后再拆回头与正文。请求脱查询串、凭据头和
// 按内容类型认得出的凭据字段；响应只脱头。二进制正文不会被改动：脱敏只认得出文本报文。
func redactExchange(head string, body []byte) (string, []byte) {
	full := strings.TrimRight(head, "\r\n") + "\n\n" + string(body)
	next, _ := redact.HTTPMessage(full)
	if next == full {
		return head, body
	}
	cut := strings.Index(next, "\n\n")
	return next[:cut], []byte(next[cut+2:])
}
