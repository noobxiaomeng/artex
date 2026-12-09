package agent

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// 阶段 4.1：证据逐字回验。引文 = evidence 里的锚点（路径 / 域名 / 哈希 / 编号这类
// 模型编不出来的 ASCII 词段），逐个到出处里做子串查找。用例取自线上 evidence 的真实写法。

func TestEvidenceAnchors(t *testing.T) {
	for _, tc := range []struct {
		name, evidence string
		want           []string
	}{
		{"以 / 起头、不带数字也不带点的绝对路径也算", "POST /webapi/configservice/getkmsvalue HTTP/1.1", []string{"webapi/configservice/getkmsvalue"}},
		{"中文叙述里夹着的绝对路径", "未授权接口 /webapi/configservice/getkmsvalue 可直接访问", []string{"webapi/configservice/getkmsvalue"}},
		{"以 / 起头但只有一段的不算", "请求 /configservice 返回 200", nil},
		{"以 / 起头但段里有单字母的不算", "POST /a/b/configservice HTTP/1.1", nil},
		{"不以 / 起头的斜杠词段不算（和缩写罗列分不开）", "接口 admin/configservice 返回 200", nil},
		{"带版本号或文件名的路径算", "GET /api/v2/users/export.csv 返回 200", []string{"api/v2/users/export.csv"}},
		{"叙述里用斜杠连起来的缩写不算", "全程无 Cookie/token、无 Origin/Referer，companyTaxId/companyAddress/phone/bankName/bankAccount 逐个核对", nil},
		{"头部行里的域名", "Host: banmore.meituan.com", []string{"banmore.meituan.com"}},
		{"标签后的哈希只取值", "sha256=1bd2ead8de1776b04ab75930b4a23b1cbf9bca85823a66c38dd2b8e1e6252041，密钥长度 32", []string{"1bd2ead8de1776b04ab75930b4a23b1cbf9bca85823a66c38dd2b8e1e6252041"}},
		{"JSON 里的值", `{"traceId":"20261112005811_d0333d34707a"}`, []string{"20261112005811_d0333d34707a"}},
		{"带端口的地址、版本号、状态行太短太通用，不算", "经平台记录代理 127.0.0.1:8788 出网，UA Chrome/126，HTTP/1.1 200", nil},
		{"纯字母的头部名、MIME 类型、通用参数名都不算", "Content-Type: application/json;charset=UTF-8 --path-as-is S-Ca-Signature Access-Control-Expose-Headers", nil},
		{"省略号与句点修掉", "返回 .../mNTJiHgFmDNP/bpo/628a793c-….txt 详见 E:/ARTEX/data/tasks/19/i13331/out.json.", []string{"mNTJiHgFmDNP/bpo/628a793c", "ARTEX/data/tasks/19/i13331/out.json"}},
		{"流量编号", "（traffic 1794410297-4202，直连出口）", []string{"1794410297-4202"}},
		{"响应里的节点名", "Server: tjtx40-0-68.zhuanos.com，正文 <td>Server:</td>", []string{"tjtx40-0-68.zhuanos.com"}},
		{"重复的锚点只算一个，按首次出现的顺序", "GET https://a.example.com/x-y-z-123 然后 https://a.example.com/x-y-z-890 与 https://a.example.com/x-y-z-123", []string{"a.example.com/x-y-z-123", "a.example.com/x-y-z-890"}},
		{"只有中文叙述：没有锚点", "该接口未授权返回了全部用户的个人信息，存在越权读取。", nil},
		{"空串", "  \n ", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := evidenceAnchors(tc.evidence); !slices.Equal(got, tc.want) {
				t.Fatalf("anchors = %q\nwant      %q", got, tc.want)
			}
		})
	}
}

func TestEvidenceAnchorsAreCapped(t *testing.T) {
	var b strings.Builder
	for i := range evidenceAnchorCap + 100 {
		fmt.Fprintf(&b, " host-%04d.example.com/path", i)
	}
	got := evidenceAnchors(b.String())
	if len(got) != evidenceAnchorCap || got[0] != "host-0000.example.com/path" || got[evidenceAnchorCap-1] != fmt.Sprintf("host-%04d.example.com/path", evidenceAnchorCap-1) {
		t.Fatalf("len=%d，期望截到 %d 个并保留最先出现的", len(got), evidenceAnchorCap)
	}
}

func TestEvidenceVerifyMode(t *testing.T) {
	for in, want := range map[string]EvidenceVerifyMode{
		"off": EvidenceVerifyOff, "OFF": EvidenceVerifyOff, " off ": EvidenceVerifyOff,
		"block": EvidenceVerifyBlock, " Block": EvidenceVerifyBlock,
		"warn": EvidenceVerifyWarn, "": EvidenceVerifyWarn, "strict": EvidenceVerifyWarn,
	} {
		if got := EvidenceVerifyModeFromString(in); got != want {
			t.Errorf("FromString(%q) = %v, want %v", in, got, want)
		}
	}
	for m, want := range map[EvidenceVerifyMode]string{EvidenceVerifyOff: "off", EvidenceVerifyWarn: "warn", EvidenceVerifyBlock: "block"} {
		if got := m.String(); got != want {
			t.Errorf("String(%d) = %q, want %q", m, got, want)
		}
	}
}

func TestToolOutputLedgerKeepsLatestWithinLimits(t *testing.T) {
	l := &toolOutputLedger{maxEntries: 2, maxBytes: 1 << 20, entryCap: 10}
	l.Add("first-aaaaaa") // 超过单条上限：留头部
	l.Add("   ")          // 空白不算一条
	l.Add("second-bbbbbb")
	l.Add("third-cccccc") // 超过条数上限：丢最旧的
	for anchor, want := range map[string]bool{
		"first-aaaa": false, "second-bbb": true, "third-ccc": true, "missing": false,
	} {
		if got := l.has(anchor); got != want {
			t.Errorf("has(%q) = %v, want %v", anchor, got, want)
		}
	}

	byBytes := &toolOutputLedger{maxEntries: 10, maxBytes: 15, entryCap: 1 << 20}
	byBytes.Add("aaaaX1")
	byBytes.Add("bbbbX2")
	byBytes.Add("ccccX3") // 18 字节超过上限：丢最旧的，剩 12
	if byBytes.has("aaaaX1") || !byBytes.has("bbbbX2") || !byBytes.has("ccccX3") {
		t.Fatal("超过总字节上限时应丢最旧的")
	}
}

func TestToolOutputLedgerDoesNotSpliceAcrossEntries(t *testing.T) {
	l := &toolOutputLedger{maxEntries: 10, maxBytes: 1 << 20, entryCap: 1 << 20}
	l.Add("out: marker-abc123 end")
	l.Add("aaa-")
	l.Add("bbb")
	if !l.has("marker-abc123") {
		t.Error("条目内部的子串应能找到")
	}
	if l.has("aaa-bbb") {
		t.Error("跨条目拼出来的片段不能算找到")
	}
}

func TestCheckAnchors(t *testing.T) {
	sources := []string{"x foo.example.com/api/v1 y", "hash 0123456789abcdef end"}
	contains := func(anchor string) bool {
		return slices.ContainsFunc(sources, func(s string) bool { return strings.Contains(s, anchor) })
	}
	for _, tc := range []struct {
		name    string
		anchors []string
		want    evidenceCheck
	}{
		{"全部找到", []string{"foo.example.com/api/v1", "0123456789abcdef"}, evidenceCheck{Verdict: evidenceVerdictAll, Anchors: 2, Matched: 2}},
		{"一部分找到，列出没找到的", []string{"foo.example.com/api/v1", "made-up-1234567890.example.org"}, evidenceCheck{Verdict: evidenceVerdictPartial, Anchors: 2, Matched: 1, Missing: []string{"made-up-1234567890.example.org"}}},
		{"一个都没找到", []string{"made-up-1234567890.example.org", "feedfacefeedface"}, evidenceCheck{Verdict: evidenceVerdictNone, Anchors: 2, Matched: 0, Missing: []string{"made-up-1234567890.example.org", "feedfacefeedface"}}},
		{"没有锚点：不下结论", nil, evidenceCheck{Verdict: ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := checkAnchors(tc.anchors, contains)
			if got.Verdict != tc.want.Verdict || got.Anchors != tc.want.Anchors || got.Matched != tc.want.Matched || !slices.Equal(got.Missing, tc.want.Missing) {
				t.Fatalf("check = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// 附注里最多列 5 个没找到出处的锚点，各截到 60 字符；遥测里的 missing 是同一份。
func TestEvidenceVerifyNoteListsAtMostFiveClipped(t *testing.T) {
	long := "very-long-anchor-" + strings.Repeat("x", 80) + ".example.com"
	anchors := []string{"hit-000000000000.example.com", "miss-000000000001.example.com", "miss-000000000002.example.com", "miss-000000000003.example.com", "miss-000000000004.example.com", long, "miss-000000000006.example.com"}
	outcome := evidenceVerifyOutcome{mode: EvidenceVerifyWarn, check: checkAnchors(anchors, func(a string) bool { return strings.HasPrefix(a, "hit-") })}
	note := outcome.note()
	if note == nil || note.Verdict != "partial" || note.Anchors != 7 || note.Matched != 1 {
		t.Fatalf("note = %+v", note)
	}
	if len(note.Missing) != 5 || note.Missing[4] != long[:60]+"…" {
		t.Fatalf("missing = %q，期望 5 个且长的截到 60 字符", note.Missing)
	}
	if !strings.Contains(note.Note, "1/7") || !strings.Contains(note.Note, "其余 6 个") {
		t.Fatalf("note = %q", note.Note)
	}
	if got := outcome.shownMissing(); len(got) != 5 {
		t.Fatalf("遥测里的 missing 应与附注一致，实际 %d 个", len(got))
	}
}

// TestToolOutputLedgerAddMessagesSkipsSelfProof 钉住续跑会话的回填：addMessages 把上一段对话里
// 的工具 I/O 补进台账，但上报工具自己（report_finding）的入参与回显不算出处——入参里就是 evidence
// 原文，记进去等于自证（verdict 恒为 all，block 档永远打不回）。回显按 tool_use id → name 认出。
func TestToolOutputLedgerAddMessagesSkipsSelfProof(t *testing.T) {
	const (
		fabricated = "GET https://invent.example.test/api/v2/users 返回 200，匿名可读全部用户"
		realIO     = "GET https://shop.example.test/api/orders 返回 200"
	)
	l := &toolOutputLedger{maxEntries: 100, maxBytes: 1 << 20, entryCap: 1 << 20}
	l.addMessages([]llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "call-1", Name: "http_request", Input: json.RawMessage(`{"url":"https://shop.example.test/api/orders"}`)},
			{Type: llm.BlockToolUse, ID: "call-2", Name: evidenceSelfTool, Input: json.RawMessage(`{"evidence":"` + fabricated + `"}`)},
		}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{
			{Type: llm.BlockToolResult, ToolUseID: "call-1", Content: []llm.ContentBlock{{Type: llm.BlockText, Text: realIO}}},
			{Type: llm.BlockToolResult, ToolUseID: "call-2", Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "finding recorded: 1"}}},
		}},
	})
	if !l.has("shop.example.test/api/orders") {
		t.Fatal("别的工具的入参应当进台账")
	}
	if !l.has(realIO) {
		t.Fatal("别的工具的回显应当进台账")
	}
	if l.has(fabricated) {
		t.Fatal("report_finding 自己的入参（evidence 原文）不该进台账——那是自证")
	}
	if l.has("finding recorded: 1") {
		t.Fatal("report_finding 自己的回显不该进台账")
	}
}
