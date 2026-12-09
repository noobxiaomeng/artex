package notify

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestTelegramPackingMeasuresEscapedText 钉住「计量与写入同口径」：Telegram 汇总按
// packItemCount 的预算裁条目，实际写进正文的是 telegramEscape 之后的文本。若计量用
// 未转义文本（旧实现），标题/资产里的 & < > 会撑爆 4096，TruncateHTML 把尾部整条切掉，
// 而 kept 仍是切前条数——被切掉的漏洞在投递表里被记成已送达，静默丢失。
func TestTelegramPackingMeasuresEscapedText(t *testing.T) {
	// 每条标题都带 3 个必须转义的字符（& < >），资产里再带一批：转义后每条膨胀数倍。
	m := Message{Batch: true, WindowMinutes: 30, HomeURL: "https://artex.local/function/findings"}
	for i := 0; i < 300; i++ {
		m.Items = append(m.Items, Item{
			Severity: "high",
			Name:     "漏洞&lt;&gt;&amp;<b>" + itoa(i+1),
			Assets:   []string{"a&b<c>d.example.com", "e&f<g>h.example.com"},
		})
	}
	text, kept := telegramHTML(m)
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("应只装下一部分，得到 kept=%d / %d", kept, len(m.Items))
	}
	if n := utf8.RuneCountInString(text); n > telegramTextLimit {
		t.Fatalf("正文 %d 字符超上限 %d", n, telegramTextLimit)
	}
	// kept 内的每一条都必须真的出现在正文里（这是 kept 的语义）。
	for i := 0; i < kept; i++ {
		line := telegramEscape(telegramBatchLine(m.Items[i], i+1))
		if !strings.Contains(text, line) {
			t.Fatalf("kept=%d 声称送达第 %d 条，但正文里找不到它（被截断吞掉）:\n%.400s", kept, i+1, text)
		}
	}
}

// TestTelegramPackingCountsEscapedBulk 是上一条的定量版：同样的内容，转义后的正文
// 长度必须仍在上限内，且 kept 明显小于「按未转义计量」能装下的条数。
func TestTelegramPackingCountsEscapedBulk(t *testing.T) {
	m := Message{Batch: true}
	for i := 0; i < 100; i++ {
		m.Items = append(m.Items, Item{
			Severity: "medium",
			Name:     strings.Repeat("&", 200) + itoa(i+1),
		})
	}
	text, kept := telegramHTML(m)
	if n := utf8.RuneCountInString(text); n > telegramTextLimit {
		t.Fatalf("正文 %d 字符超上限 %d（转义后未重新计量）", n, telegramTextLimit)
	}
	if kept > 5 {
		t.Fatalf("每条转义后 200 个 & 变成 1000 字符，4096 内装不下 5 条以上，kept=%d 说明计量口径不对", kept)
	}
	if kept < 1 {
		t.Fatalf("至少要保留 1 条，得到 %d", kept)
	}
}
