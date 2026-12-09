package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// 证据逐字回验（路线阶段 4.1）。
//
// 现有的证据闸（hasVerifiableEvidence）只用三条正则判 evidence「像不像证据」，挡得住一句话
// 纯断言，挡不住长得像证据的编造。这里补一道能核对的：把 evidence 里的锚点逐个到出处里
// 做子串查找。三档——off 不核对；warn 只在 report_finding 的返回里附注；block 在入库前打回。
//
// 锚点为什么是「词段」而不是「整行」：线上的 evidence 几乎全是中文叙述里夹着原文片段
// （命令、URL、域名、JSON 片段、哈希、流量编号），带代码块的极少。按整行逐字比对会条条
// 判「找不到出处」。所以只认模型编不出来的东西：够长、且带数字或带点的 ASCII 词段。
//
// 出处为什么连工具输入也算：evidence 里大量片段是模型自己写的命令、落盘路径、请求体，
// 它们只在工具输入里。编造的场景下模型什么都没执行，输入里同样没有。

// EvidenceVerifyMode 是证据回验档位。
type EvidenceVerifyMode int

const (
	EvidenceVerifyOff EvidenceVerifyMode = iota
	EvidenceVerifyWarn
	EvidenceVerifyBlock
)

// String 返回设置值形式（off|warn|block）。
func (m EvidenceVerifyMode) String() string {
	switch m {
	case EvidenceVerifyOff:
		return "off"
	case EvidenceVerifyBlock:
		return "block"
	default:
		return "warn"
	}
}

// EvidenceVerifyModeFromString 解析设置值；没设过或不认识的值回落 warn（宁可提示不阻断）。
func EvidenceVerifyModeFromString(v string) EvidenceVerifyMode {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off":
		return EvidenceVerifyOff
	case "block":
		return EvidenceVerifyBlock
	default:
		return EvidenceVerifyWarn
	}
}

// EvidenceVerifyModeFn 由 server 接上持久化的设置：每次 report_finding 读一次，切换档位对
// 正在跑的会话立即生效。没接线 = 关——没接 server 的宿主与用例行为不变。
var EvidenceVerifyModeFn func() EvidenceVerifyMode

const (
	// evidenceSelfTool 是上报漏洞的工具名。它自己的入参与回显不能进工具 I/O 台账：入参里就是 evidence
	// 原文（锚点必是其子串），回显里的 evidence_check.missing 也是锚点原文——记进去等于自证，
	// verdict 恒为 all，block 档永远打不回。
	evidenceSelfTool = "report_finding"

	// evidenceAnchorCap 是一次上报最多核对的锚点数，再多的不核对。
	evidenceAnchorCap = 300
	// evidenceAnchorMinRunes 是锚点的最短长度。再短的要么是通用片段（HTTP/1.1、127.0.0.1、
	// Chrome/126、时间戳），要么信息量不够，找不到出处也说明不了什么。
	evidenceAnchorMinRunes = 12
)

// evidenceAnchorWord 报告 r 能不能留在锚点里：字母、数字，以及路径与标识符里常见的符号。
func evidenceAnchorWord(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	case r < utf8.RuneSelf && strings.ContainsRune("_-./%~+", r):
		return true
	}
	return false
}

// evidenceAnchors 从 evidence 里取出锚点：按空白、非 ASCII 字符和其余 ASCII 符号切成词段，
// 修掉首尾的路径符号（句子末尾的句点、省略号、悬空的连字符），留下够长、且带数字、带点，
// 或者是一条以 / 起头的绝对路径的，去重后按首次出现的顺序返回。
//
// 带数字是编号、哈希、IP、版本号；带点是域名、文件名、带版本的路径；以 / 起头的绝对路径
// 见 evidenceBarePath。不以 / 起头的斜杠词段不算：模型在叙述里常用斜杠连缩写（Cookie/token、
// Origin/Referer、字段名的罗列），这类词段和相对路径分不开，当成锚点只会平白多出「找不到
// 出处」的噪音。冒号、等号、分号这些当分隔符：sha256=<hash> 只留 <hash>、
// https://host/path 只留 host/path，标签写法不同不会造成误报。
func evidenceAnchors(ev string) []string {
	out := []string{}
	var b strings.Builder
	flush := func() {
		word := b.String()
		anchor := strings.Trim(word, ".-_/+~")
		b.Reset()
		if len(anchor) < evidenceAnchorMinRunes {
			return
		}
		if !strings.ContainsAny(anchor, "0123456789.") && !evidenceBarePath(word, anchor) {
			return
		}
		if len(out) < evidenceAnchorCap && !slices.Contains(out, anchor) {
			out = append(out, anchor)
		}
	}
	for _, r := range ev {
		if evidenceAnchorWord(r) {
			b.WriteRune(r)
			continue
		}
		flush()
	}
	flush()
	return out
}

// evidenceBarePath 报告一个不带数字也不带点的词段是不是一条绝对路径：以 / 起头、至少两段、
// 每段不少于两个字符（word 是修掉首尾符号之前的词段，anchor 是之后的）。多出来的锚点只会
// 让「一个出处都没找到」更难出现，block 档不会因此多打回；代价是 warn 档里，把没真正访问过
// 的路径写进 evidence 的报告会多一条附注。
func evidenceBarePath(word, anchor string) bool {
	if !strings.HasPrefix(word, "/") {
		return false
	}
	segs := strings.Split(anchor, "/")
	if len(segs) < 2 {
		return false
	}
	for _, seg := range segs {
		if utf8.RuneCountInString(seg) < 2 {
			return false
		}
	}
	return true
}

const (
	toolLedgerMaxEntries = 4000
	toolLedgerMaxBytes   = 8 << 20
	toolLedgerEntryCap   = 256 << 10
)

// toolOutputLedger 是本 run 的工具 I/O 台账：模型实际发出的工具入参与实际看到的工具回显。
// 锚点不含空白与引号，JSON 转义、ANSI 序列都不会把一个词段切开，所以原文直接存、子串直接找，
// 不做任何归一化。
type toolOutputLedger struct {
	maxEntries int
	maxBytes   int
	entryCap   int

	mu      sync.Mutex
	entries []string
	bytes   int
	joined  string // entries 用换行拼起来的查找文本，加过东西之后下一次查找时重建
	dirty   bool
}

func newToolOutputLedger() *toolOutputLedger {
	return &toolOutputLedger{
		maxEntries: toolLedgerMaxEntries,
		maxBytes:   toolLedgerMaxBytes,
		entryCap:   toolLedgerEntryCap,
	}
}

type toolLedgerCtxKey struct{}

// withToolOutputLedger 把本 run 的工具 I/O 台账挂到 ctx 上；已经挂了的沿用那一个。
func withToolOutputLedger(ctx context.Context) (context.Context, *toolOutputLedger) {
	if l := toolOutputLedgerFrom(ctx); l != nil {
		return ctx, l
	}
	l := newToolOutputLedger()
	return context.WithValue(ctx, toolLedgerCtxKey{}, l), l
}

// toolOutputLedgerFrom 取本 run 的工具 I/O 台账；ctx 上没有时为 nil。
func toolOutputLedgerFrom(ctx context.Context) *toolOutputLedger {
	l, _ := ctx.Value(toolLedgerCtxKey{}).(*toolOutputLedger)
	return l
}

// Add 追加一段工具入参或回显原文；超过上限时从最旧的丢起。
func (l *toolOutputLedger) Add(text string) {
	l.add(text)
}

// AddToolIO 追加一个工具的一次入参或回显，跳过上报工具自己（report_finding）的：它的入参里就是
// evidence 原文，记进台账等于自证（见 evidenceSelfTool）。
func (l *toolOutputLedger) AddToolIO(tool, text string) {
	if tool == evidenceSelfTool {
		return
	}
	l.add(text)
}

func (l *toolOutputLedger) add(text string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	if len(text) > l.entryCap {
		text = text[:l.entryCap]
		for len(text) > 0 && !utf8.ValidString(text) { // 别把一个多字节字符切成两半
			text = text[:len(text)-1]
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, text)
	l.bytes += len(text)
	for len(l.entries) > 1 && (len(l.entries) > l.maxEntries || l.bytes > l.maxBytes) {
		l.bytes -= len(l.entries[0])
		l.entries = l.entries[1:]
	}
	l.dirty = true
}

// addMessages 把对话里已有的工具入参与回显补进台账：续跑的会话带着上一段的对话，模型
// 上下文里有的工具 I/O 也算它见过的。上报工具自己（report_finding）的不算。
func (l *toolOutputLedger) addMessages(messages []llm.Message) {
	toolNames := map[string]string{} // tool_use id → name，回显按它认是不是上报工具自己
	for _, message := range messages {
		for _, block := range message.Content {
			if block.Type == llm.BlockToolUse {
				toolNames[block.ID] = block.Name
			}
		}
	}
	for _, message := range messages {
		for _, block := range message.Content {
			switch block.Type {
			case llm.BlockToolUse:
				l.AddToolIO(block.Name, string(block.Input))
			case llm.BlockToolResult:
				l.AddToolIO(toolNames[block.ToolUseID], blocksText(block.Content))
			}
		}
	}
}

// count 是台账里的条目数。
func (l *toolOutputLedger) count() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// has 报告 anchor 是否逐字出现在台账的某一条里；跨条目拼出来的不算。
func (l *toolOutputLedger) has(anchor string) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dirty || l.joined == "" {
		l.joined = strings.Join(l.entries, "\n")
		l.dirty = false
	}
	return strings.Contains(l.joined, anchor)
}

type evidenceVerdict string

const (
	evidenceVerdictAll     evidenceVerdict = "all"     // 每个锚点都找到了出处
	evidenceVerdictPartial evidenceVerdict = "partial" // 一部分找到
	evidenceVerdictNone    evidenceVerdict = "none"    // 一个都没找到
)

// evidenceCheck 是一次核对的结果。没有锚点时 Verdict 为空：不下结论。
type evidenceCheck struct {
	Verdict evidenceVerdict
	Anchors int
	Matched int
	Missing []string
}

// checkAnchors 把锚点逐个交给 contains 查找，再归为三档。
func checkAnchors(anchors []string, contains func(string) bool) evidenceCheck {
	if len(anchors) == 0 {
		return evidenceCheck{}
	}
	check := evidenceCheck{Anchors: len(anchors)}
	for _, anchor := range anchors {
		if contains(anchor) {
			check.Matched++
			continue
		}
		check.Missing = append(check.Missing, anchor)
	}
	switch {
	case check.Matched == 0:
		check.Verdict = evidenceVerdictNone
	case check.Matched == check.Anchors:
		check.Verdict = evidenceVerdictAll
	default:
		check.Verdict = evidenceVerdictPartial
	}
	return check
}

const (
	evidenceVerifyGate   = "evidence_verify"
	evidenceMissingShown = 5  // 附注与遥测里最多列出多少个没找到出处的锚点
	evidenceMissingClip  = 60 // 每个锚点最多留多少个字符
)

// evidenceCheckNote 是 report_finding 返回里的 evidence_check：哪些锚点没找到出处。
type evidenceCheckNote struct {
	Verdict string   `json:"verdict"` // none | partial
	Anchors int      `json:"anchors"`
	Matched int      `json:"matched"`
	Missing []string `json:"missing"` // 没找到出处的锚点，最多列 5 个、各截到 60 字符
	Note    string   `json:"note"`
}

// evidenceVerifyOutcome 是一次 report_finding 的证据核对结果。check.Verdict 为空 = 没核对：
// 档位关、evidence 里没有锚点，或者手头没有任何出处。
type evidenceVerifyOutcome struct {
	check      evidenceCheck
	mode       EvidenceVerifyMode
	trafficErr error // 绑定流量没读出来：只拿台账核对，block 档也不打回
}

// checkEvidence 按档位把 evidence 里的锚点逐个到出处里找：本 run 的工具 I/O 台账（ctx 上）
// 与本次要绑定的流量原文。上报工具自己（report_finding）的 I/O 不进台账——它的入参里就是
// evidence 原文，算作出处等于自证。
//
// block 档在没有出处可核对时 fail-closed：锚点一个都核不了就不算核实过，一律打回（warn / off
// 照旧不核对——它们本来就不阻断，没有「漏放」的风险）。
func (t *ToolSet) checkEvidence(ctx context.Context, evidenceText string, refs []db.TrafficRef) evidenceVerifyOutcome {
	if EvidenceVerifyModeFn == nil {
		return evidenceVerifyOutcome{}
	}
	mode := EvidenceVerifyModeFn()
	anchors := evidenceAnchors(evidenceText)
	if mode == EvidenceVerifyOff || len(anchors) == 0 {
		return evidenceVerifyOutcome{}
	}
	ledger := toolOutputLedgerFrom(ctx)
	// 没有出处可核对：block 档 fail-closed（每个锚点都算没找到），其余档位不核对。
	unverifiable := func() evidenceVerifyOutcome {
		if mode != EvidenceVerifyBlock {
			return evidenceVerifyOutcome{}
		}
		outcome := evidenceVerifyOutcome{mode: mode}
		outcome.check = checkAnchors(anchors, func(string) bool { return false })
		return outcome
	}
	if ledger.count() == 0 && len(refs) == 0 {
		return unverifiable()
	}
	outcome := evidenceVerifyOutcome{mode: mode}
	contains := ledger.has
	if len(refs) > 0 {
		var traffic []string
		traffic, outcome.trafficErr = t.boundTrafficText(ctx, refs)
		if ledger.count() == 0 && len(traffic) == 0 {
			if outcome.trafficErr == nil {
				return unverifiable()
			}
			// 流量读不出来：无从排除锚点在流量里，block 档也不打回（不冤枉真漏洞）。
			return evidenceVerifyOutcome{}
		}
		contains = func(anchor string) bool {
			inTraffic := slices.ContainsFunc(traffic, func(text string) bool { return strings.Contains(text, anchor) })
			return ledger.has(anchor) || inTraffic
		}
	}
	outcome.check = checkAnchors(anchors, contains)
	return outcome
}

// boundTrafficTextCap 是一次证据回验最多读多少字节的绑定流量原文。超过就停：继续读只会
// 让单次 report_finding 的堆占用随引用条数与正文大小一起涨，而回验本身只是子串查找。
// 变量形式只为用例能调小预算。
var boundTrafficTextCap = 8 << 20

// boundTrafficText 读出本次要绑定的流量原文（请求 / 响应的头与正文）。读不出来时返回错误：
// 调用方据此不把「没找到」当成「不存在」。超过总字节预算时也返回错误并停止读取。
func (t *ToolSet) boundTrafficText(ctx context.Context, refs []db.TrafficRef) ([]string, error) {
	reader, ok := t.findingRecorder.(EvidenceTextReader)
	if !ok {
		return nil, errors.New("证据存储不支持读取流量原文")
	}
	texts := []string{}
	budget := boundTrafficTextCap
	err := reader.EvidenceText(ctx, refs, func(text string) error {
		if budget < len(text) {
			return fmt.Errorf("绑定流量原文超过 %d 字节预算，已停止读取", boundTrafficTextCap)
		}
		budget -= len(text)
		texts = append(texts, text)
		return nil
	})
	if err != nil {
		log.Printf("[evidence-verify] task %d 读绑定流量原文失败，只拿工具输出核对: %v", t.taskID, err)
	}
	return texts, err
}

// blocked 报告是否该在入库前打回：block 档、一个锚点都没找到出处，且绑定流量读出来了——
// 没读出来就无从排除锚点在流量里，不冤枉真漏洞。
func (o evidenceVerifyOutcome) blocked() bool {
	return o.mode == EvidenceVerifyBlock && o.check.Verdict == evidenceVerdictNone && o.trafficErr == nil
}

// gateAction 是这次核对对应的遥测 action；没核对时为空。
func (o evidenceVerifyOutcome) gateAction() string {
	switch {
	case o.check.Verdict == "":
		return ""
	case o.blocked():
		return "rejected"
	case o.check.Verdict == evidenceVerdictAll:
		return "accepted"
	default:
		return "warned"
	}
}

// timelineCheck 是随登记入参交给 db 的核对结果（漏洞时间线上留一笔「证据回验」用）；没核对时为 nil。
func (o evidenceVerifyOutcome) timelineCheck() *db.FindingEvidenceCheck {
	if o.check.Verdict == "" {
		return nil
	}
	return &db.FindingEvidenceCheck{
		Verdict: string(o.check.Verdict), Anchors: o.check.Anchors, Matched: o.check.Matched,
		Mode: o.mode.String(), Missing: o.shownMissing(),
	}
}

// shownMissing 是没找到出处的锚点里要列给模型和人看的几个。
func (o evidenceVerifyOutcome) shownMissing() []string {
	shown := []string{}
	for _, anchor := range o.check.Missing[:min(evidenceMissingShown, len(o.check.Missing))] {
		shown = append(shown, truncateRunes(anchor, evidenceMissingClip))
	}
	return shown
}

// note 是附在 report_finding 返回里的附注；不需要附注时为 nil。
func (o evidenceVerifyOutcome) note() *evidenceCheckNote {
	if o.check.Verdict == "" || o.check.Verdict == evidenceVerdictAll {
		return nil
	}
	note := evidenceCheckNote{
		Verdict: string(o.check.Verdict), Anchors: o.check.Anchors, Matched: o.check.Matched, Missing: o.shownMissing(),
	}
	if o.check.Verdict == evidenceVerdictNone {
		note.Note = fmt.Sprintf("证据出处核对：%d/%d 个关键片段（路径、域名、哈希、编号等）能在本意图的工具输出或绑定流量里找到原文。"+
			"报告读者将无法复核；请把工具回显或绑定流量里的原文片段原样写进 evidence，不要凭记忆改写或补写。", o.check.Matched, o.check.Anchors)
	} else {
		note.Note = fmt.Sprintf("证据出处核对：%d/%d 个关键片段能在本意图的工具输出或绑定流量里找到原文，其余 %d 个没找到（见 missing）。"+
			"关键结论请引用原文。", o.check.Matched, o.check.Anchors, len(o.check.Missing))
	}
	if o.trafficErr != nil {
		note.Note += "本次绑定流量没读出来，只核对了工具输出。"
	}
	return &note
}

// rejectMessage 是 block 档打回时给模型的话。
func (o evidenceVerifyOutcome) rejectMessage() string {
	return fmt.Sprintf("证据逐字回验未通过：evidence 里的 %d 个关键片段（路径、域名、哈希、编号等）没有一个能在本意图的工具输出或绑定流量里找到原文，例如 %s。"+
		"请把工具回显或绑定流量里的原文片段原样写进 evidence（命令与输出、请求与响应的关键行），不要凭记忆改写或补写；"+
		"确实没有可核对的原文就改用 record_fact 记为待验证线索，不要重复上报。", o.check.Anchors, strings.Join(o.shownMissing(), "、"))
}

// emitEvidenceGate 记一行证据回验的遥测（accepted / warned / rejected），核对细则在 meta。
func (t *ToolSet) emitEvidenceGate(action, vulnClass, severity string, intentID int64, o evidenceVerifyOutcome) {
	if action == "" || t.gateEvent == nil {
		return
	}
	t.gateEvent(db.FindingGateEvent{
		TaskID: t.taskID, IntentID: intentID, Gate: evidenceVerifyGate, VulnClass: vulnClass, Severity: severity, Action: action,
		Meta: map[string]any{
			"verdict": string(o.check.Verdict), "anchors": o.check.Anchors, "matched": o.check.Matched,
			"mode": o.mode.String(), "missing": o.shownMissing(),
		},
	})
}
