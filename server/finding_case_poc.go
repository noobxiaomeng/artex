package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/poc"
	"github.com/Autumn-27/artex/redact"
)

// 本文件是「已确认的漏洞组一键沉淀为 PoC」的落点：人在漏洞组页面点按钮即人审批，把以统一报告为正文的
// 一条 PoC 写进本地库（POST /api/exploration/finding-cases/{id}/poc），之后 search_poc 能检索到。
// 不做 agent 侧的写工具——写共享库的内容可能来自目标网页，入库要有人看着。

const (
	// casePocMemberScan 是沉淀时最多看多少条成员：取产品 / 漏洞类，并在正文里列样例。
	casePocMemberScan = 100
	// casePocSampleMembers 是正文里最多列几条成员上报。
	casePocSampleMembers = 5
	// casePocMaxProducts 是产品字段最多写几个产品词。
	casePocMaxProducts = 3
	// casePocMaxCVEs 是 CVE 字段最多写几个编号（标题里的排最前，其次统一报告与成员）。
	casePocMaxCVEs = 10
)

const casePocHint = "已存入本地 PoC 库（来源：漏洞组；已验证），之后 search_poc 能检索到。停用、改类别或删除由管理员在「PoC 库」页面按 id 操作。"

// findingCasePocBlocked 表示漏洞组还不满足沉淀为 PoC 的条件；原因直接回给界面，状态码 409。
type findingCasePocBlocked struct{ reason string }

func (e findingCasePocBlocked) Error() string { return e.reason }

func (s *Server) saveFindingCasePoc(w http.ResponseWriter, r *http.Request) {
	c, ok := s.findingCaseAccess(w, r, true)
	if !ok {
		return
	}
	res, err := s.findingCaseToPoc(r.Context(), c)
	var blocked findingCasePocBlocked
	if errors.As(err, &blocked) {
		writeErr(w, 409, blocked.Error())
		return
	}
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, res)
}

// findingCaseToPoc 把一个漏洞组写成本地 PoC 库的一条：组还在、统一报告已生成、成员全部已确认 / 已修复，
// 否则回 findingCasePocBlocked 说明差在哪。同一个组用固定的身份键，重复沉淀更新同一条。
func (s *Server) findingCaseToPoc(ctx context.Context, c *db.FindingCase) (*pocAddResult, error) {
	switch {
	case !c.Active:
		return nil, findingCasePocBlocked{"此漏洞组已解散或并入其他组，没有可沉淀的上报。"}
	case strings.TrimSpace(c.Report) == "":
		return nil, findingCasePocBlocked{"统一报告尚未生成：先「重新生成统一报告」，再沉淀为 PoC。"}
	}
	counts, err := s.m.pg.FindingCaseStatusCounts(c.ID)
	if err != nil {
		return nil, err
	}
	total := 0
	for _, n := range counts {
		total += n
	}
	if total == 0 {
		return nil, findingCasePocBlocked{"漏洞组没有成员，没有可沉淀的上报。"}
	}
	if unconfirmed := total - counts[db.FindingConfirmed] - counts[db.FindingFixed]; unconfirmed > 0 {
		return nil, findingCasePocBlocked{fmt.Sprintf(
			"漏洞组共 %d 条上报，还有 %d 条未确认（待审 / 忽略 / 误报 / 重复）：全部确认为真实漏洞后才能沉淀为 PoC。", total, unconfirmed)}
	}
	members, _, err := s.m.pg.FindingCaseMembers(c.ID, 1, casePocMemberScan)
	if err != nil {
		return nil, err
	}
	in, err := s.casePocInput(c, members)
	if err != nil {
		return nil, err
	}
	id, inserted, err := s.m.pg.UpsertPoc(ctx, in)
	if err != nil {
		if errors.Is(err, poc.ErrInvalid) {
			return nil, findingCasePocBlocked{"这份 PoC 不合法：" + poc.ReasonOf(err)}
		}
		// 库的原始错误里有表名、约束名这些内部细节：只进日志，不回给界面。
		log.Printf("[finding-case] 漏洞组 #%d 写 PoC 库失败: %v", c.ID, err)
		return nil, errors.New("写入 PoC 库失败，稍后重试。")
	}
	// 已有的条目被再次沉淀时，UpsertPoc 不动 enabled / verified（那是人工的决定）：返回按库里实际的样子。
	entry, err := s.m.pg.GetPoc(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := s.m.pg.RecordFindingCasePoc(ctx, c.ID, id, in.Name); err != nil {
		return nil, err
	}
	res := &pocAddResult{
		OK: true, ID: id, Inserted: inserted, Name: in.Name, Category: entry.Category,
		Source: entry.Source, Verified: entry.Verified, Action: "已新增", Hint: casePocHint,
	}
	if !inserted {
		res.Action = "已更新"
	}
	return res, nil
}

// casePocDraft 是从漏洞组与它的成员里读出来、用来填一条 PoC 的几样东西。
type casePocDraft struct {
	taskLabel   string
	cves        []string
	vulnClass   string // 成员里最常见的漏洞类（并列时先出现的算）
	product     string // 成员资产上的指纹归一成的产品词
	tags        []string
	description string
	assets      map[int64]*db.Asset
}

// casePocInput 把漏洞组收成一条 PoC 的可写部分：正文 = 抬头（等级、来源、产品、CVE）+ 统一报告 + 成员上报
// 样例；类别固定 verify（统一报告里是验证步骤，不是利用）；来源 finding、已验证、启用。
func (s *Server) casePocInput(c *db.FindingCase, members []*db.DBFinding) (poc.Input, error) {
	d := s.readCasePocDraft(c, members)
	// PoC 库跨任务共用，别的任务的模型经 search_poc 读得到：带进去的文字先脱敏，规则与导出相同。
	// 正文整体过一遍——标题、等级依据、成员摘要都只有一行，脱的是地址上的凭据参数；统一报告的围栏报文整段处理。
	content, _ := redact.Markdown(casePocContent(c, members, d))
	if len(content) > pocAddMaxContentBytes {
		return poc.Input{}, findingCasePocBlocked{fmt.Sprintf("统一报告 %d 字节，超过单条 PoC 的上限 %d KiB，没法整份沉淀。",
			len(c.Report), pocAddMaxContentBytes>>10)}
	}
	severity := c.Severity
	if !slices.Contains(pocAddSeverities, severity) {
		severity = ""
	}
	verified, enabled := true, true
	name, _ := redact.Markdown(c.Title)
	in, err := poc.Normalize(poc.Input{
		Key:         casePocKey(c),
		Name:        name,
		CVE:         d.cves,
		Product:     d.product,
		VulnType:    d.vulnClass,
		Severity:    severity,
		Tags:        d.tags,
		Description: d.description,
		Content:     content,
		Source:      poc.SourceFinding,
		Category:    poc.CategoryVerify,
		Verified:    &verified,
		Enabled:     &enabled,
	})
	if err != nil {
		return poc.Input{}, findingCasePocBlocked{"这份 PoC 不合法：" + poc.ReasonOf(err)}
	}
	return in, nil
}

// readCasePocDraft 从漏洞组与成员里读出填 PoC 要用的东西（成员最多 casePocMemberScan 条，按编号）。
func (s *Server) readCasePocDraft(c *db.FindingCase, members []*db.DBFinding) casePocDraft {
	d := casePocDraft{taskLabel: "无关联任务", tags: []string{"finding-case"}, assets: s.resolveFindingAssets(members)}
	if c.TaskID != nil {
		d.taskLabel = fmt.Sprintf("任务 #%d", *c.TaskID)
		if task, err := s.m.pg.GetTask(*c.TaskID); err == nil && task != nil && task.Name != "" {
			d.taskLabel += "「" + task.Name + "」"
		}
		d.tags = append(d.tags, fmt.Sprintf("task:%d", *c.TaskID))
	}
	// CVE 从标题、统一报告、归并依据与成员的名称 / 摘要里抽。不看证据：扫描器输出里常列一串无关的 CVE。
	texts := []string{c.Title, c.Report, c.Reason}
	technologies := []string{}
	classSeen := map[string]int{}
	for _, f := range members {
		texts = append(texts, f.Name, f.Summary)
		if class := strings.TrimSpace(f.VulnClass); class != "" {
			classSeen[class]++
			if classSeen[class] > classSeen[d.vulnClass] {
				d.vulnClass = class
			}
		}
		for _, id := range f.AssetIDs {
			if a := d.assets[id]; a != nil {
				technologies = append(technologies, a.Technologies...)
			}
		}
	}
	d.cves = leadingCVEs(casePocMaxCVEs, texts...)
	d.vulnClass = truncateRunes(d.vulnClass, poc.MaxNameRunes)
	labels := []string{}
	for _, term := range productTerms(technologies, casePocMaxProducts) {
		labels = append(labels, term.Label)
		for _, token := range term.Tokens {
			if !slices.Contains(d.tags, "tech:"+token) {
				d.tags = append(d.tags, "tech:"+token)
			}
		}
	}
	d.product = truncateRunes(strings.Join(labels, "、"), poc.MaxNameRunes)
	// 归并依据先脱敏再收成一行：收成一行之后，里面围栏报文的头就认不出来了。
	reason, _ := redact.Markdown(c.Reason)
	d.description = truncateRunes(fmt.Sprintf("来自%s的漏洞组 #%d（%d 条已确认 / 已修复的上报）。归并依据：%s",
		d.taskLabel, c.ID, c.Count, oneLine(reason, 1000)), pocAddMaxDescriptionRunes)
	return d
}

// casePocContent 是这条 PoC 的正文：抬头 + 统一报告 + 成员上报样例（最多 casePocSampleMembers 条）。
func casePocContent(c *db.FindingCase, members []*db.DBFinding, d casePocDraft) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", oneLine(c.Title, poc.MaxNameRunes))
	fmt.Fprintf(&b, "- 等级：%s", c.Severity)
	if reason := oneLine(c.SeverityReason, 300); reason != "" {
		fmt.Fprintf(&b, "（%s）", reason)
	}
	fmt.Fprintf(&b, "\n- 来源：%s的漏洞组 #%d：%d 条已确认 / 已修复的上报\n", d.taskLabel, c.ID, c.Count)
	if d.product != "" {
		fmt.Fprintf(&b, "- 产品：%s\n", d.product)
	}
	if len(d.cves) > 0 {
		fmt.Fprintf(&b, "- CVE：%s\n", strings.Join(d.cves, "、"))
	}
	fmt.Fprintf(&b, "\n%s\n\n## 成员上报\n\n", strings.TrimSpace(c.Report))
	listed := 0
	for _, f := range members {
		if listed == casePocSampleMembers {
			break
		}
		labels := []string{}
		for _, id := range f.AssetIDs {
			if a := d.assets[id]; a != nil {
				labels = append(labels, assetLabel(a))
			}
		}
		fmt.Fprintf(&b, "- #%d %s（%s，%s）", f.ID, oneLine(f.Name, 120), oneLine(f.VulnClass, 60), f.Severity)
		if len(labels) > 0 {
			fmt.Fprintf(&b, "：%s", oneLine(strings.Join(labels, "、"), 300))
		}
		if summary := oneLine(f.Summary, 300); summary != "" {
			fmt.Fprintf(&b, " — %s", summary)
		}
		b.WriteString("\n")
		listed++
	}
	if c.Count > listed {
		fmt.Fprintf(&b, "\n（共 %d 条，此处列前 %d 条）\n", c.Count, listed)
	}
	return b.String()
}

// casePocKey 是漏洞组沉淀出的 PoC 的身份键：一个组一条，重复沉淀更新它。
func casePocKey(c *db.FindingCase) string {
	var taskID int64
	if c.TaskID != nil {
		taskID = *c.TaskID
	}
	return fmt.Sprintf("case:%d:%d", taskID, c.ID)
}

// oneLine 把可能带换行的文本收成一行并截到 n 个字符。
func oneLine(s string, n int) string {
	return truncateRunes(strings.Join(strings.Fields(s), " "), n)
}
