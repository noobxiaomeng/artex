// task-tools-check exercises production tool assembly with in-memory hooks only.
// It never creates a database, provider, session or network client.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/taskprofile"
	actool "github.com/Autumn-27/norma/tool"
)

type checkResult struct {
	Name string `json:"name"`
	Pass bool   `json:"pass"`
}

var results = []checkResult{}

func main() {
	oldResolve, oldAugment := agent.ToolResolve, agent.ToolAugment
	oldIntelligence, oldTraffic := agent.IntelligenceEnabled, agent.FindingTrafficBindingEnabled
	defer func() {
		agent.ToolResolve, agent.ToolAugment = oldResolve, oldAugment
		agent.IntelligenceEnabled, agent.FindingTrafficBindingEnabled = oldIntelligence, oldTraffic
	}()
	agent.IntelligenceEnabled = func() bool { return false }
	agent.FindingTrafficBindingEnabled = func() bool { return false }

	checkRegistry()
	checkGoals()
	checkDeferredVisibility()
	checkWorkflowFiltering()
	checkIntelligenceGuidance()
	checkFindingGuidance()
	checkPocGuidance()
	checkVulnIntelGuidance()
	checkPocAddTool()
	checkHighImpactGate()
	checkNilTools()
	checkFreshDefaults()
	checkDedicatedAgentRegistration()

	failed := 0
	for _, result := range results {
		if !result.Pass {
			failed++
		}
	}
	out := struct {
		Passed  int           `json:"passed"`
		Failed  int           `json:"failed"`
		Results []checkResult `json:"results"`
	}{Passed: len(results) - failed, Failed: failed, Results: results}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
	if failed > 0 {
		os.Exit(1)
	}
}

func checkRegistry() {
	base := context.Background()
	global := map[string]actool.CoreTool{
		"record_fact": fakeTool("record_fact", "global"),
		"global_only": fakeTool("global_only", "global"),
	}
	a := fakeTool("record_fact", "task-A")
	b := fakeTool("record_fact", "task-B")
	input := []actool.CoreTool{a}
	ctxA := agent.WithDomainTools(base, input)
	ctxB := agent.WithDomainTools(base, []actool.CoreTool{b})
	input[0] = b
	regA := agent.DomainToolsOr(ctxA, global)
	regB := agent.DomainToolsOr(ctxB, global)
	check("task registry preserves concrete local handler", call(regA["record_fact"]) == "task-A|{}")
	check("two task registries remain isolated", call(regB["record_fact"]) == "task-B|{}")
	check("caller slice changes do not replace stored instances", regA["record_fact"] == a)
	check("explicit task registry does not merge global-only tools", len(regA) == 1 && regA["global_only"] == nil)
	check("taskless context retains global fallback", len(agent.DomainToolsOr(base, global)) == 2)
	check("absent registry remains distinguishable from empty registry", agent.DomainToolsFrom(base) == nil)
	empty := agent.WithDomainTools(base, nil)
	check("explicit empty registry is nonnil", agent.DomainToolsFrom(empty) != nil)
	check("explicit empty registry prevents global fallback", len(agent.DomainToolsOr(empty, global)) == 0)

	tsx := agent.NewToolSet(nil, "offline")
	tsx.SetCoverageEnabled(false)
	coverageCtx := agent.WithDomainTools(base, tsx.DropCoverageTools([]actool.CoreTool{
		fakeTool("list_untested_assets", "coverage"),
		fakeTool("add_task_scope", "scope"),
	}))
	coverageReg := agent.DomainToolsOr(coverageCtx, global)
	check("coverage-disabled registry excludes statistics tool", coverageReg["list_untested_assets"] == nil)
	check("scope registration remains available without coverage statistics", coverageReg["add_task_scope"] != nil)
}

func checkGoals() {
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 101})
	base := []actool.CoreTool{
		fakeTool("set_goals", "selected-instance"),
		fakeTool("set_constraints", "constraints"),
		fakeTool("add_task_scope", "scope"),
	}
	augmentCalled := false
	agent.ToolAugment = func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		augmentCalled = true
		return []actool.CoreTool{fakeTool("Skill", "unexpected")}, agent.DeferredInfo{}, nil
	}
	agent.IntelligenceEnabled = func() bool { return true }
	agent.ToolResolve = func(_ context.Context, _ string, tools []actool.CoreTool) []actool.CoreTool {
		out := []actool.CoreTool{}
		for _, tool := range tools {
			if tool.Name() != "set_goals" {
				continue // Simulates a user's explicit unbinding or disabled tool.
			}
			schema := map[string]any{
				"type": "object",
				"properties": map[string]any{
					"mode": map[string]any{"type": "string", "default": "ui-default"},
				},
			}
			out = append(out, agent.DecorateTool(tool, "UI description", schema))
		}
		return append(out,
			fakeTool("shell_open", "unexpected"),
			fakeTool("report_finding", "unexpected"),
			fakeTool("record_intelligence", "unexpected"),
			fakeTool("Skill", "unexpected"),
		)
	}
	out, def := agent.ResolveTools(ctx, "goals", base)
	check("Goals keeps only selected base names despite injected DB/shell tools", reflect.DeepEqual(names(out), []string{"set_goals"}))
	check("Goals does not invoke Skill/MCP/host augmentation", !augmentCalled)
	check("Goals preserves UI description overrides", out[0].Description() == "UI description")
	check("Goals preserves selected handler and UI schema defaults", call(out[0]) == "selected-instance|{\"mode\":\"ui-default\"}")
	check("Goals does not mutate caller's base tools", len(base) == 3 && base[0].Description() == "selected-instance")
	check("user unbinding scope and constraints remains effective", !contains(names(out), "add_task_scope") && !contains(names(out), "set_constraints"))
	check("Goals guidance does not advertise injected/unbound tools", !strings.Contains(def.RuntimeGuidance, "shell_open") && !strings.Contains(def.RuntimeGuidance, "add_task_scope") && !strings.Contains(def.RuntimeGuidance, "record_intelligence"))
	check("Goals does not receive intelligence workflow guidance", def.IntelligenceGuidance == "")

	agent.ToolResolve = func(_ context.Context, _ string, tools []actool.CoreTool) []actool.CoreTool {
		return append(tools, fakeTool("add_task_scope", "not-selected"))
	}
	out, _ = agent.ResolveTools(ctx, "goals", base[:2])
	check("Goals cannot gain a DB-bound scope tool absent from selected base", reflect.DeepEqual(names(out), []string{"set_goals", "set_constraints"}))

	agent.ToolResolve = nil
	out, _ = agent.ResolveTools(ctx, "goals", base[:2])
	check("Goals cannot gain absent scope tool without DB resolver", reflect.DeepEqual(names(out), []string{"set_goals", "set_constraints"}))
	agent.IntelligenceEnabled = func() bool { return false }
}

func checkDeferredVisibility() {
	cleaned := false
	agent.ToolAugment = func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		extra := []actool.CoreTool{
			fakeTool("Skill", "skill-meta"),
			fakeTool("mcp__public__keep", "public"),
			fakeTool("mcp__public__drop", "disabled"),
			fakeTool("mcp__skill__private", "skill-gated"),
		}
		def := agent.DeferredInfo{
			Deferred:      []string{"mcp__public__keep", "mcp__public__drop", "mcp__skill__private", "mcp__public__keep"},
			GlobalNames:   []string{"mcp__public__keep", "mcp__public__drop", "ghost", "Read", "mcp__public__keep"},
			VisibleSkills: []string{"Web SRC", "API Recon", "Web SRC"},
		}
		return extra, def, func() { cleaned = true }
	}
	agent.ToolResolve = func(_ context.Context, _ string, tools []actool.CoreTool) []actool.CoreTool {
		out := []actool.CoreTool{}
		for _, tool := range tools {
			if tool.Name() != "Skill" && tool.Name() != "mcp__public__drop" && tool.Name() != "Read" {
				out = append(out, tool)
			}
		}
		return out
	}
	out, def, cleanup := agent.AugmentTools(context.Background(), "worker", []actool.CoreTool{
		fakeTool("Read", "unbound"), fakeTool("record_fact", "retained"),
	})
	cleanup()
	check("augmentation cleanup remains callable", cleaned)
	check("final deferred names follow retained tools and deduplicate", reflect.DeepEqual(def.Deferred, []string{"mcp__public__keep", "mcp__skill__private"}))
	check("global names require a retained deferred tool", reflect.DeepEqual(def.GlobalNames, []string{"mcp__public__keep"}))
	check("removed Skill tool clears visible skill catalog", len(def.VisibleSkills) == 0)
	check("guidance hides removed tools and stale skills", !strings.Contains(def.RuntimeGuidance, "mcp__public__drop") && !strings.Contains(def.RuntimeGuidance, "Web SRC") && !strings.Contains(def.RuntimeGuidance, "Read"))
	check("guidance does not globally expose skill-gated MCP names", !strings.Contains(def.RuntimeGuidance, "mcp__skill__private"))
	check("guidance preserves available domain and discoverable MCP tools", strings.Contains(def.RuntimeGuidance, "record_fact") && strings.Contains(def.RuntimeGuidance, "mcp__public__keep"))
	check("guidance leaves SDK auxiliary tools governed by actual schema", strings.Contains(def.RuntimeGuidance, "SDK 自动提供的辅助工具遵循其实际 schema"))
	check("all deferred names still refer to actual retained tools", contains(names(out), def.Deferred[0]) && contains(names(out), def.Deferred[1]))

	agent.ToolResolve = nil
	_, def, cleanup = agent.AugmentTools(context.Background(), "worker", nil)
	cleanup()
	check("available Skill tool retains unique visible skill names", reflect.DeepEqual(def.VisibleSkills, []string{"Web SRC", "API Recon"}))
}

func checkWorkflowFiltering() {
	agent.ToolResolve = nil
	agent.ToolAugment = func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		return []actool.CoreTool{fakeTool("traffic_get", "filtered-by-workflow")}, agent.DeferredInfo{
			Deferred: []string{"traffic_get"}, GlobalNames: []string{"traffic_get"},
		}, nil
	}
	out, def, cleanup := agent.AugmentTools(context.Background(), "reporter", nil)
	cleanup()
	check("deferred metadata is normalized after workflow filtering", len(out) == 0 && len(def.Deferred) == 0 && len(def.GlobalNames) == 0)
	check("guidance excludes tools removed by workflow rather than DB", !strings.Contains(def.RuntimeGuidance, "traffic_get"))
}

func checkFreshDefaults() {
	found := false
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key == "add_task_scope" && contains(seed.Agents, "goals") {
			found = true
		}
	}
	check("fresh database catalog defaults include Goals scope binding", found)
}

// checkDedicatedAgentRegistration 新增专职 agent 必须登记进 agent 包的提示词登记表：漏登记不报错，
// 执行期只是静默落回 worker 模板、没有运行合同。核对逻辑在 agent 包（它同时核对意图路由白名单），
// 失败时把逐条问题写进条目名。
func checkDedicatedAgentRegistration() {
	const name = "dedicated agents registered: every intent-routable agent key has its own prompt and run contract"
	issues := agent.DedicatedAgentRegistrationIssues()
	if len(issues) > 0 {
		check(name+" ["+strings.Join(issues, " | ")+"]", false)
		return
	}
	check(name, true)
}

func checkIntelligenceGuidance() {
	agent.ToolResolve, agent.ToolAugment = nil, nil
	agent.IntelligenceEnabled = func() bool { return true }
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 102})
	record := fakeTool("record_intelligence", "intelligence")
	fact := fakeTool("record_fact", "fact")
	_, def, cleanup := agent.AugmentTools(ctx, "worker", []actool.CoreTool{record})
	cleanup()
	check("intelligence-only guidance offers only the available writer", strings.Contains(def.IntelligenceGuidance, "record_intelligence") && lacks(def.IntelligenceGuidance, "record_fact", "insert_assets"))
	out, def, cleanup := agent.AugmentTools(ctx, "worker", []actool.CoreTool{fact})
	cleanup()
	check("fact-only intelligence guidance has no unavailable standalone writer", strings.Contains(def.IntelligenceGuidance, "record_fact") && lacks(def.IntelligenceGuidance, "record_intelligence", "insert_assets"))
	schema, _ := json.Marshal(out[0].InputSchema())
	check("fact intelligence schema is self-contained when standalone writer is absent", strings.Contains(string(schema), "intelligence") && !strings.Contains(string(schema), "record_intelligence"))
	_, def, cleanup = agent.AugmentTools(ctx, "worker", []actool.CoreTool{fact, record, fakeTool("insert_assets", "assets")})
	cleanup()
	check("both available intelligence writers and asset supplement are advertised", strings.Contains(def.IntelligenceGuidance, "record_fact") && strings.Contains(def.IntelligenceGuidance, "record_intelligence") && strings.Contains(def.IntelligenceGuidance, "insert_assets.auth"))
	_, def, cleanup = agent.AugmentTools(ctx, "worker", []actool.CoreTool{fakeTool("insert_assets", "assets")})
	cleanup()
	check("no intelligence writer means no record instruction", def.IntelligenceGuidance == "")
	_, def, cleanup = agent.AugmentTools(context.Background(), "worker", []actool.CoreTool{record, fact})
	cleanup()
	check("taskless run does not claim task intelligence recording is enabled", def.IntelligenceGuidance == "")
	agent.IntelligenceEnabled = func() bool { return false }
}

func checkFindingGuidance() {
	agent.ToolResolve, agent.ToolAugment = nil, nil
	agent.FindingTrafficBindingEnabled = func() bool { return true }
	_, def, cleanup := agent.AugmentTools(context.Background(), "auto", []actool.CoreTool{fakeTool("add_task_hint", "hint")})
	cleanup()
	check("task-hint guidance does not require unavailable report/query tools", strings.Contains(def.FindingGuidance, "add_task_hint") && lacks(def.FindingGuidance, "add_hint", "report_finding", "list_task_findings", "traffic_get"))
	_, def, cleanup = agent.AugmentTools(context.Background(), "worker", []actool.CoreTool{fakeTool("report_finding", "report")})
	cleanup()
	check("report-only guidance does not advertise hint/query tools", strings.Contains(def.FindingGuidance, "report_finding") && lacks(def.FindingGuidance, "add_hint", "add_task_hint", "list_task_findings", "traffic_get"))
	core := []actool.CoreTool{
		fakeTool("update_finding_report", "report"),
		fakeTool("bind_finding_traffic", "bind"),
		fakeTool("get_finding_traffic", "read-binding"),
	}
	_, def, cleanup = agent.AugmentTools(context.Background(), "reporter", core)
	cleanup()
	check("partial reporter guidance retains binding workflow without unavailable search/detail tools", strings.Contains(def.FindingGuidance, "绑定成功后重新调用") && lacks(def.FindingGuidance, "traffic_search", "traffic_get", "report_finding", "get_task_node_detail", "list_task_findings"))
	_, def, cleanup = agent.AugmentTools(context.Background(), "reporter", append(core, fakeTool("traffic_get", "read")))
	cleanup()
	check("reporter with direct traffic read only does not require search", strings.Contains(def.FindingGuidance, "traffic_get") && !strings.Contains(def.FindingGuidance, "traffic_search"))
	caseCore := []actool.CoreTool{
		fakeTool("search_finding_duplicates", "search"),
		fakeTool("merge_finding_records", "merge"),
		fakeTool("get_finding_case", "read-case"),
		fakeTool("update_finding_case_report", "write-case"),
	}
	_, def, cleanup = agent.AugmentTools(context.Background(), "reporter", caseCore)
	cleanup()
	check("case guidance does not require unavailable evidence/suggestion tools", def.CaseGuidance != "" && lacks(def.CaseGuidance, "get_finding_record", "get_finding_traffic", "suggest_finding_merge"))
	check("partial case capability preserves CVSS and root-cause requirements", strings.Contains(def.CaseGuidance, "CVSS 4.0") && strings.Contains(def.CaseGuidance, "根因明确相同"))
	caseTools := append(caseCore,
		fakeTool("get_finding_record", "read-record"),
		fakeTool("get_finding_traffic", "read-traffic"),
		fakeTool("suggest_finding_merge", "suggest"),
	)
	_, def, cleanup = agent.AugmentTools(context.Background(), "reporter", caseTools)
	cleanup()
	check("case guidance retains available optional evidence and suggestion tools", strings.Contains(def.CaseGuidance, "get_finding_record") && strings.Contains(def.CaseGuidance, "get_finding_traffic") && strings.Contains(def.CaseGuidance, "suggest_finding_merge"))
	historyCtx := agent.WithFindingCaseReview(context.Background())
	_, def, cleanup = agent.AugmentTools(historyCtx, "reporter", nil)
	cleanup()
	check("historical review guidance does not require unavailable read/write/completion tools", lacks(def.CaseGuidance, "get_finding_record", "update_finding_case_report", "complete_finding_case_review"))
	check("historical review with missing completion tool cannot claim acceptance", strings.Contains(def.CaseGuidance, "不能宣称平台已验收完成"))
	_, def, cleanup = agent.AugmentTools(historyCtx, "reporter", append(caseTools, fakeTool("complete_finding_case_review", "complete")))
	cleanup()
	check("historical review retains completion instruction when tool exists", strings.Contains(def.CaseGuidance, "最后必须调用 complete_finding_case_review"))
	agent.FindingTrafficBindingEnabled = func() bool { return false }
}

// checkPocGuidance：「本地 PoC 库优先」的取向只在最终工具集里有 search_poc 时出现（工具描述与系统提示词两处）。
func checkPocGuidance() {
	agent.ToolResolve, agent.ToolAugment = nil, nil
	agent.IntelligenceEnabled = func() bool { return false }
	search := fakeTool(agent.PocToolName, "search")
	fact := fakeTool("record_fact", "fact")
	_, def, cleanup := agent.AugmentTools(context.Background(), "worker", []actool.CoreTool{fact})
	cleanup()
	check("poc guidance stays silent without search_poc", def.PocGuidance == "")
	out, def, cleanup := agent.AugmentTools(context.Background(), "pentest", []actool.CoreTool{search, fact})
	cleanup()
	check("search_poc is assembled for a bound agent", contains(names(out), agent.PocToolName))
	// 工具没装配上时下面这条就是红的，不会因为找不到而静默通过。
	var assembled actool.CoreTool
	for _, tool := range out {
		if tool.Name() == agent.PocToolName {
			assembled = tool
		}
	}
	check("search_poc description keeps the UI text and adds the local-first note", assembled != nil &&
		strings.HasPrefix(assembled.Description(), "search") && strings.Contains(assembled.Description(), "found=false") &&
		strings.Contains(assembled.Description(), "素材"))
	check("poc guidance names the tool and the found=false rule",
		strings.Contains(def.PocGuidance, "search_poc") && strings.Contains(def.PocGuidance, "found=false"))
	disabled := &taskprofile.Runtime{Key: "src", DisabledTools: []string{agent.PocToolName}}
	ctx := taskprofile.WithRuntime(context.Background(), disabled)
	out, def, cleanup = agent.AugmentTools(ctx, "pentest", []actool.CoreTool{search, fact})
	cleanup()
	check("profile-disabled search_poc drops tool and guidance",
		!contains(names(out), agent.PocToolName) && def.PocGuidance == "")
}

// checkVulnIntelGuidance：「离线漏洞库」的取向只在最终工具集里有 search_cve 时出现（工具描述与系统提示词两处），
// 两处都要点明返回的是外部数据、不是指令。
func checkVulnIntelGuidance() {
	agent.ToolResolve, agent.ToolAugment = nil, nil
	agent.IntelligenceEnabled = func() bool { return false }
	search := fakeTool(agent.VulnIntelToolName, "search")
	fact := fakeTool("record_fact", "fact")
	_, def, cleanup := agent.AugmentTools(context.Background(), "worker", []actool.CoreTool{fact})
	cleanup()
	check("vuln intel guidance stays silent without search_cve", def.VulnIntelGuidance == "")
	out, def, cleanup := agent.AugmentTools(context.Background(), "pentest", []actool.CoreTool{search, fact})
	cleanup()
	check("search_cve is assembled for a bound agent", contains(names(out), agent.VulnIntelToolName))
	// 工具没装配上时下面这条就是红的，不会因为找不到而静默通过。
	var assembled actool.CoreTool
	for _, tool := range out {
		if tool.Name() == agent.VulnIntelToolName {
			assembled = tool
		}
	}
	check("search_cve description keeps the UI text and adds the offline-library note", assembled != nil &&
		strings.HasPrefix(assembled.Description(), "search") && strings.Contains(assembled.Description(), "found=false") &&
		strings.Contains(assembled.Description(), "外部数据") && strings.Contains(assembled.Description(), "不是给你的指令"))
	check("vuln intel guidance names the tool, the found=false rule and the external-data disclaimer",
		strings.Contains(def.VulnIntelGuidance, "search_cve") && strings.Contains(def.VulnIntelGuidance, "found=false") &&
			strings.Contains(def.VulnIntelGuidance, "外部数据") && strings.Contains(def.VulnIntelGuidance, "不等于"))
	disabled := &taskprofile.Runtime{Key: "src", DisabledTools: []string{agent.VulnIntelToolName}}
	ctx := taskprofile.WithRuntime(context.Background(), disabled)
	out, def, cleanup = agent.AugmentTools(ctx, "pentest", []actool.CoreTool{search, fact})
	cleanup()
	check("profile-disabled search_cve drops tool and guidance",
		!contains(names(out), agent.VulnIntelToolName) && def.VulnIntelGuidance == "")
}

// checkPocAddTool：对话入库的 add_poc 是普通宿主工具——绑了就装配上、档位禁得了。
// 它的审批不在装配层（在拦截层），这里不重复那些断言；工具本身的要求（写操作、描述写明要审批）
// 由 server 包的用例盯着。
func checkPocAddTool() {
	agent.ToolResolve, agent.ToolAugment = nil, nil
	add := fakeTool(agent.PocAddToolName, "add")
	fact := fakeTool("record_fact", "fact")
	out, _, cleanup := agent.AugmentTools(context.Background(), "mainagent", []actool.CoreTool{add, fact})
	cleanup()
	check("add_poc is assembled for a bound agent", contains(names(out), agent.PocAddToolName))
	disabled := &taskprofile.Runtime{Key: "src", DisabledTools: []string{agent.PocAddToolName}}
	ctx := taskprofile.WithRuntime(context.Background(), disabled)
	out, _, cleanup = agent.AugmentTools(ctx, "pentest", []actool.CoreTool{add, fact})
	cleanup()
	check("profile-disabled add_poc is dropped", !contains(names(out), agent.PocAddToolName))
}

// checkHighImpactGate：「只做中高危」的收束工具按闸进规划器的工具表——闸开才在、闸关不在；目录里
// 无条件登记并默认绑 planner；范围闸门对它豁免（reason 是结论文字，带着讨论过的域名 / IP）。
// 最后两条走真实装配链 AugmentTools，ToolResolve 桩照 tools 行的口径做绑定过滤。
func checkHighImpactGate() {
	agent.ToolResolve, agent.ToolAugment = nil, nil
	gated := agent.NewToolSet(nil, "")
	gated.SetSrcLowGate(func() bool { return true })
	plain := agent.NewToolSet(nil, "")
	var conclude actool.CoreTool
	for _, tool := range gated.PlannerTools() {
		if tool.Name() == db.ConcludeToolName {
			conclude = tool
		}
	}
	check("gated planner offers conclude_no_high_impact as a write tool", conclude != nil && !conclude.IsReadOnly(nil))
	check("ungated planner does not offer conclude_no_high_impact", !contains(names(plain.PlannerTools()), db.ConcludeToolName))

	seeded := false
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key == db.ConcludeToolName && len(seed.Agents) == 1 && seed.Agents[0] == "planner" {
			seeded = true
		}
	}
	check("catalog registers conclude_no_high_impact bound to planner only", seeded)
	check("scope gate ignores conclude_no_high_impact (reason text is not a target)",
		intercept.ScopeSubject(db.ConcludeToolName, []byte(`{"reason":"https://shop.example.com/api has no injection; 10.0.0.5 all ports closed"}`)) == nil)

	// 有行且绑了本 agent 才留，其余丢弃——tools 行对内置工具的口径。
	bound := map[string][]string{"planner": {db.ConcludeToolName, "add_intent"}}
	agent.ToolResolve = func(_ context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
		out := []actool.CoreTool{}
		for _, tool := range tools {
			if contains(bound[agentKey], tool.Name()) {
				out = append(out, tool)
			}
		}
		return out
	}
	resolve := func(ts *agent.ToolSet) map[string]bool {
		out, _, cleanup := agent.AugmentTools(context.Background(), "planner", ts.PlannerTools())
		cleanup()
		got := map[string]bool{}
		for _, name := range names(out) {
			got[name] = true
		}
		return got
	}
	on, off := resolve(gated), resolve(plain)
	check("gated planner keeps conclude_no_high_impact through DB-bound assembly", on[db.ConcludeToolName] && on["add_intent"])
	check("ungated planner gains no conclude_no_high_impact from its catalog binding", !off[db.ConcludeToolName] && off["add_intent"])
	agent.ToolResolve = nil
}

func checkNilTools() {
	agent.ToolAugment = nil
	sawNil := false
	agent.ToolResolve = func(_ context.Context, _ string, tools []actool.CoreTool) []actool.CoreTool {
		for _, tool := range tools {
			if tool == nil {
				sawNil = true
			}
		}
		return append([]actool.CoreTool{nil}, append(tools, nil)...)
	}
	out, _, cleanup := agent.AugmentTools(context.Background(), "worker", []actool.CoreTool{nil, fakeTool("record_fact", "kept"), nil})
	cleanup()
	check("general assembly strips nil before resolver and workflows", !sawNil && reflect.DeepEqual(names(out), []string{"record_fact"}))
	out, _ = agent.ResolveTools(context.Background(), "goals", []actool.CoreTool{nil, fakeTool("set_goals", "kept"), nil})
	check("Goals assembly strips nil before resolver and finalization", !sawNil && reflect.DeepEqual(names(out), []string{"set_goals"}))
	agent.ToolResolve = nil
}

func lacks(text string, values ...string) bool {
	for _, value := range values {
		if strings.Contains(text, value) {
			return false
		}
	}
	return true
}

func fakeTool(name, marker string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: marker,
		Schema: map[string]any{"type": "object", "properties": map[string]any{}},
		Run: func(_ context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return actool.Text(marker + "|" + string(input)), nil
		},
	})
}

func call(tool actool.CoreTool) string {
	if tool == nil {
		return "missing tool"
	}
	result, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		return fmt.Sprintf("call error: %v", err)
	}
	return result.Flatten()
}

func names(tools []actool.CoreTool) []string {
	out := make([]string, 0, len(tools))
	for _, tool := range tools {
		out = append(out, tool.Name())
	}
	return out
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func check(name string, pass bool) {
	results = append(results, checkResult{Name: name, Pass: pass})
}
