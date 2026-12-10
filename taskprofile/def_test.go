package taskprofile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func mustYAML(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := definitionFS.ReadFile(name + ".yaml")
	if err != nil {
		t.Fatalf("读取内嵌 %s.yaml 失败: %v", name, err)
	}
	return raw
}

func TestLoadGeneral(t *testing.T) {
	d, err := Load("general")
	if err != nil {
		t.Fatalf("Load(general) 报错: %v", err)
	}
	if d == nil {
		t.Fatal("Load(general) 返回 nil")
	}
	if d.Key != "general" {
		t.Fatalf("Key = %q，期望 general", d.Key)
	}
	if d.Version == "" {
		t.Fatal("Version 为空，快照与审计都依赖它")
	}
	if d.LowSeverityGate {
		t.Fatal("通用档 low_severity_gate 应为 false")
	}
	if d.Scope.OutOfScopeAction != "record" {
		t.Fatalf("通用档 out_of_scope_action = %q，期望 record", d.Scope.OutOfScopeAction)
	}
}

// TestGeneralApprovalsAutoAllow 通用档的审批实质上不挡路：转人工的审批等 1 秒没人答就放行（留痕）。
// 2026-12-10 老大定（任务 #30 复盘 R2）：无人值守是常态，审批不该成为跑分的瓶颈。0 / 空表示「沿用规则或
// 全局设置」，所以写 1 秒；范围（scope）照旧只记录，这一对值只影响偶发的规则审批与模型裁决的 ask。
func TestGeneralApprovalsAutoAllow(t *testing.T) {
	d, err := Load("general")
	if err != nil {
		t.Fatalf("Load(general) 报错: %v", err)
	}
	if got, want := d.Approval.AskTimeoutSeconds, 1; got != want {
		t.Fatalf("通用档 ask_timeout_seconds = %d，期望 %d", got, want)
	}
	if got, want := d.Approval.AskTimeoutAction, "allow"; got != want {
		t.Fatalf("通用档 ask_timeout_action = %q，期望 %q", got, want)
	}
}

func TestLoadSrc(t *testing.T) {
	d, err := Load("src")
	if err != nil {
		t.Fatalf("Load(src) 报错: %v", err)
	}
	if !d.LowSeverityGate {
		t.Fatal("SRC 档 low_severity_gate 应为 true（任务 15 的低危闸依据）")
	}
	if got, want := d.Scope.OutOfScopeAction, "deny"; got != want {
		t.Fatalf("out_of_scope_action = %q，期望 %q", got, want)
	}
	if got, want := d.Scope.ExpansionAction, "record"; got != want {
		t.Fatalf("expansion_action = %q，期望 %q", got, want)
	}
	if got, want := d.Scope.LoadFailureAction, "deny"; got != want {
		t.Fatalf("load_failure_action = %q，期望 %q", got, want)
	}
	if len(d.Scope.ExemptDomains) == 0 {
		t.Fatal("SRC 档 exempt_domains 不应为空（设计 §10.8:509 要求通用与 SRC 配上）")
	}
}

func TestLoadRedteam(t *testing.T) {
	d, err := Load("redteam")
	if err != nil {
		t.Fatalf("Load(redteam) 报错: %v", err)
	}
	if got, want := d.Rules.TargetDestructiveAction, "ask"; got != want {
		t.Fatalf("target_destructive_action = %q，期望 %q", got, want)
	}
	if got, want := d.Approval.AskTimeoutSeconds, 600; got != want {
		t.Fatalf("ask_timeout_seconds = %d，期望 %d", got, want)
	}
	if got, want := d.Approval.AskTimeoutAction, "deny"; got != want {
		t.Fatalf("ask_timeout_action = %q，期望 %q", got, want)
	}
	if got, want := d.Scope.OutOfScopeAction, "ask"; got != want {
		t.Fatalf("out_of_scope_action = %q，期望 %q", got, want)
	}
	// 契约裁定 8：expansion_action 只有 record/pending 两个合法值，红队取 pending。
	if got, want := d.Scope.ExpansionAction, "pending"; got != want {
		t.Fatalf("expansion_action = %q，期望 %q", got, want)
	}
	if !d.Scope.RequireInitialScope {
		t.Fatal("redteam require_initial_scope 应为 true")
	}
	if strings.TrimSpace(d.Prompt.Tail) == "" {
		t.Fatal("redteam prompt.tail 不应为空（红队条令）")
	}
	if d.LowSeverityGate {
		t.Fatal("redteam low_severity_gate 应为 false（低危照常登记）")
	}
}

// 档位的名字不带「模式」二字：建任务面板上「模式」只指作战模式，选档位的那一栏叫「档位」
// （2026-12-02 改的口径）。名字会进换档告知，也逐字抄在前端卡片里（web/src/lib/task-profile.ts），
// 改名先改这里，再改 yaml 并升版本号。
func TestProfileNamesAreTierNames(t *testing.T) {
	want := map[string]string{"general": "通用", "src": "SRC", "redteam": "红队（内网）"}
	for _, key := range Keys() {
		d, err := Load(key)
		if err != nil {
			t.Fatal(err)
		}
		if d.Name != want[key] {
			t.Errorf("%s 的 name = %q，want %q", key, d.Name, want[key])
		}
		if strings.Contains(d.Name, "模式") {
			t.Errorf("%s 的 name %q 把档位叫成了「模式」", key, d.Name)
		}
	}
}

func TestLoadUnknownProfileErrors(t *testing.T) {
	d, err := Load("nope")
	if err == nil {
		t.Fatal("Load(未知档位) 应报错，不得回退到通用档")
	}
	if !errors.Is(err, ErrUnknownProfile) {
		t.Fatalf("错误未包装 ErrUnknownProfile: %v", err)
	}
	if d != nil {
		t.Fatal("Load(未知档位) 应返回 nil 定义")
	}
	msg := err.Error()
	for _, k := range []string{"general", "redteam", "src"} {
		if !strings.Contains(msg, k) {
			t.Fatalf("错误消息未列出可用档位 %q: %s", k, msg)
		}
	}
}

func TestLoadEmptyKeyUsesDefault(t *testing.T) {
	empty, err := Load("")
	if err != nil {
		t.Fatalf("Load(\"\") 报错: %v", err)
	}
	general, err := Load("general")
	if err != nil {
		t.Fatalf("Load(\"general\") 报错: %v", err)
	}
	if !reflect.DeepEqual(empty, general) {
		t.Fatalf("Load(\"\") 与 Load(\"general\") 不一致:\n%+v\n%+v", empty, general)
	}
}

func TestKeys(t *testing.T) {
	got := Keys()
	want := []string{"general", "redteam", "src"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Keys() = %v，期望 %v", got, want)
	}
}

func TestDefaultMatchesLoadGeneral(t *testing.T) {
	general, err := Load("general")
	if err != nil {
		t.Fatalf("Load(general) 报错: %v", err)
	}
	if !reflect.DeepEqual(Default(), general) {
		t.Fatalf("Default() 与 Load(\"general\") 不一致:\n%+v\n%+v", Default(), general)
	}
}

// TestGeneralFiltersNothingAndHasNoTails 通用档不过滤任何工具 / 技能 / MCP，也不加提示词尾巴。
// 2026-12-04 曾禁 clown-src；2026-12-10 老大定（任务 #30 复盘 R1）：通用档的能力边界全部放开，
// 三张禁用表都清空。
func TestGeneralFiltersNothingAndHasNoTails(t *testing.T) {
	d, err := Load("general")
	if err != nil {
		t.Fatalf("Load(general) 报错: %v", err)
	}
	if len(d.Tools.DisabledTools) != 0 {
		t.Fatalf("通用档 disabled_tools 应为空: %v", d.Tools.DisabledTools)
	}
	if len(d.Tools.DisabledSkills) != 0 {
		t.Fatalf("通用档 disabled_skills 应为空: %v", d.Tools.DisabledSkills)
	}
	if len(d.Tools.DisabledMCP) != 0 {
		t.Fatalf("通用档 disabled_mcp 应为空: %v", d.Tools.DisabledMCP)
	}
	if d.Prompt.Variant != "" || d.Prompt.Tail != "" {
		t.Fatalf("通用档 prompt 两字段应为空: %+v", d.Prompt)
	}
	if d.Rules.TargetDestructiveAction != "" {
		t.Fatalf("通用档 target_destructive_action 应为空: %q", d.Rules.TargetDestructiveAction)
	}
}

// TestClownSrcHiddenInRedteamOnly clown-src 只在红队档不可见：通用档与 SRC 档都可见
// （2026-12-10 起通用档放开；此前通用档也禁）。哪一边的禁用表被改动，这条都会红。
func TestClownSrcHiddenInRedteamOnly(t *testing.T) {
	cases := []struct {
		name    string
		key     string
		disable bool
	}{
		{"通用档可见", "general", false},
		{"SRC 档可见", "src", false},
		{"红队档禁掉", "redteam", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, err := Load(c.key)
			if err != nil {
				t.Fatalf("Load(%s) 报错: %v", c.key, err)
			}
			if got := contains(d.Tools.DisabledSkills, "clown-src"); got != c.disable {
				t.Fatalf("%s 档禁用 clown-src = %v，want %v（禁用表 %v）", c.key, got, c.disable, d.Tools.DisabledSkills)
			}
		})
	}
}

func TestParseDefinitionRejectsUnknownField(t *testing.T) {
	base := string(mustYAML(t, "general"))
	cases := []struct {
		name string
		raw  string
	}{
		{"未知顶层键", base + "\nunknown_key: 1\n"},
		{"拼错的键名", strings.Replace(base, "out_of_scope_action: record", "out_of_scope_actoin: deny", 1)},
	}
	for _, c := range cases {
		if c.raw == base {
			t.Fatalf("%s: 用例没有真正改动 yaml（替换未命中）", c.name)
		}
		if _, err := parseDefinition("general", []byte(c.raw)); err == nil {
			t.Fatalf("%s: 严格解析应报错（KnownFields(true)），实际通过", c.name)
		}
	}
}

func TestParseDefinitionRejectsMismatchedKey(t *testing.T) {
	if _, err := parseDefinition("general", mustYAML(t, "src")); err == nil {
		t.Fatal("文件名 general 配 src 的 key 应报错")
	} else {
		msg := err.Error()
		if !strings.Contains(msg, "general") || !strings.Contains(msg, "src") {
			t.Fatalf("错误消息应同时含文件名与 key 值: %s", msg)
		}
	}
}

func TestParseDefinitionEnumMatrix(t *testing.T) {
	base := string(mustYAML(t, "general"))
	cases := []struct {
		name string
		old  string
		new  string
	}{
		{"out_of_scope_action 越界", "out_of_scope_action: record", "out_of_scope_action: reject"},
		{"expansion_action 越界", "expansion_action: record", "expansion_action: ask"},
		{"load_failure_action 越界", "load_failure_action: allow", "load_failure_action: record"},
		{"target_destructive_action 越界", `target_destructive_action: ""`, `target_destructive_action: prompt`},
		{"ask_timeout_action 越界", `ask_timeout_action: allow`, `ask_timeout_action: block`},
		{"ask_timeout_seconds 负数", "ask_timeout_seconds: 1", "ask_timeout_seconds: -1"},
	}
	for _, c := range cases {
		raw := strings.Replace(base, c.old, c.new, 1)
		if raw == base {
			t.Fatalf("%s: 用例没有真正改动 yaml（替换 %q 未命中）", c.name, c.old)
		}
		if _, err := parseDefinition("general", []byte(raw)); err == nil {
			t.Fatalf("%s: 枚举越界必须报错，不得静默解成零值", c.name)
		}
	}
}

func TestParseDefinitionRejectsEmptyVersion(t *testing.T) {
	base := string(mustYAML(t, "general"))
	raw := regexp.MustCompile(`(?m)^version: "[^"]+"`).ReplaceAllString(base, `version: ""`)
	if raw == base {
		t.Fatal("用例没有真正改动 yaml（version 替换未命中）")
	}
	if _, err := parseDefinition("general", []byte(raw)); err == nil {
		t.Fatal("空 version 应报错（快照与审计都靠它）")
	}
}

// 档位定义的版本号与内容钉在一起：任务档位快照的「是不是最新」靠它区分，改了定义不升版本号，
// 旧快照就会被当成最新（3.5 只取证那次的教训）。定义改了这条就会红——升版本号，再把这里的钉子更新。
func TestDefinitionVersionPinnedWithContent(t *testing.T) {
	pinned := map[string]string{
		"general": "2026-12-10.1@52b68f0fca156c3f",
		"src":     "2026-12-02.2@809d9e408cff0d6b",
		"redteam": "2026-12-02.1@211fa218fcef7b60",
	}
	for key, want := range pinned {
		def, err := Load(key)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := def.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		got := def.Version + "@" + hex.EncodeToString(sum[:8])
		if got != want {
			t.Errorf("%s 的版本或内容变了：现在 %s，钉子 %s。定义改了就升版本号，再更新这里的钉子", key, got, want)
		}
	}
}

func TestExemptDomainsWellFormed(t *testing.T) {
	for _, key := range Keys() {
		d, err := Load(key)
		if err != nil {
			t.Fatalf("Load(%s) 报错: %v", key, err)
		}
		for i, dom := range d.Scope.ExemptDomains {
			if strings.TrimSpace(dom) == "" {
				t.Fatalf("%s.exempt_domains[%d] 为空串", key, i)
			}
			if dom != strings.ToLower(dom) {
				t.Fatalf("%s.exempt_domains[%d] = %q 含大写，比较口径会失效", key, i, dom)
			}
			for _, bad := range []string{":", "/", "*"} {
				if strings.Contains(dom, bad) {
					t.Fatalf("%s.exempt_domains[%d] = %q 含 %q，带 scheme/端口/通配会让比较失效", key, i, dom, bad)
				}
			}
		}
		switch key {
		case "general", "src":
			if len(d.Scope.ExemptDomains) == 0 {
				t.Fatalf("%s.exempt_domains 不应为空", key)
			}
		case "redteam":
			if len(d.Scope.ExemptDomains) != 0 {
				t.Fatalf("redteam.exempt_domains 本轮按最保守方向留空，实际 %v", d.Scope.ExemptDomains)
			}
		}
	}
}

func TestRedteamMCPDisableCoversSkillMCPs(t *testing.T) {
	// 基准是磁盘上 SKILL.md 里的 mcps: 声明（不是运行库里的行，也不是这里写死的表）。
	skillMCPs := skillMCPsFromDisk(t)
	d, err := Load("redteam")
	if err != nil {
		t.Fatalf("Load(redteam) 报错: %v", err)
	}
	// 先钉住非空：下面两个循环都以这两张表的长度为准，表被清空时循环体一次都不执行，
	// 用例会全绿——「被禁技能的 MCP 同时被禁」这条安全断言就成了空断言，设计 §10.6:394
	// 的收紧被静默放开也测不出来。空表必须直接判失败，不许空转。
	if len(d.Tools.DisabledSkills) == 0 {
		t.Fatal("redteam.disabled_skills 为空：本用例会空转，覆盖断言失效（设计 §10.6:394 要求红队不显示 SRC 平台类技能）")
	}
	if len(d.Tools.DisabledMCP) == 0 {
		t.Fatal("redteam.disabled_mcp 为空：被禁技能声明的 MCP 全部从延迟锁定变成开局解锁")
	}
	// 光非空不够：只删一项（例如从 disabled_skills 里去掉 fofa-src）时循环仍会跑，
	// 只是少跑一轮，用例照样全绿。所以逐个钉住两个 SRC 平台类技能：磁盘上必须有它们的声明，且必须被禁用。
	for _, skill := range []string{"clown-src", "fofa-src"} {
		if _, ok := skillMCPs[skill]; !ok {
			t.Fatalf("磁盘上 %s 没有 mcps: 声明（或没有 SKILL.md）：这个技能的覆盖断言会空转", skill)
		}
		if !contains(d.Tools.DisabledSkills, skill) {
			t.Fatalf("redteam.disabled_skills 缺 %q：SRC 平台类技能必须禁用（设计 §10.6:394），实际 %v", skill, d.Tools.DisabledSkills)
		}
	}
	disabledMCP := make(map[string]bool, len(d.Tools.DisabledMCP))
	for _, m := range d.Tools.DisabledMCP {
		disabledMCP[m] = true
	}
	// snoweyes 不再被任何技能声明（见 TestSnoweyesIsNotSkillGated）：红队档要挡住它只能靠显式写进 disabled_mcp，
	// 上面的「被禁技能声明的 MCP 都被禁」循环已经覆盖不到它，这里单独钉住。
	if !disabledMCP["snoweyes"] {
		t.Fatalf("redteam.disabled_mcp 缺 snoweyes：它不被技能声明，不显式禁用就会在红队档直接可见，实际 %v", d.Tools.DisabledMCP)
	}
	for _, skill := range d.Tools.DisabledSkills {
		for _, mcp := range skillMCPs[skill] { // 没有声明 MCP 的技能没有可校验的项
			if !disabledMCP[mcp] {
				t.Fatalf("技能 %q 声明的 MCP %q 未被禁用：只写 disabled_skills 会把这些 MCP 从延迟锁定变成开局解锁", skill, mcp)
			}
		}
	}
}

// skillMCPsFromDisk 读磁盘上每个 skill 的 SKILL.md frontmatter 里的 mcps: 声明（目录名 → MCP 服务器名）。
// 技能门控与「被禁技能的 MCP 一并不连」只认这个声明，所以用例的基准是文件而不是运行库里的行。
func skillMCPsFromDisk(t *testing.T) map[string][]string {
	t.Helper()
	root := filepath.Join("..", "skills")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("读技能目录 %s: %v", root, err)
	}
	out := map[string][]string{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, e.Name(), "SKILL.md"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatalf("读 %s/SKILL.md: %v", e.Name(), err)
		}
		front := string(raw)
		if i := strings.Index(front, "\n---"); i >= 0 { // 第二个 --- 之前才是 frontmatter
			front = front[:i]
		}
		for _, line := range strings.Split(front, "\n") {
			value, ok := strings.CutPrefix(strings.TrimSpace(line), "mcps:")
			if !ok {
				continue
			}
			for _, part := range strings.Split(value, ",") {
				if name := strings.TrimSpace(part); name != "" {
					out[e.Name()] = append(out[e.Name()], name)
				}
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("磁盘上一个 mcps: 声明都没读到：用例会空转")
	}
	return out
}

// TestSnoweyesIsNotSkillGated snoweyes 是通用的 Web 指纹 / 扫描 / 探测 / 字典工具箱，通用档也要用（老大 2026-12-04 定）。
// 技能门控只认 SKILL.md 的 mcps: 声明：被某个可见技能声明的 MCP，要等那个技能装载才解锁；技能被档位剔除时
// 它还会跟着不连（server/assembly.go 的 disabledSkillMCPs）。所以它不能被任何技能声明——clown-src 只声明 burp。
// 谁把 snoweyes 写回某个技能的 mcps:，通用档就又没有它了，这条会红。
func TestSnoweyesIsNotSkillGated(t *testing.T) {
	for skill, mcps := range skillMCPsFromDisk(t) {
		if contains(mcps, "snoweyes") {
			t.Fatalf("%s 的 mcps: 仍声明 snoweyes（%v）：这个技能被档位剔除时 snoweyes 会跟着不连", skill, mcps)
		}
	}
	if got := skillMCPsFromDisk(t)["clown-src"]; !reflect.DeepEqual(got, []string{"burp"}) {
		t.Fatalf("clown-src 的 mcps: 应只有 burp，实际 %v", got)
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	for _, key := range Keys() {
		orig, err := Load(key)
		if err != nil {
			t.Fatalf("Load(%s) 报错: %v", key, err)
		}
		raw, err := orig.Snapshot()
		if err != nil {
			t.Fatalf("%s.Snapshot() 报错: %v", key, err)
		}
		got, err := ParseSnapshot(key, raw)
		if err != nil {
			t.Fatalf("ParseSnapshot(%s) 报错: %v（快照 %s）", key, err, raw)
		}
		if !reflect.DeepEqual(orig, got) {
			t.Fatalf("%s 快照往返不严格相等:\n原: %+v\n后: %+v", key, orig, got)
		}
	}
}

func TestSnapshotCarriesVersion(t *testing.T) {
	snap, err := Default().Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() 报错: %v", err)
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(snap, &env); err != nil {
		t.Fatalf("快照不是 JSON 对象: %v（%s）", err, snap)
	}
	for _, field := range []string{"schema", "key", "version", "definition"} {
		if _, ok := env[field]; !ok {
			t.Fatalf("快照信封缺 %q 字段: %s", field, snap)
		}
	}
	var schema int
	if err := json.Unmarshal(env["schema"], &schema); err != nil || schema != SnapshotSchema {
		t.Fatalf("快照 schema = %s，期望 %d", env["schema"], SnapshotSchema)
	}
	var version string
	if err := json.Unmarshal(env["version"], &version); err != nil || strings.TrimSpace(version) == "" {
		t.Fatalf("快照 version 为空或不可解析: %s", env["version"])
	}
}

func TestParseSnapshotRejectsEmpty(t *testing.T) {
	snap, err := Default().Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() 报错: %v", err)
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(snap, &env); err != nil {
		t.Fatalf("快照不是 JSON 对象: %v", err)
	}
	delete(env, "version")
	noVersion, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("构造缺 version 快照失败: %v", err)
	}
	cases := map[string]json.RawMessage{
		"空串":        json.RawMessage(""),
		"null":      json.RawMessage("null"),
		"空对象":       json.RawMessage("{}"),
		"缺 version": noVersion,
	}
	for name, raw := range cases {
		d, err := ParseSnapshot("general", raw)
		if err == nil {
			t.Fatalf("%s: ParseSnapshot 应报错，实际返回 %+v", name, d)
		}
		if !errors.Is(err, ErrSnapshotInvalid) {
			t.Fatalf("%s: 错误未包装 ErrSnapshotInvalid: %v", name, err)
		}
		if d != nil {
			t.Fatalf("%s: 失败时应返回 nil 定义", name)
		}
	}
}

func TestParseSnapshotRejectsKeyMismatch(t *testing.T) {
	src, err := Load("src")
	if err != nil {
		t.Fatalf("Load(src) 报错: %v", err)
	}
	snap, err := src.Snapshot()
	if err != nil {
		t.Fatalf("src.Snapshot() 报错: %v", err)
	}
	d, err := ParseSnapshot("general", snap)
	if err == nil {
		t.Fatalf("key 不一致时应报错，实际返回 %+v", d)
	}
	if !errors.Is(err, ErrSnapshotInvalid) {
		t.Fatalf("错误未包装 ErrSnapshotInvalid: %v", err)
	}
	if d != nil {
		t.Fatal("失败时应返回 nil 定义（不得回退 Load）")
	}
}

func TestParseSnapshotDoesNotReadYAML(t *testing.T) {
	orig, err := Load("general")
	if err != nil {
		t.Fatalf("Load(general) 报错: %v", err)
	}
	def := *orig
	def.Version = "2020-01-01.9"
	snap, err := def.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() 报错: %v", err)
	}
	got, err := ParseSnapshot("general", snap)
	if err != nil {
		t.Fatalf("ParseSnapshot 报错: %v", err)
	}
	if got.Version != "2020-01-01.9" {
		t.Fatalf("解析结果的 version = %q，期望快照里的 2020-01-01.9（不得读 yaml）", got.Version)
	}
	if got.Key != "general" {
		t.Fatalf("解析结果的 key = %q，期望 general", got.Key)
	}
}

func TestRuntimeFromDefinitionCopiesDecisionFields(t *testing.T) {
	for _, key := range Keys() {
		def, err := Load(key)
		if err != nil {
			t.Fatalf("Load(%s) 报错: %v", key, err)
		}
		rt := RuntimeFromDefinition(def)
		if rt == nil {
			t.Fatalf("%s: RuntimeFromDefinition 返回 nil", key)
		}
		if rt.Key != def.Key || rt.Version != def.Version {
			t.Fatalf("%s: Runtime 的 Key/Version 不符: %+v", key, rt)
		}
		if rt.Variant != def.Prompt.Variant || rt.PromptTail != def.Prompt.Tail {
			t.Fatalf("%s: Runtime 的 Variant/PromptTail 不符: %+v", key, rt)
		}
		if rt.LowSeverityGate != def.LowSeverityGate {
			t.Fatalf("%s: Runtime 的 LowSeverityGate 不符", key)
		}
		if !reflect.DeepEqual(rt.Rules, def.Rules) {
			t.Fatalf("%s: Runtime 的 Rules 不符", key)
		}
		if !reflect.DeepEqual(rt.Approval, def.Approval) {
			t.Fatalf("%s: Runtime 的 Approval 不符", key)
		}
		if !reflect.DeepEqual(rt.Scope, def.Scope) {
			t.Fatalf("%s: Runtime 的 Scope 不符", key)
		}
		if !reflect.DeepEqual(rt.DisabledTools, def.Tools.DisabledTools) {
			t.Fatalf("%s: Runtime 的 DisabledTools 不符", key)
		}
		if !reflect.DeepEqual(rt.DisabledSkills, def.Tools.DisabledSkills) {
			t.Fatalf("%s: Runtime 的 DisabledSkills 不符", key)
		}
		if !reflect.DeepEqual(rt.DisabledMCP, def.Tools.DisabledMCP) {
			t.Fatalf("%s: Runtime 的 DisabledMCP 不符", key)
		}
		// 深拷贝（契约裁定 9）：两个方向都不得共享底层数组。
		if len(rt.Scope.ExemptDomains) > 0 {
			rt.Scope.ExemptDomains[0] = "runtime-mutated.example"
			if def.Scope.ExemptDomains[0] == "runtime-mutated.example" {
				t.Fatalf("%s: 改 Runtime.Scope.ExemptDomains 影响了 Definition（未深拷）", key)
			}
			rt.Scope.ExemptDomains[0] = def.Scope.ExemptDomains[0]

			def.Scope.ExemptDomains[0] = "definition-mutated.example"
			if rt.Scope.ExemptDomains[0] == "definition-mutated.example" {
				t.Fatalf("%s: 改 Definition.Scope.ExemptDomains 影响了 Runtime（未深拷）", key)
			}
			def.Scope.ExemptDomains[0] = rt.Scope.ExemptDomains[0]
		}
		if len(rt.DisabledMCP) > 0 {
			rt.DisabledMCP[0] = "runtime-mutated-mcp"
			if def.Tools.DisabledMCP[0] == "runtime-mutated-mcp" {
				t.Fatalf("%s: 改 Runtime.DisabledMCP 影响了 Definition（未深拷）", key)
			}
			rt.DisabledMCP[0] = def.Tools.DisabledMCP[0]

			def.Tools.DisabledMCP[0] = "definition-mutated-mcp"
			if rt.DisabledMCP[0] == "definition-mutated-mcp" {
				t.Fatalf("%s: 改 Definition.Tools.DisabledMCP 影响了 Runtime（未深拷）", key)
			}
			def.Tools.DisabledMCP[0] = rt.DisabledMCP[0]
		}
		if len(rt.DisabledSkills) > 0 {
			rt.DisabledSkills[0] = "runtime-mutated-skill"
			if def.Tools.DisabledSkills[0] == "runtime-mutated-skill" {
				t.Fatalf("%s: 改 Runtime.DisabledSkills 影响了 Definition（未深拷）", key)
			}
			rt.DisabledSkills[0] = def.Tools.DisabledSkills[0]
		}
		if len(rt.DisabledTools) > 0 {
			rt.DisabledTools[0] = "runtime-mutated-tool"
			if def.Tools.DisabledTools[0] == "runtime-mutated-tool" {
				t.Fatalf("%s: 改 Runtime.DisabledTools 影响了 Definition（未深拷）", key)
			}
			rt.DisabledTools[0] = def.Tools.DisabledTools[0]
		}
		// PoC 可见类别同样两个方向都不得共享底层数组（三个档位都配了非空列表，由
		// TestPocVisibleCategoriesPerProfile 钉住，所以这里一定会走到）。
		if len(rt.PocVisibleCategories) == 0 || len(def.Poc.VisibleCategories) == 0 {
			t.Fatalf("%s: PoC 可见类别为空，深拷检查走不到", key)
		}
		rt.PocVisibleCategories[0] = "runtime-mutated"
		if def.Poc.VisibleCategories[0] == "runtime-mutated" {
			t.Fatalf("%s: 改 Runtime.PocVisibleCategories 影响了 Definition（未深拷）", key)
		}
		rt.PocVisibleCategories[0] = def.Poc.VisibleCategories[0]

		def.Poc.VisibleCategories[0] = "definition-mutated"
		if rt.PocVisibleCategories[0] == "definition-mutated" {
			t.Fatalf("%s: 改 Definition.Poc.VisibleCategories 影响了 Runtime（未深拷）", key)
		}
		def.Poc.VisibleCategories[0] = rt.PocVisibleCategories[0]
	}
}

func TestRuntimeContextRoundTrip(t *testing.T) {
	def, err := Load("general")
	if err != nil {
		t.Fatalf("Load(general) 报错: %v", err)
	}
	rt := RuntimeFromDefinition(def)
	ctx := WithRuntime(context.Background(), rt)
	if got := RuntimeFrom(ctx); got != rt {
		t.Fatalf("RuntimeFrom 未返回同一指针: %p vs %p", got, rt)
	}
	if got := RuntimeFrom(context.Background()); got != nil {
		t.Fatalf("未挂 Runtime 时应返回 nil，实际 %+v", got)
	}
	nilCtx := WithRuntime(context.Background(), nil)
	if got := RuntimeFrom(nilCtx); got != nil {
		t.Fatalf("WithRuntime(ctx, nil) 后 RuntimeFrom 应为 nil，实际 %+v", got)
	}
}

// PoC 类别可见性：三个内嵌档位都要显式配置（期望值写死，不拿默认值自比）。
// 2026-12-10 老大定：通用档的能力边界全部放开，利用类对通用档与红队档可见，只有 SRC 档看不到。
func TestPocVisibleCategoriesPerProfile(t *testing.T) {
	tests := []struct {
		key        string
		categories []string
	}{
		{key: "general", categories: []string{"recon", "verify", "exploit"}},
		{key: "src", categories: []string{"recon", "verify"}},
		{key: "redteam", categories: []string{"recon", "verify", "exploit"}},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			d, err := Load(tt.key)
			if err != nil {
				t.Fatalf("Load(%s) 报错: %v", tt.key, err)
			}
			if !reflect.DeepEqual(d.Poc.VisibleCategories, tt.categories) {
				t.Fatalf("%s.poc.visible_categories = %v，期望 %v", tt.key, d.Poc.VisibleCategories, tt.categories)
			}
		})
	}
}

// pocLine 是通用档里 PoC 一节的写法；下面的用例都从它出发去改。
const pocLine = "poc: { visible_categories: [recon, verify, exploit] }"

// generalYAMLWithPocLine 读通用档的定义，并确认 PoC 那一行还是用例认识的写法（恰好出现一次）。
func generalYAMLWithPocLine(t *testing.T) string {
	t.Helper()
	base := string(mustYAML(t, "general"))
	if strings.Count(base, pocLine) != 1 {
		t.Fatalf("通用档里 %q 应恰好出现一次，实际 yaml：\n%s", pocLine, base)
	}
	return base
}

func TestParseDefinitionRejectsBadPocCategories(t *testing.T) {
	base := generalYAMLWithPocLine(t)
	tests := []struct {
		name       string
		categories string
	}{
		{name: "不认识的类别", categories: "[recon, dos]"},
		{name: "带大写", categories: "[recon, Verify]"},
		{name: "重复项", categories: "[recon, recon]"},
		{name: "空串", categories: `[recon, ""]`},
		// 空列表的语义是「不限」（Runtime 分不清它与没配置），写出来像是「一类都看不到」：定义里不许这么写。
		{name: "空列表", categories: "[]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := strings.Replace(base, pocLine, "poc: { visible_categories: "+tt.categories+" }", 1)
			if raw == base {
				t.Fatalf("用例没有真正改动 yaml（%q 未命中）", pocLine)
			}
			_, err := parseDefinition("general", []byte(raw))
			if err == nil {
				t.Fatalf("visible_categories = %s 应报错，不得静默收下", tt.categories)
			}
			if !strings.Contains(err.Error(), "poc.visible_categories") {
				t.Fatalf("错误消息应点名 poc.visible_categories: %v", err)
			}
		})
	}
}

// 不写 poc 一节是合法的：3.3 之前就是没有这一节，含义是不限。
func TestDefinitionWithoutPocSectionParses(t *testing.T) {
	raw := strings.Replace(generalYAMLWithPocLine(t), pocLine, "", 1)
	d, err := parseDefinition("general", []byte(raw))
	if err != nil {
		t.Fatalf("没有 poc 一节的定义应能解析: %v", err)
	}
	if d.Poc.VisibleCategories != nil {
		t.Fatalf("没写 poc 一节时 VisibleCategories 应为 nil，实际 %v", d.Poc.VisibleCategories)
	}
}

// 3.3 之前建的任务快照里没有 poc 一节：要读得出来（否则换版本后老任务的档位读不了），且类别不限。
func TestSnapshotWithoutPocSectionParsesUnrestricted(t *testing.T) {
	snap, err := Default().Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() 报错: %v", err)
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(snap, &env); err != nil {
		t.Fatalf("快照不是 JSON 对象: %v", err)
	}
	var def map[string]json.RawMessage
	if err := json.Unmarshal(env["definition"], &def); err != nil {
		t.Fatalf("快照 definition 不是 JSON 对象: %v", err)
	}
	if _, ok := def["poc"]; !ok {
		t.Fatal("新快照里应带 poc 一节（没有的话这个用例测不到「老快照」）")
	}
	delete(def, "poc")
	env["definition"], err = json.Marshal(def)
	if err != nil {
		t.Fatalf("重新序列化 definition 失败: %v", err)
	}
	old, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("重新序列化快照失败: %v", err)
	}
	got, err := ParseSnapshot("general", old)
	if err != nil {
		t.Fatalf("没有 poc 一节的老快照应能解析: %v", err)
	}
	rt := RuntimeFromDefinition(got)
	for _, category := range []string{"recon", "verify", "exploit", ""} {
		if !rt.PocCategoryVisible(category) {
			t.Fatalf("老快照的档位应类别不限，实际 %q 不可见", category)
		}
	}
}

// 只取证规则类（3.5）：SRC 档启用（只验证、不深入），红队档不启用；通用档 2026-12-10 起也不再启用
// （老大定：通用档的能力边界全部放开，任务 #30 复盘里 72 次拒绝有 67 次出自这一类）。
func TestEvidenceOnlyPerProfile(t *testing.T) {
	tests := []struct {
		key  string
		want bool
	}{
		{key: "general", want: false},
		{key: "src", want: true},
		{key: "redteam", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			d, err := Load(tt.key)
			if err != nil {
				t.Fatalf("Load(%s) 报错: %v", tt.key, err)
			}
			if d.Rules.EvidenceOnly != tt.want {
				t.Fatalf("%s.rules.evidence_only = %v，期望 %v", tt.key, d.Rules.EvidenceOnly, tt.want)
			}
		})
	}
}

// 不写 evidence_only 是合法的：3.5 之前的定义就是没有这个键，含义是不启用。
// 基准取 SRC 档（通用档 2026-12-10 起写的是 false，拆掉它测不出「写着的键被读走」）。
func TestDefinitionWithoutEvidenceOnlyParsesOff(t *testing.T) {
	base := string(mustYAML(t, "src"))
	const written = ", evidence_only: true"
	if strings.Count(base, written) != 1 {
		t.Fatalf("SRC 档里 %q 应恰好出现一次，实际 yaml：\n%s", written, base)
	}
	raw := strings.Replace(base, written, "", 1)
	d, err := parseDefinition("src", []byte(raw))
	if err != nil {
		t.Fatalf("没写 evidence_only 的定义应能解析: %v", err)
	}
	if d.Rules.EvidenceOnly {
		t.Fatal("没写 evidence_only 时应为不启用")
	}
}

// 3.5 之前建的任务快照里没有 evidence_only：要读得出来，且不启用这一类规则
// （存量任务的口径不随这次改版变；要让它们启用，换一次档重建快照）。
// 基准取 SRC 档：通用档 2026-12-10 起是 false，快照里不带这个键，拿它当基准测不到「老快照」。
func TestSnapshotWithoutEvidenceOnlyParsesOff(t *testing.T) {
	src, err := Load("src")
	if err != nil {
		t.Fatalf("Load(src) 报错: %v", err)
	}
	snap, err := src.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() 报错: %v", err)
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(snap, &env); err != nil {
		t.Fatalf("快照不是 JSON 对象: %v", err)
	}
	var def map[string]json.RawMessage
	if err := json.Unmarshal(env["definition"], &def); err != nil {
		t.Fatalf("快照 definition 不是 JSON 对象: %v", err)
	}
	var rules map[string]json.RawMessage
	if err := json.Unmarshal(def["rules"], &rules); err != nil {
		t.Fatalf("快照 definition.rules 不是 JSON 对象: %v", err)
	}
	if _, ok := rules["evidence_only"]; !ok {
		t.Fatal("新快照里应带 rules.evidence_only（没有的话这个用例测不到「老快照」）")
	}
	delete(rules, "evidence_only")
	def["rules"], err = json.Marshal(rules)
	if err != nil {
		t.Fatalf("重新序列化 rules 失败: %v", err)
	}
	env["definition"], err = json.Marshal(def)
	if err != nil {
		t.Fatalf("重新序列化 definition 失败: %v", err)
	}
	old, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("重新序列化快照失败: %v", err)
	}
	got, err := ParseSnapshot("src", old)
	if err != nil {
		t.Fatalf("没有 evidence_only 的老快照应能解析: %v", err)
	}
	if got.Rules.EvidenceOnly {
		t.Fatal("老快照应按不启用解析")
	}
}

// 不写这个键的档位，快照里也就没有它：3.5 之前建的红队任务，快照逐字节不变
// （换回旧版本时只有通用 / SRC 任务会遇到「快照多一个键」）。通用档 2026-12-10 起写 false，
// omitempty 之下同样不带键——它与 3.5 之前红队任务的同理性由第一条断言钉住。
func TestRedteamSnapshotOmitsEvidenceOnly(t *testing.T) {
	for _, key := range []string{"redteam", "general"} {
		d, err := Load(key)
		if err != nil {
			t.Fatalf("Load(%s) 报错: %v", key, err)
		}
		snap, err := d.Snapshot()
		if err != nil {
			t.Fatalf("Snapshot() 报错: %v", err)
		}
		if strings.Contains(string(snap), "evidence_only") {
			t.Fatalf("%s 档快照里不应出现 evidence_only：%s", key, snap)
		}
	}
	// 对照：SRC 档的快照带着它，并且解析回来是开（否则上面那条断言什么都没证明）。
	src, err := Load("src")
	if err != nil {
		t.Fatalf("Load(src) 报错: %v", err)
	}
	snap, err := src.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() 报错: %v", err)
	}
	if !strings.Contains(string(snap), `"evidence_only":true`) {
		t.Fatalf("SRC 档快照里应有 \"evidence_only\":true：%s", snap)
	}
}
