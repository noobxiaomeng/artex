package taskprofile

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/poc"
	"gopkg.in/yaml.v3"
)

// DefaultKey 是未指定档位时使用的通用档。
const DefaultKey = "general"

// SnapshotSchema 是任务快照信封的版本号。
const SnapshotSchema = 1

var (
	// ErrUnknownProfile 表示请求的档位不存在。Load 不会回退到通用档。
	ErrUnknownProfile = errors.New("未知档位")
	// ErrSnapshotInvalid 表示 profile_snapshot 不可解析或形状不对。解析失败不回退到 yaml。
	ErrSnapshotInvalid = errors.New("档位快照不可解析")
)

//go:embed general.yaml src.yaml redteam.yaml
var definitionFS embed.FS

// Definition 是档位定义。每个字段都带显式 yaml 与 json tag：yaml.v3 对无 tag 字段用
// 小写字段名当键、未知键在 knownFields=false 时静默丢弃，会让判定字段全部归零。
type Definition struct {
	Key             string `yaml:"key" json:"key"`
	Name            string `yaml:"name" json:"name"`
	Version         string `yaml:"version" json:"version"`
	Summary         string `yaml:"summary" json:"summary"`
	LowSeverityGate bool   `yaml:"low_severity_gate" json:"low_severity_gate"`

	Prompt   Prompt   `yaml:"prompt" json:"prompt"`
	Rules    Rules    `yaml:"rules" json:"rules"`
	Approval Approval `yaml:"approval" json:"approval"`
	Scope    Scope    `yaml:"scope" json:"scope"`
	Tools    Tools    `yaml:"tools" json:"tools"`
	Poc      Poc      `yaml:"poc" json:"poc"`
}

// Poc 是档位对 PoC 知识库的口径。
type Poc struct {
	// VisibleCategories 是本档位能检索、也能写入的 PoC 类别（recon / verify / exploit）。
	// 未分类的条目不受它限制。没配置（3.3 之前建的快照）= 不限。
	VisibleCategories []string `yaml:"visible_categories" json:"visible_categories"`
}

// Prompt 是档位专属提示词：Variant 拼成 PromptOverride("worker."+Variant)，Tail 追加在正文后。
type Prompt struct {
	Variant string `yaml:"variant" json:"variant"`
	Tail    string `yaml:"tail" json:"tail"`
}

// Rules 是规则动作覆盖，外加「只取证、不深入」规则类的启用开关。
type Rules struct {
	TargetDestructiveAction string `yaml:"target_destructive_action" json:"target_destructive_action"`
	// EvidenceOnly 为 true 时，拦截层里类别为 evidence_only 的规则（SQL 注入只读指纹、RCE 只跑身份命令、
	// 敏感信息只列文件名）才参与匹配；没写（3.5 之前的快照）= 不启用，整类规则视而不见。
	// json 带 omitempty：不启用的档位快照里没有这个键，与 3.5 之前的快照逐字节相同。
	EvidenceOnly bool `yaml:"evidence_only" json:"evidence_only,omitempty"`
}

// Approval 是审批超时策略。
type Approval struct {
	AskTimeoutSeconds int    `yaml:"ask_timeout_seconds" json:"ask_timeout_seconds"`
	AskTimeoutAction  string `yaml:"ask_timeout_action" json:"ask_timeout_action"`
}

// Scope 是范围策略。
type Scope struct {
	OutOfScopeAction    string   `yaml:"out_of_scope_action" json:"out_of_scope_action"`
	ExpansionAction     string   `yaml:"expansion_action" json:"expansion_action"`
	LoadFailureAction   string   `yaml:"load_failure_action" json:"load_failure_action"`
	RequireInitialScope bool     `yaml:"require_initial_scope" json:"require_initial_scope"`
	ExemptDomains       []string `yaml:"exempt_domains" json:"exempt_domains"`
}

// Tools 是三张禁用表。
type Tools struct {
	DisabledTools  []string `yaml:"disabled_tools" json:"disabled_tools"`
	DisabledSkills []string `yaml:"disabled_skills" json:"disabled_skills"`
	DisabledMCP    []string `yaml:"disabled_mcp" json:"disabled_mcp"`
}

var (
	enumOutOfScopeAction = []string{"record", "deny", "ask"}
	enumExpansionAction  = []string{"record", "pending"}
	enumLoadFailure      = []string{"allow", "deny"}
	enumRuleAction       = []string{"", "allow", "ask", "deny"}
	enumTimeoutAction    = []string{"", "allow", "deny"}

	variantRE = regexp.MustCompile(`^[a-z0-9_]*$`)
)

// Keys 返回内嵌档位 key，已排序。
func Keys() []string {
	entries, err := definitionFS.ReadDir(".")
	if err != nil {
		panic(fmt.Sprintf("读取内嵌档位目录失败: %v", err))
	}
	keys := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".yaml") {
			keys = append(keys, strings.TrimSuffix(name, ".yaml"))
		}
	}
	sort.Strings(keys)
	return keys
}

// Load 解析内嵌档位定义。空 key 归一为 DefaultKey；未知档位包装 ErrUnknownProfile，不回退。
func Load(key string) (*Definition, error) {
	if key == "" {
		key = DefaultKey
	}
	raw, err := definitionFS.ReadFile(key + ".yaml")
	if err != nil {
		return nil, fmt.Errorf("%w: %q，可用档位: %s", ErrUnknownProfile, key, strings.Join(Keys(), ", "))
	}
	return parseDefinition(key, raw)
}

// Default 返回通用档定义。内嵌定义坏掉属于测试期错误，解析失败直接 panic。
func Default() *Definition {
	d, err := Load(DefaultKey)
	if err != nil {
		panic(fmt.Sprintf("内嵌通用档定义不可用: %v", err))
	}
	return d
}

// parseDefinition 严格解析一段档位定义：KnownFields(true) + validate。
func parseDefinition(name string, raw []byte) (*Definition, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var d Definition
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("档位定义 %s: 解析失败: %w", name, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("档位定义 %s: 存在多余文档", name)
		}
		return nil, fmt.Errorf("档位定义 %s: 解析失败: %w", name, err)
	}
	if err := validate(name, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// validate 是档位定义的硬校验。枚举越界必须报错，不能静默解成零值。
func validate(name string, d *Definition) error {
	if d.Key != name {
		return fmt.Errorf("档位定义 %s: key 字段是 %q，与文件名不一致", name, d.Key)
	}
	for _, f := range []struct {
		field string
		value string
	}{
		{"key", d.Key},
		{"name", d.Name},
		{"version", d.Version},
		{"summary", d.Summary},
	} {
		if strings.TrimSpace(f.value) == "" {
			return fmt.Errorf("档位定义 %s: %s 不能为空", name, f.field)
		}
	}
	for _, f := range []struct {
		field   string
		value   string
		allowed []string
	}{
		{"scope.out_of_scope_action", d.Scope.OutOfScopeAction, enumOutOfScopeAction},
		{"scope.expansion_action", d.Scope.ExpansionAction, enumExpansionAction},
		{"scope.load_failure_action", d.Scope.LoadFailureAction, enumLoadFailure},
		{"rules.target_destructive_action", d.Rules.TargetDestructiveAction, enumRuleAction},
		{"approval.ask_timeout_action", d.Approval.AskTimeoutAction, enumTimeoutAction},
	} {
		if !contains(f.allowed, f.value) {
			return fmt.Errorf("档位定义 %s: %s 的值 %q 非法，允许值: %s", name, f.field, f.value, strings.Join(f.allowed, "/"))
		}
	}
	if d.Approval.AskTimeoutSeconds < 0 {
		return fmt.Errorf("档位定义 %s: approval.ask_timeout_seconds 不能为负（%d）", name, d.Approval.AskTimeoutSeconds)
	}
	if !variantRE.MatchString(d.Prompt.Variant) {
		return fmt.Errorf("档位定义 %s: prompt.variant 必须是 ^[a-z0-9_]*$，实际 %q", name, d.Prompt.Variant)
	}
	for i, dom := range d.Scope.ExemptDomains {
		if strings.TrimSpace(dom) == "" {
			return fmt.Errorf("档位定义 %s: scope.exempt_domains[%d] 为空串", name, i)
		}
		if dom != strings.ToLower(dom) {
			return fmt.Errorf("档位定义 %s: scope.exempt_domains[%d] = %q 含大写", name, i, dom)
		}
		if strings.ContainsAny(dom, ":/ *") {
			return fmt.Errorf("档位定义 %s: scope.exempt_domains[%d] = %q 含冒号/斜杠/通配", name, i, dom)
		}
	}
	for _, f := range []struct {
		field string
		items []string
	}{
		{"tools.disabled_tools", d.Tools.DisabledTools},
		{"tools.disabled_skills", d.Tools.DisabledSkills},
		{"tools.disabled_mcp", d.Tools.DisabledMCP},
	} {
		seen := make(map[string]bool, len(f.items))
		for _, item := range f.items {
			if strings.TrimSpace(item) == "" {
				return fmt.Errorf("档位定义 %s: %s 含空串", name, f.field)
			}
			if seen[item] {
				return fmt.Errorf("档位定义 %s: %s 重复项 %q", name, f.field, item)
			}
			seen[item] = true
		}
	}
	// PoC 可见类别只认三个值本身：不分大小写、不留空白，也不收空串（空串是「未分类」，各档本来就可见）。
	// 显式的空列表也不收：运行期分不清它与「没配置」，两者都是不限——写出来却像「一类都看不到」。
	if d.Poc.VisibleCategories != nil && len(d.Poc.VisibleCategories) == 0 {
		return fmt.Errorf("档位定义 %s: poc.visible_categories 不能是空列表（不写这一节 = 不限；要限制就列出允许的类别）", name)
	}
	seenPoc := make(map[string]bool, len(d.Poc.VisibleCategories))
	allowed := []string{poc.CategoryRecon, poc.CategoryVerify, poc.CategoryExploit}
	for i, category := range d.Poc.VisibleCategories {
		if !contains(allowed, category) {
			return fmt.Errorf("档位定义 %s: poc.visible_categories[%d] 的值 %q 非法，允许值: %s",
				name, i, category, strings.Join(allowed, "/"))
		}
		if seenPoc[category] {
			return fmt.Errorf("档位定义 %s: poc.visible_categories 重复项 %q", name, category)
		}
		seenPoc[category] = true
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

// snapshotEnvelope 是 tasks.profile_snapshot 的唯一形状。
type snapshotEnvelope struct {
	Schema     int         `json:"schema"`
	Key        string      `json:"key"`
	Version    string      `json:"version"`
	Definition *Definition `json:"definition"`
}

// Snapshot 按信封形状序列化定义（键名与 yaml 同形）。
func (d *Definition) Snapshot() (json.RawMessage, error) {
	if d == nil {
		return nil, fmt.Errorf("%w: 定义为 nil", ErrSnapshotInvalid)
	}
	body, err := json.Marshal(snapshotEnvelope{
		Schema:     SnapshotSchema,
		Key:        d.Key,
		Version:    d.Version,
		Definition: d,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: 序列化失败: %v", ErrSnapshotInvalid, err)
	}
	return json.RawMessage(body), nil
}

// ParseSnapshot 解信封并校验。任何失败都包装 ErrSnapshotInvalid，不回退到 Load。
func ParseSnapshot(key string, raw json.RawMessage) (*Definition, error) {
	if strings.TrimSpace(string(raw)) == "" {
		return nil, fmt.Errorf("%w: 快照为空", ErrSnapshotInvalid)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var env snapshotEnvelope
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSnapshotInvalid, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("%w: 快照含多余内容", ErrSnapshotInvalid)
	}
	if env.Schema != SnapshotSchema {
		return nil, fmt.Errorf("%w: schema = %d，期望 %d", ErrSnapshotInvalid, env.Schema, SnapshotSchema)
	}
	if strings.TrimSpace(env.Key) == "" {
		return nil, fmt.Errorf("%w: 缺 key", ErrSnapshotInvalid)
	}
	if env.Key != key {
		return nil, fmt.Errorf("%w: key = %q，与入参 %q 不一致", ErrSnapshotInvalid, env.Key, key)
	}
	if strings.TrimSpace(env.Version) == "" {
		return nil, fmt.Errorf("%w: 缺 version", ErrSnapshotInvalid)
	}
	if env.Definition == nil {
		return nil, fmt.Errorf("%w: 缺 definition", ErrSnapshotInvalid)
	}
	if err := validate(key, env.Definition); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSnapshotInvalid, err)
	}
	return env.Definition, nil
}
