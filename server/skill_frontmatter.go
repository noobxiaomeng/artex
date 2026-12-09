package server

// SKILL.md frontmatter 的写入侧工具。
//
// 为什么要有这个文件：三处写点（create_skill 工具、POST /api/skills、PUT
// /api/skills/{name}/meta）原来都是 `fmt.Fprintf(&sb, "name: %s\n", …)` 裸拼。
// 值里只要出现 `: `、` #`、换行，或者以 YAML 指示符开头（- * > & % @ { ? |），
// 写出来的 frontmatter 就是非法 YAML 或被截断：norma 解析失败后整块字段留空
// （name 退成目录名，description / mcps / triggers 全丢），技能的描述与 MCP 解锁
// 声明静默失效；换行还能注入伪造的 `mcps:` 行（审计 go-server-6-k7 /
// go-server-9-k1）。统一走 yaml.v3 序列化（go.mod 已有该依赖）。

import (
	"fmt"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// skillFrontmatterField 是 frontmatter 里的一对键值。
type skillFrontmatterField struct {
	Key   string
	Value string
}

// yamlScalarNode 把一个字符串包成 YAML 标量节点。
//
// 多行值强制用双引号单行表示：块标量（| / >）在正文里出现 `---` 时会被 norma 的
// frontmatter 定界逻辑（找第一个 "\n---"）当成结束标记，后半截正文被吃掉。
func yamlScalarNode(v string) *yaml.Node {
	n := &yaml.Node{}
	n.SetString(v)
	if strings.ContainsAny(v, "\r\n") {
		n.Style = yaml.DoubleQuotedStyle
	}
	return n
}

// renderSkillFrontmatter 用真 YAML 编码器序列化 frontmatter（不含首尾 `---`）。
// 返回值以换行结尾，调用方按 "---\n" + body + "---\n" 拼装。
func renderSkillFrontmatter(fields []skillFrontmatterField) (string, error) {
	root := &yaml.Node{Kind: yaml.MappingNode}
	for _, f := range fields {
		if f.Key == "" {
			continue
		}
		key := &yaml.Node{}
		key.SetString(f.Key)
		root.Content = append(root.Content, key, yamlScalarNode(f.Value))
	}
	out, err := yaml.Marshal(root)
	if err != nil {
		return "", fmt.Errorf("序列化 SKILL.md frontmatter 失败: %w", err)
	}
	return string(out), nil
}

// setFrontmatterString 在 frontmatter 映射里设置（或新增）一个字符串键，保留其余键。
func setFrontmatterString(root *yaml.Node, key, value string) {
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == key {
			root.Content[i+1] = yamlScalarNode(value)
			return
		}
	}
	k := &yaml.Node{}
	k.SetString(key)
	root.Content = append(root.Content, k, yamlScalarNode(value))
}

// removeFrontmatterKey 删掉 frontmatter 映射里的一个键（不存在时无操作）。
func removeFrontmatterKey(root *yaml.Node, key string) {
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == key {
			root.Content = append(root.Content[:i], root.Content[i+2:]...)
			return
		}
	}
}

// yamlMappingRoot 把一段 YAML 解成映射根节点。yaml.Unmarshal 到 yaml.Node 得到的是
// 文档节点（DocumentNode），真正的映射在它的第一个子节点里；空输入返回空映射。
func yamlMappingRoot(src string) (*yaml.Node, error) {
	if strings.TrimSpace(src) == "" {
		return &yaml.Node{Kind: yaml.MappingNode}, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		return nil, err
	}
	root := &doc
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return &yaml.Node{Kind: yaml.MappingNode}, nil
		}
		root = root.Content[0]
	}
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("不是键值表")
	}
	return root, nil
}

// validSkillFrontmatterText 拒掉控制字符：它们在 YAML 里要么写不进去、要么会变成
// 不可见的截断点。换行是允许的（序列化会转义），中文与 emoji 也允许。
func validSkillFrontmatterText(v string) error {
	for _, r := range v {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) {
			return fmt.Errorf("内容含不可见的控制字符（U+%04X）", r)
		}
	}
	return nil
}

// skillFrontmatterMirror 与消费侧（.custom/norma/skill/skill.go 的 frontmatter）逐字段
// 同形：字符串键用 string，列表键用 yaml.Node（消费侧的 stringOrList 永不报错）。
// 校验必须解进这个结构体，而不是解到 yaml.Node：yaml.Node 对重复键、非标量键都放行，
// 而解进 struct 会报错——后者才是 norma 真正用的谓词，前者会放过「写进去之后整块
// frontmatter 被丢」的形态（审计 go-server-6-k7 复审）。
type skillFrontmatterMirror struct {
	Name          string    `yaml:"name"`
	Description   string    `yaml:"description"`
	License       string    `yaml:"license"`
	Compatibility string    `yaml:"compatibility"`
	WhenToUse     string    `yaml:"whenToUse"`
	WhenToUseUS   string    `yaml:"when_to_use"`
	MCPs          yaml.Node `yaml:"mcps"`
	MCP           yaml.Node `yaml:"mcp"`
	AllowedTools  yaml.Node `yaml:"allowed-tools"`
	AllowedToolsU yaml.Node `yaml:"allowed_tools"`
	Triggers      yaml.Node `yaml:"triggers"`
}

// validateSkillFrontmatterText 检查一份完整 SKILL.md 的 frontmatter 能不能被消费侧
// 解析。判据与 norma 的 skill.parse 一致（同一段定界逻辑 + 解进同形的结构体）：
//
//   - 不以 --- 开头：放行（正文/脚本片段，消费侧根本不看 frontmatter）；
//   - 找不到闭合的 ---：放行（消费侧把整份文本当正文，字段本来就不解析，没有「静默丢」）；
//   - 空 frontmatter（---\n---）：放行；
//   - 其余解进 skillFrontmatterMirror，报错就拒（重复键、非标量键、语法错误）。
//
// 拒掉的原因：那种文件写进去之后 norma 会整块丢字段（name 退成目录名，description /
// mcps / triggers 全丢），模型看不到任何报错，排查起来极难。
func validateSkillFrontmatterText(content string) error {
	text := strings.ReplaceAll(content, "\r\n", "\n")
	if !strings.HasPrefix(text, "---") {
		return nil
	}
	// 与消费侧同一段定界逻辑（skill.parse）。
	rest := strings.TrimLeft(strings.TrimPrefix(text, "---"), "\n")
	i := strings.Index(rest, "\n---")
	if i < 0 {
		return nil
	}
	head := rest[:i]
	if strings.TrimSpace(head) == "" {
		return nil
	}
	var fm skillFrontmatterMirror
	if err := yaml.Unmarshal([]byte(head), &fm); err != nil {
		return fmt.Errorf("SKILL.md 的 frontmatter 解析不了（写进去之后描述与 mcps 声明会整块失效）: %v", err)
	}
	return nil
}

// isSkillMainFile 报告一个 skill 内的相对路径是否就是 SKILL.md 本体。
//
// 不能直接写 `rel == "SKILL.md"`：skillRelPath 只做 path.Clean，不归一大小写、尾随
// 空格与尾随点，而 Windows（生产平台）的 NTFS 把它们都映射到同一个 SKILL.md——
// file="skill.md" / "Skill.Md" / "SKILL.md " / "SKILL.md." 都会写到本文件上，
// 精确串比较会被绕过（审计 go-server-6-k7 复审）。
//
// 空格与点要反复剥到不变为止：NTFS 先剥尾随空格、再剥尾随点（"SKILL.md ." 也是
// 同一个文件），只做一次 TrimRight(" ") 或 TrimRight(".") 都会留下另一种组合
// （第 3 轮复审：`SKILL.md .`、`SKILL.md. .`、`SKILL.md  .` 曾绕过校验）。
func isSkillMainFile(rel string) bool {
	name := strings.TrimSpace(rel)
	for {
		trimmed := strings.TrimRight(name, " .")
		if trimmed == name {
			break
		}
		name = trimmed
	}
	return strings.EqualFold(name, "SKILL.md")
}
