// Package poc 是 PoC 知识库的领域层：条目的形状、入库前的归一化、导入素材的解析。
//
// 它不碰数据库（存储在 db 包）也不碰 HTTP（接口在 server 包），归一化与解析都是纯函数。
package poc

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxNameRunes = 300
	// MaxListItems 是 cve / tags / refs 每个列表最多留多少项；MaxListFieldRunes 是其中单项的长度上限
	// （refs 另算，参考链接可能带长查询串）。
	MaxListItems      = 100
	MaxListFieldRunes = 100
	MaxRefRunes       = 4096
	// MaxContentBytes 是单条 PoC 正文的上限；导入时超过的文件整份跳过。
	MaxContentBytes = 8 << 20

	SourceManual       = "manual"
	SourceConversation = "conversation" // Agent 在对话里经 add_poc 存进来的；一律未验证
	SourceFinding      = "finding"      // 已确认的漏洞组由人一键沉淀的；一律已验证
)

// 类别：一条 PoC 做到哪一步。档位按它决定给不给模型看（SRC 档只给验证类，红队档放开利用类）。
// 导入只分得出前两类——severity 是 info 的模板算信息收集，其余算验证；利用类只能由人标注。
const (
	CategoryRecon   = "recon"
	CategoryVerify  = "verify"
	CategoryExploit = "exploit"
)

var (
	ErrInvalid  = errors.New("invalid poc")
	ErrConflict = errors.New("poc already exists")
	ErrNotFound = errors.New("poc not found")
)

// Entry 是库里的一条 PoC。列表接口不带 Content（列表只要元数据），详情与检索工具才带。
type Entry struct {
	ID          int64     `json:"id"`
	Key         string    `json:"key"`
	Name        string    `json:"name"`
	CVE         []string  `json:"cve"`
	Product     string    `json:"product"`
	VulnType    string    `json:"vuln_type"`
	Severity    string    `json:"severity"`
	Tags        []string  `json:"tags"`
	Description string    `json:"description"`
	Content     string    `json:"content"`
	Refs        []string  `json:"refs"`
	Source      string    `json:"source"`
	Category    string    `json:"category"`
	Verified    bool      `json:"verified"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Input 是一条 PoC 的可写部分。Key 是导入身份（模板 id / 相对路径 / 内容指纹，见 parse.go）：
// 导入器按素材给稳定的值，留空时由名称 + 正文推导——同名同内容重复创建会撞车。
type Input struct {
	Key         string
	Name        string
	CVE         []string
	Product     string
	VulnType    string
	Severity    string
	Tags        []string
	Description string
	Content     string
	Refs        []string
	Source      string
	Category    string
	// Verified 与 Enabled 为 nil 时：新建是「未验证、启用」，整体替换时保留原值——
	// 停用与标已验证是人做的决定，请求没提就不动。
	Verified *bool
	Enabled  *bool
}

// Normalize 把外部给的字段收成能入库的样子：去首尾空白与 NUL、统一大小写、列表去重截断。
// 名称必填；Key 留空时按名称 + 正文推导。类别只认三个值（留空 = 未分类）。
func Normalize(in Input) (Input, error) {
	name := strings.Join(strings.Fields(stripNUL(in.Name)), " ")
	if name == "" {
		return in, fmt.Errorf("%w：名称不能为空", ErrInvalid)
	}
	if utf8.RuneCountInString(name) > MaxNameRunes {
		return in, fmt.Errorf("%w：名称超过 %d 个字符", ErrInvalid, MaxNameRunes)
	}
	if len(in.Content) > MaxContentBytes {
		return in, fmt.Errorf("%w：正文超过 %d 字节", ErrInvalid, MaxContentBytes)
	}
	if !utf8.ValidString(in.Content) || !utf8.ValidString(in.Description) {
		return in, fmt.Errorf("%w：正文 / 描述不是合法的 UTF-8 文本", ErrInvalid)
	}
	category, err := NormalizeCategory(in.Category)
	if err != nil {
		return in, err
	}
	in.Name = stripNUL(name)
	in.CVE = normalizeList(in.CVE, MaxListFieldRunes)
	for i, id := range in.CVE {
		if strings.HasPrefix(strings.ToUpper(id), "CVE-") {
			in.CVE[i] = strings.ToUpper(id)
		}
	}
	in.Tags = normalizeList(in.Tags, MaxListFieldRunes)
	for i, tag := range in.Tags {
		in.Tags[i] = strings.ToLower(tag)
	}
	in.Refs = normalizeList(in.Refs, MaxRefRunes)
	in.Product = stripNUL(strings.TrimSpace(in.Product))
	in.VulnType = stripNUL(strings.ToLower(strings.TrimSpace(in.VulnType)))
	in.Severity = stripNUL(strings.ToLower(strings.TrimSpace(in.Severity)))
	in.Description = stripNUL(strings.TrimSpace(in.Description))
	// PostgreSQL 的 text 存不了 NUL；有些素材里夹着零星的控制字节，去掉，不让整份导入失败。
	in.Content = strings.ReplaceAll(strings.ReplaceAll(in.Content, "\r\n", "\n"), "\x00", "")
	in.Source = stripNUL(strings.TrimSpace(in.Source))
	if in.Source == "" {
		in.Source = SourceManual
	}
	in.Category = category
	in.Key = strings.TrimSpace(in.Key)
	if in.Key == "" {
		in.Key = ManualKey(in.Name, in.Content)
	}
	return in, nil
}

func stripNUL(s string) string { return strings.ReplaceAll(s, "\x00", "") }

// ValidCategory 报告 category 是不是认可的类别（不分大小写与首尾空白；空串 = 未分类）。
func ValidCategory(category string) bool {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "", CategoryRecon, CategoryVerify, CategoryExploit:
		return true
	}
	return false
}

// NormalizeCategory 把类别收成能入库的样子：去首尾空白、转小写。只认三个值，留空是未分类，
// 别的回 ErrInvalid。凡是写类别或拿类别当筛选条件的地方都走这里，口径只有一份。
func NormalizeCategory(category string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(category))
	if !ValidCategory(normalized) {
		return "", fmt.Errorf("%w：类别 %q 不认识", ErrInvalid, category)
	}
	return normalized, nil
}

// ReasonOf 取出「为什么不合法」，给要向人转述的调用方用（工具的返回、接口的报错）：
// ErrInvalid 去掉哨兵自己的「invalid poc」那一段、只留原因；别的错误原样返回文本。
func ReasonOf(err error) string {
	if !errors.Is(err, ErrInvalid) {
		return err.Error()
	}
	return strings.TrimPrefix(strings.TrimPrefix(err.Error(), ErrInvalid.Error()), "：")
}

// normalizeList 去掉空白项与重复项（不分大小写），每项截到 maxRunes 个字符，最多留 MaxListItems 项。
func normalizeList(vals []string, maxRunes int) []string {
	seen := make(map[string]bool, len(vals))
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		v = stripNUL(strings.TrimSpace(v))
		if v == "" {
			continue
		}
		if utf8.RuneCountInString(v) > maxRunes {
			v = string([]rune(v)[:maxRunes])
		}
		key := strings.ToLower(v)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, v)
		if len(out) == MaxListItems {
			break
		}
	}
	return out
}

// ManualKey 按名称 + 正文推导身份：名称不分大小写与空白多少，正文原样比。
func ManualKey(name, content string) string {
	return "manual:" + hashOf(strings.ToLower(strings.Join(strings.Fields(name), " "))+"\x00"+content)
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// pocEnabled：没给 enabled 就是启用。
func pocEnabled(enabled *bool) bool { return enabled == nil || *enabled }

// CategoryLabel 是类别在界面上的叫法。
func CategoryLabel(category string) string {
	switch category {
	case CategoryRecon:
		return "信息收集"
	case CategoryVerify:
		return "验证"
	case CategoryExploit:
		return "利用"
	default:
		return "未分类"
	}
}
