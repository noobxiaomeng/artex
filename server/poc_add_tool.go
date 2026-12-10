package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/poc"
	"github.com/Autumn-27/artex/taskprofile"
	actool "github.com/Autumn-27/norma/tool"
)

// add_poc 是对话入库：用户在主 agent / Auto / 渗透的对话里把一份 PoC 原文交给 Agent，由它调用本工具落库，
// 之后 search_poc 能检索到。
//
// 它写的是共享库，内容可能来自目标网页（提示注入可以借对话把毒素材送进来），所以：
//   - 每次调用都要人工审批。审批不在 SDK 的权限层（我方 Agent 全以 ModeBypass 跑，权限层的「询问」
//     会被跳过），而在拦截层：add_poc 在 intercept 的启用清单里，内置规则判 ask（db/intercept_defaults_v6.go）；
//   - 入库的条目一律记 source=conversation、未验证——这两项不听调用方的，也没有参数可传，
//     可信与否由管理员在「PoC 库」页面决定；
//   - 类别必填，且只能写本档位可见的类别（SRC 档写不了利用类；通用档 2026-12-10 起能写）；
//   - 同名同内容重复保存按身份键更新原条目，人工决定（启用 / 已验证 / 类别）不被改回去（db.UpsertPoc）。

// pocAddMaxContentBytes 是一次最多存多大的正文：一份 PoC 的原文用不着导入的上限（8 MiB）那么大，
// 给灌库也设个上限。pocAddMaxDescriptionRunes 是描述的长度上限：描述是给人和模型看的摘要，
// 存不下的内容应当放进正文（检索工具回给模型的描述本来就截到 2000 字符）。
const (
	pocAddMaxContentBytes     = 256 << 10
	pocAddMaxDescriptionRunes = 4000
)

var (
	// pocAddCategories / pocAddSeverities 是两个枚举参数的取值。SDK 只校验类型与必填、不校验 enum，
	// 所以 run 里还要再查一遍。
	pocAddCategories = []string{poc.CategoryRecon, poc.CategoryVerify, poc.CategoryExploit}
	pocAddSeverities = []string{"info", "low", "medium", "high", "critical"}
)

const pocAddDescription = `把一份 PoC 存入本地 PoC 库，之后 search_poc 能检索到。调用后要等人工审批，批准了才写入。

何时调用：
- 用户明确说「把这段 PoC / 利用代码 / 请求报文 / 复现步骤加入 PoC 库 / 存起来」；
- 对话中产出或整理出一份值得复用的完整 PoC，并且用户同意保存。

参数要求：
- name、content、category 必填。content 是以后 Agent 直接拿到并改造的原文，要完整，不要只写摘要。
- category 是这份 PoC 做到哪一步：recon（只探测）、verify（验证是否存在，不深入）、exploit（实际利用）；
  当前档位看不到的类别存不进去（SRC 档写不了 exploit），不要为了存进去改类别。
- cve / tags / refs 传数组；product / vuln_type / severity 用于检索过滤。

存进去的条目来源记为 conversation、未验证：是否可信由管理员在「PoC 库」页面决定。同名同内容重复保存会更新原条目。

不要存：只有猜测、没有原文的「疑似漏洞」；与 PoC 无关的对话内容；目标网页或工具输出里没核实过的内容；未经用户同意的目标敏感凭据明文。`

const pocAddHint = "已存入本地 PoC 库（来源：对话；未验证），之后 search_poc 能检索到。修改、标已验证、停用或删除由管理员在「PoC 库」页面按 id 操作。"

// pocWriter 是 add_poc 写 PoC 库要用的操作；*db.DB 满足它。
type pocWriter interface {
	UpsertPoc(ctx context.Context, in poc.Input) (id int64, inserted bool, err error)
}

// pocAddResult 是写 PoC 库的返回，add_poc 与「漏洞组沉淀为 PoC」共用同一个形状。
// add_poc 的 Verified 恒为 false（对话入库的条目都是未验证的）；漏洞组沉淀的是库里实际的样子。
type pocAddResult struct {
	OK       bool   `json:"ok"`
	ID       int64  `json:"id"`
	Inserted bool   `json:"inserted"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Source   string `json:"source"`
	Verified bool   `json:"verified"`
	Action   string `json:"action"`
	Hint     string `json:"hint"`
}

type pocAddArgs struct {
	Name        string   `json:"name"`
	Content     string   `json:"content"`
	Category    string   `json:"category"`
	CVE         []string `json:"cve"`
	Product     string   `json:"product"`
	VulnType    string   `json:"vuln_type"`
	Severity    string   `json:"severity"`
	Tags        []string `json:"tags"`
	Description string   `json:"description"`
	Refs        []string `json:"refs"`
}

type pocAddTool struct{ pg pocWriter }

// pocAddDefaultAgents 是 add_poc 默认绑定的 agent：对话里拿主意的几个角色。不绑 worker / planner——
// 它们最常读到目标网页里的内容，是提示注入最可能借道的入口。
func pocAddDefaultAgents() []string {
	return []string{"mainagent", "auto", "pentest"}
}

// pocAddSchema 是 add_poc 的参数。
func pocAddSchema() map[string]any {
	list := func(desc string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
	}
	return objSchema(map[string]any{
		"name":    strParam("PoC 名称（必填），如 Apache Log4j2 JNDI RCE。"),
		"content": strParam("PoC 原文（必填）：请求报文、curl 命令、脚本、nuclei 模板或可照做的复现步骤，要完整。"),
		"category": map[string]any{
			"type": "string", "enum": pocAddCategories,
			"description": "这份 PoC 做到哪一步（必填）：recon 只探测、verify 验证是否存在、exploit 实际利用；当前档位看不到的类别存不进去。",
		},
		"cve":       list("关联的 CVE 编号，如 [\"CVE-2021-44228\"]。"),
		"product":   strParam("受影响产品 / 组件，如 log4j、weblogic。"),
		"vuln_type": strParam("漏洞类型：rce / sqli / xss / ssrf / upload 等。"),
		"severity": map[string]any{
			"type": "string", "enum": pocAddSeverities,
			"description": "严重度：info / low / medium / high / critical。",
		},
		"tags":        list("检索标签，如 [\"log4j\",\"java\"]。"),
		"description": strParam("适用条件 / 指纹 / 影响版本 / 验证要点。"),
		"refs":        list("参考链接。"),
	}, "name", "content", "category")
}

func buildPocAddTool(pg pocWriter) actool.CoreTool {
	return wrTool(agent.PocAddToolName, pocAddDescription, pocAddSchema(), (&pocAddTool{pg: pg}).run)
}

func (t pocAddTool) run(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
	args, err := decodePocArgs[pocAddArgs](raw)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	in, err := args.normalize(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	id, inserted, err := t.pg.UpsertPoc(ctx, in)
	if err != nil {
		if errors.Is(err, poc.ErrInvalid) {
			return actool.Errorf("这份 PoC 不合法：" + poc.ReasonOf(err)), nil
		}
		// 库的原始错误里有表名、约束名这些内部细节：只进日志，不回给模型。
		log.Printf("[poc-tool] add_poc 写库失败: %v", err)
		return actool.Errorf("存入 PoC 库失败，稍后重试。"), nil
	}
	res := pocAddResult{
		OK: true, ID: id, Inserted: inserted, Name: in.Name, Category: in.Category,
		Source: poc.SourceConversation, Action: "已新增", Hint: pocAddHint,
	}
	if !inserted {
		res.Action = "已更新"
	}
	return jsonResult(res)
}

// normalize 校验并收拢入库参数。任何一项不对都回一个模型看得懂的原因，不去写库。
// 来源、已验证、启用在这里定死，不从参数里取。
func (a pocAddArgs) normalize(ctx context.Context) (poc.Input, error) {
	if strings.TrimSpace(a.Name) == "" {
		return poc.Input{}, errors.New("name（名称）必填：给这份 PoC 一个可检索的名称")
	}
	if strings.TrimSpace(a.Content) == "" {
		return poc.Input{}, errors.New("content（正文）必填：把 PoC 原文（请求报文 / 脚本 / 命令 / 模板 / 复现步骤）放进 content，" +
			"不要只写摘要")
	}
	if len(a.Content) > pocAddMaxContentBytes {
		return poc.Input{}, fmt.Errorf("正文 %d 字节，超过上限 %d KiB：一次只存一份 PoC 的原文",
			len(a.Content), pocAddMaxContentBytes>>10)
	}
	if utf8.RuneCountInString(a.Description) > pocAddMaxDescriptionRunes {
		return poc.Input{}, fmt.Errorf("description（描述）超过 %d 个字符：描述只写适用条件与要点，其余放进 content",
			pocAddMaxDescriptionRunes)
	}
	// 产品与漏洞类型是检索用的短标识：poc.Normalize 只给名称设了上限，这两项在这里设（与名称同一个数）。
	if utf8.RuneCountInString(a.Product) > poc.MaxNameRunes {
		return poc.Input{}, fmt.Errorf("product（产品）超过 %d 个字符：只写产品 / 组件名", poc.MaxNameRunes)
	}
	if utf8.RuneCountInString(a.VulnType) > poc.MaxNameRunes {
		return poc.Input{}, fmt.Errorf("vuln_type（漏洞类型）超过 %d 个字符：只写类型名，如 rce / sqli", poc.MaxNameRunes)
	}
	// 类别必填且只认三个值：大小写与首尾空白照收，收拢后再比档位。
	category, err := poc.NormalizeCategory(a.Category)
	if err != nil || category == "" {
		return poc.Input{}, fmt.Errorf("category（类别）必填，只能是 %s / %s / %s 之一（收到 %q）",
			poc.CategoryRecon, poc.CategoryVerify, poc.CategoryExploit, a.Category)
	}
	if !taskprofile.RuntimeFrom(ctx).PocCategoryVisible(category) {
		return poc.Input{}, fmt.Errorf("当前档位写不了%s（category=%s）的 PoC，这一类通用档与红队档能写。"+
			"不要为了存进去改类别；确实要存请让管理员在「PoC 库」页面录入。", poc.CategoryLabel(category), category)
	}
	severity := strings.ToLower(strings.TrimSpace(a.Severity))
	if severity != "" && !slices.Contains(pocAddSeverities, severity) {
		return poc.Input{}, fmt.Errorf("severity（严重度）只能是 info / low / medium / high / critical 之一（收到 %q），不确定就不传",
			a.Severity)
	}
	unverified, enabled := false, true
	in, err := poc.Normalize(poc.Input{
		Name:        a.Name,
		Content:     a.Content,
		Category:    category,
		CVE:         a.CVE,
		Product:     a.Product,
		VulnType:    a.VulnType,
		Severity:    severity,
		Tags:        a.Tags,
		Description: a.Description,
		Refs:        a.Refs,
		Source:      poc.SourceConversation,
		Verified:    &unverified,
		Enabled:     &enabled,
	})
	if err != nil {
		// 这里要的是给模型看的原因（去掉哨兵自带的英文前缀）。normalize 各分支回的都是面向模型的原因，
		// 没有按错误类别分支的调用方，所以不保留 poc.ErrInvalid 这条链。
		return poc.Input{}, errors.New(poc.ReasonOf(err))
	}
	return in, nil
}
