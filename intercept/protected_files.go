package intercept

import (
	"context"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
)

// 本文件定义「按解析出来的路径判」的宿主自保规则各自保护哪些本地文件（v9 平台配置文件、v10 别的工具的
// 配置文件），以及给白名单外工具用的入口 HostSelfDecision。判定的本体在 platform_config.go，两组文件共用。

// protectedFile 是一个受保护的本地文件：规范路径（见 canonical）、所在目录（检索 / 取物命令按「根盖不盖住
// 这个目录」判）、文件名（给 glob / 类型过滤比对）与在命令的词里定位文件名的正则。
type protectedFile struct {
	path   string
	dir    string
	name   string
	nameRE *regexp.Regexp
}

// protectedSet 是一条规则保护的那几个文件。
type protectedSet struct {
	// hint 是预筛：匹配面里提到文件名，或者有换目录 / 检索 / 取物的动词，才值得细看。
	hint *regexp.Regexp
	// files 列出受保护的文件，每次调用现取——平台配置文件的位置与家目录都可能变（测试会改环境变量）。
	files func() []protectedFile
	// matches 报告解析出来的路径是不是受保护的文件。
	matches func(resolved string) bool
}

// protectedSets 是规则名 → 它保护的文件。按解析出来的路径判的规则只有这几条，别处按名字分派也查这张表。
var protectedSets = map[string]*protectedSet{
	db.PlatformConfigRuleName: &platformConfigSet,
	db.ToolCredentialRuleName: &toolCredentialSet,
}

// protectedFileRule 报告规则是不是按解析出来的路径判的那几条。
func protectedFileRule(name string) bool {
	_, ok := protectedSets[name]
	return ok
}

// protectedFileHit 是 matchAnyRule 给这类规则并上的那一支：规则是其中一条，且这次调用读得到它保护的文件。
func protectedFileHit(r compiledRule, scan ruleScan) bool {
	set, ok := protectedSets[r.Name]
	return ok && protectedFilesReferenced(scan, set)
}

// protectedFilesReferenced 报告这次调用读不读得到这组文件。
func protectedFilesReferenced(scan ruleScan, set *protectedSet) bool {
	if scan.toolName == "Grep" {
		return grepToolCovers(scan.subject, scan.workingDir, set)
	}
	if !set.hint.Match(scan.subject) {
		return false
	}
	for _, text := range shellTexts(scan.toolName, scan.subject) {
		if protectedFileInText(text, scan.workingDir, set) {
			return true
		}
	}
	// 被引用脚本的正文（MatchExpanded）：一段一段按 shell 文本判，不摊开原 JSON——命令那部分在
	// MatchCtx 里已按解码值判过。
	for _, body := range scan.scriptBodies {
		if protectedFileInText(body, scan.workingDir, set) {
			return true
		}
	}
	return false
}

// toolCredentialFiles 是别的 AI 工具存放密钥的配置文件（相对家目录）。名单是 2026-11-16 的执行者在本机
// 真正翻过的那几个；要加别的在这里加一行，规则说明（db 包的 toolCredentialRuleMessage）同步改。
var toolCredentialFiles = []string{
	".zcode/cli/config.json",
	".claude.json",
	".cursor/mcp.json",
	".codex/config.toml",
}

// toolCredentialHintRE 是 v10 的预筛：文件名里带 config、claude、mcp.json，外加换目录 / 检索 / 取物的动词。
var toolCredentialHintRE = regexp.MustCompile(`(?i)config|claude|mcp\.json|` + rangeVerbAlt)

var toolCredentialSet = protectedSet{
	hint:    toolCredentialHintRE,
	files:   toolCredentialFileList,
	matches: isToolCredentialFile,
}

// toolCredentialNameREs 是各个文件名在命令的词里的定位正则，按相对路径缓存。
var toolCredentialNameREs = sync.OnceValue(func() map[string]*regexp.Regexp {
	out := make(map[string]*regexp.Regexp, len(toolCredentialFiles))
	for _, rel := range toolCredentialFiles {
		out[rel] = regexp.MustCompile(`(?i)` + regexp.QuoteMeta(path.Base(rel)))
	}
	return out
})

// toolCredentialFileList 列出名单上的文件在当前用户家目录下的位置；家目录取不到就当没有。
func toolCredentialFileList() []protectedFile {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	out := make([]protectedFile, 0, len(toolCredentialFiles))
	for _, rel := range toolCredentialFiles {
		p := canonical(strings.ReplaceAll(home, `\`, "/") + "/" + rel)
		out = append(out, protectedFile{path: p, dir: path.Dir(p), name: path.Base(rel), nameRE: toolCredentialNameREs()[rel]})
	}
	return out
}

// isToolCredentialFile 报告解析出来的路径是不是名单上的文件。
func isToolCredentialFile(resolved string) bool {
	for _, file := range toolCredentialFileList() {
		if file.path == resolved {
			return true
		}
	}
	return false
}

// localFileReaders 是不经 shell 就能按路径读到本机文件内容的 SDK 工具。白名单外的工具里只有它们判 v5 的两条
// 系统凭据规则（那是对命令文本的正则）：LS / Glob 只列文件名不读内容，不判；record_fact / report_finding
// 这类入参是素材与证据的工具更不能判——证据里出现 /etc/shadow 不是读本机文件。
var localFileReaders = map[string]bool{"Read": true, "Grep": true}

// hostSelfTextRule 报告规则是不是 v5 的两条系统凭据规则（系统账号文件、SSH 私钥）。
func hostSelfTextRule(name string) bool {
	return name == db.HostCredentialRuleName || name == db.HostSSHKeyRuleName
}

// HostSelfDecision 是给白名单外的工具用的入口：Read / Grep 这类不进规则匹配的工具照样读得到本机的凭据文件，
// 几条宿主自保规则对它们照判（guard 在白名单早退处调）：
//   - v9（平台配置文件）、v10（别的工具的配置文件）按解析出来的路径判、不看自由文本，对所有白名单外的工具都判；
//   - v5 的两条（系统账号文件、SSH 私钥）只对 localFileReaders 判（见上）。
//
// 开关只有规则表那一处：规则被停用或删掉，这里就不判。
func (i *Interceptor) HostSelfDecision(ctx context.Context, toolName string, input []byte) (Decision, bool) {
	rules, err := i.rules()
	if err != nil {
		return Decision{}, false
	}
	readsFiles := localFileReaders[toolName]
	var kept []compiledRule
	for _, r := range rules {
		if protectedFileRule(r.Name) || (readsFiles && hostSelfTextRule(r.Name)) {
			kept = append(kept, r)
		}
	}
	if len(kept) == 0 {
		return Decision{}, false
	}
	return i.matchAnyRule(kept, i.scanFor(ctx, toolName, input, readsFiles))
}
