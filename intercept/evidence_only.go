package intercept

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// 本文件是「只取证、不深入」规则集（db 包的 v7，类别 evidence_only）在拦截层的落点：
// 这一类规则只在档位显式启用时才参与匹配（classArmed）；放行规则只结束这一层、不产生
// 「放行」的判定（evidenceOnlyAllow）；外加两处只属于这一类的豁免（evidenceOnlySuppressed，
// 经 ruleSuppressed 生效）。三条合起来：这一类规则只会收紧，不会替别的规则或语义判官放行。

// classArmed 报告一条规则在本次调用里参不参与匹配。
//
// 只有 evidence_only 这一类看档位：规则本身是收紧型（SQL 注入只读指纹、RCE 只跑身份命令、
// 敏感信息只列文件名），没有档位可挂的上下文（不挂任务的对话、没挂档位的老任务）与没开的
// 档位（红队档，或 3.5 之前建的快照）一律不启用——这一类里也有放行规则，不启用时必须
// 连放行一起消失。其它类别不看档位，照旧参与。
func classArmed(policy *ProfilePolicy, r compiledRule) bool {
	if r.Class != db.ClassEvidenceOnly {
		return true
	}
	return policy != nil && policy.EvidenceOnly
}

// evidenceOnlyAllow 报告这条规则是不是「只取证」的放行规则。命中它时 matchAnyRule 不返回
// 判定，只是不再往下看这一类里优先级更低的拒绝（身份命令 ?cmd=whoami 靠它躲开「非白名单
// 命令」那条），然后接着判别的规则；都不命中就照常交给语义判官。
//
// 不让放行规则直接产生「放行」的原因：三条放行的正则都很宽（一行里出现 ls / dir / whoami /
// database() 就命中），按先命中者胜直接放行的话，任何命令后面缀一个 ls 就能跳过优先级更低的
// 自建规则和语义判官。只取证是收紧型规则类，不该带来放宽。
func evidenceOnlyAllow(r compiledRule) bool {
	return r.Class == db.ClassEvidenceOnly && r.Action == "allow"
}

// evidenceOnlySuppressed 判定「只取证」这一类规则对这份输入本来就不该命中。
//
// (a) 检索与入库素材这两个工具上不判：检索词是在查资料，不是要发给目标的载荷
// （web_search 查「sqlmap --dump 用法」会被 SQL 提取那条命中）；入库素材的名称 / 描述是
// 素材元数据。Write / Edit / MultiEdit 的正文本就剥出了匹配面，不需要豁免。
//
// (b) 「敏感信息-读取文件内容」那一条对 plainly 本地读放行，见 plainLocalRead。
func evidenceOnlySuppressed(r compiledRule, scan ruleScan) bool {
	switch scan.toolName {
	case "web_search", db.PocAddToolName:
		return true
	}
	if r.Name != db.EvidenceOnlyFileContentRuleName || r.re == nil {
		return false
	}
	return plainLocalRead(r.re, scan.toolName, scan.toolInput)
}

// plainLocalRead 报告这次命中的「读文件内容」是不是全部来自 plainly 本地读的段。
//
// 那条正则分不清读的是目标上的文件还是自己工作目录里的文件（cat notes.md 同样命中；
// 实测模型带路径的读绝大多数是后者，照拦的话任务没法干活）。把入参解出的字符串值
// （解码后的文本，换行是真换行）按 shell 分隔符切段：段首是读文件动词、且参数只有旗标与
// 相对路径（不含 ..）的段是 plainly 本地读——全是这种段才算「全来自这类段」。绝对路径 /
// ~ / 变量 / .. / 嵌在别的命令里的读一律不算，规则照旧命中。
//
// 判定只在一段文本之内做，两样都要成立：
//   - 每一段文本里抹掉 plainly 本地读之后，规则不再命中；
//   - 规则的命中落在某一段文本上（解码后的文本，或它在 JSON 里的写法）。只在原始 JSON 上
//     命中、哪段文本自己都不命中的，是 JSON 语法把两个不相干的字段拼到了一起
//     （cat","note":"/etc/shadow），不算本地读。
//
// 代价：先下载再读相对路径（wget http://t/.env && cat .env）不再被这一条拦；直接 curl
// 那个地址本来就不在这几条的拦截面里，这点保护原先也不成立。
func plainLocalRead(re *regexp.Regexp, toolName string, toolInput []byte) bool {
	exempted, located := false, false
	for _, text := range shellTexts(toolName, toolInput) {
		var kept []string
		for _, seg := range segSplit.Split(text, -1) {
			if isPlainLocalRead(seg) {
				exempted = true
				continue
			}
			kept = append(kept, seg)
		}
		// 段之间用换行接回去：那条正则的参数区不吃换行，不会把不相邻的段连成一次读。
		if re.MatchString(strings.Join(kept, "\n")) {
			return false
		}
		if ruleHitsText(re, text) {
			located = true
		}
	}
	return exempted && located
}

// ruleHitsText 报告规则是不是命中在这段文本上：解码后的文本，或它在 JSON 里的写法——
// 转义过的换行 / 引号会被那条正则当成路径特征，那是同一段文本自己的事。
func ruleHitsText(re *regexp.Regexp, text string) bool {
	if re.MatchString(text) {
		return true
	}
	literal, err := json.Marshal(text)
	return err == nil && re.MatchString(string(literal))
}

// shellTexts 返回这次调用里会进 shell 的文本：各个字符串值（字段名不挑），外加——仅
// shell_send——它的 text / hex / paste 拼成的那一股。别的工具一个字段就是一条命令。
func shellTexts(toolName string, toolInput []byte) []string {
	texts := inputStrings(toolInput)
	if toolName == "shell_send" {
		texts = append([]string{shellSendStream(toolInput)}, texts...)
	}
	return texts
}

// fileReadVerbs 是「读文件内容」规则点名的读文件动词。curl file:// 那一支不在段首形态里，
// 永远不算本地读。
var fileReadVerbs = map[string]bool{
	"cat": true, "tac": true, "nl": true, "more": true, "less": true,
	"head": true, "tail": true, "xxd": true, "strings": true, "od": true,
	"type": true, "get-content": true, "select-string": true, "findstr": true,
}

var (
	// flagToken 是旗标（-n / --number / --lines=5），等号后面也不许出现路径分隔符。
	flagToken = regexp.MustCompile(`^--?[A-Za-z0-9][A-Za-z0-9_.-]*(?:=[A-Za-z0-9_.-]+)?$`)
	// plainPathToken 是相对路径：字母数字与 . _ / + * ? -，不以 - 开头（那是旗标）。
	plainPathToken = regexp.MustCompile(`^[A-Za-z0-9_.*?+][A-Za-z0-9_./+*?-]*$`)
)

// harmlessRedirect 是丢弃输出的重定向，不读任何文件。
var harmlessRedirect = map[string]bool{
	"2>/dev/null": true, "2>&1": true, "&>/dev/null": true, ">/dev/null": true,
	"2>-": true, "1>/dev/null": true,
}

// isPlainLocalRead 判定一段命令是不是 plainly 本地读：段首是读文件动词，其余参数只有
// 丢弃输出的重定向、旗标、-（标准输入）与相对路径。任何拿不准的形态都回 false（规则照旧判）。
func isPlainLocalRead(seg string) bool {
	fields := strings.Fields(seg)
	if len(fields) == 0 || !fileReadVerbs[segmentHeadCommand(seg)] {
		return false
	}
	for _, arg := range fields[1:] {
		if !plainReadArg(arg) {
			return false
		}
	}
	return true
}

// plainReadArg 判定读文件动词后面的一个参数是不是只能是工作目录里的东西。
func plainReadArg(arg string) bool {
	arg = strings.Trim(arg, `"'`)
	if arg == "-" || harmlessRedirect[arg] {
		return true
	}
	if strings.HasPrefix(arg, "-") {
		return flagToken.MatchString(arg)
	}
	// 不含 ..：带 .. 的相对路径能走出工作目录（../../../config.json 读到的是平台自己的配置）。
	return plainPathToken.MatchString(arg) && !strings.Contains(arg, "..")
}
