package intercept

import (
	"context"
	"encoding/json"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/taskprofile"
)

// 本文件是档位在拦截层的唯一消费者：把 ctx 上的档位 Runtime 折成一份
// ProfilePolicy（只有判定需要的几个字段），在 matchAnyRule 的单循环里按
// 规则类别分派动作与超时，并给三条宿主自保规则加「打本机」与「读远端凭据」的豁免。
//
// 边界（第二段契约裁定 2/4 与修订 H）：
//   - PolicyFromRuntime 只读传入的 *Runtime，不调 taskprofile.Load、不读 DB；
//     ctx 上的 Runtime 由 server 层按任务快照装好。
//   - 「换档后规则立即生效」的失效钩子归任务 15，本文件不做 DB 往返。

// ProfilePolicy 是一次判定用到的档位字段。每次调用都新建，不复用可变对象。
type ProfilePolicy struct {
	Key                     string
	TargetDestructiveAction string
	AskTimeoutSeconds       int
	AskTimeoutAction        string
	// EvidenceOnly 为 true 时，类别为 evidence_only 的规则（「只取证、不深入」规则集）才参与匹配。
	// nil 策略（没挂档位）与 false 同效：这一类规则对本次调用不存在（判定在 classArmed）。
	EvidenceOnly bool
}

// PolicyFromRuntime 把 Runtime 折成判定字段。nil → nil（未挂档位，行为与改造前一致）。
func PolicyFromRuntime(pr *taskprofile.Runtime) *ProfilePolicy {
	if pr == nil {
		return nil
	}
	return &ProfilePolicy{
		Key:                     pr.Key,
		TargetDestructiveAction: pr.Rules.TargetDestructiveAction,
		AskTimeoutSeconds:       pr.Approval.AskTimeoutSeconds,
		AskTimeoutAction:        pr.Approval.AskTimeoutAction,
		EvidenceOnly:            pr.Rules.EvidenceOnly,
	}
}

// SetProfilePolicyResolver 安装「按 ctx 取档位策略」的回调，与 SetReviewer 同一手法。
// 传 nil 表示未接线：policyFor 恒返回 nil，既有调用点行为逐字节不变。
func (i *Interceptor) SetProfilePolicyResolver(fn func(ctx context.Context) *ProfilePolicy) {
	i.mu.Lock()
	i.policyResolver = fn
	i.mu.Unlock()
}

// policyFor 取本次调用适用的档位策略。resolver 为 nil（未接线的进程与既有单测）→ nil。
func (i *Interceptor) policyFor(ctx context.Context) *ProfilePolicy {
	i.mu.RLock()
	fn := i.policyResolver
	i.mu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(ctx)
}

// ApplyProfilePolicy 按规则类别套用档位策略，顺序写死为「先动作、后超时」：
//
//  1. 只有 target_destructive 会因档位改动作（红队 = ask）。
//  2. host_self / data_exfil / custom / evidence_only / 空串五支各单列一格、动作都不变——
//     空串只表示尚未归类，不等于 host_self，也不得被放宽（等价 custom）；evidence_only
//     「参不参与」在 matchAnyRule 之前由 classArmed 判（evidence_only.go），参与之后照规则原样。
//  3. 动作定完之后才看超时：dec.Action=="ask" 且档位给了正秒数时单向覆盖，
//     并且必须同时置 TimeoutEnabled=true（内置种子全是 false/60/deny，
//     不置 true 的话 HandleAsk 会无限等待、档位的 600s/deny 永不生效）。
func ApplyProfilePolicy(p *ProfilePolicy, r compiledRule, dec Decision) Decision {
	if p == nil {
		return dec
	}
	switch r.Class {
	case db.ClassTargetDestructive:
		if p.TargetDestructiveAction != "" {
			dec.Action = p.TargetDestructiveAction
		}
	// 下面五支各自成支、动作一律不变（第二段裁定 R2：空串必须显式成支，不许靠
	// 「其余任何 class」兜底；空串只表示尚未归类，不等于 host_self，也不得放宽）。
	case db.ClassHostSelf:
	case db.ClassDataExfil:
	case db.ClassCustom:
	case db.ClassEvidenceOnly:
	case "":
	}
	// 2026-12-10 老大定（D3 裁决）：往共享 PoC 库写素材的那条审批（v6）也吃档位的审批超时——
	// 通用档「审批 1 秒后放行」对它同样生效。此前的豁免（独立审查 I-5）随之取消。
	return ApplyApprovalPolicy(p, dec)
}

// ApplyApprovalPolicy 把档位的审批超时策略套到一条结论上，规则审批与模型裁决的 ask 共用：
//
//  1. 只有 ask 会动：放行与拒绝没有「等多久」可言。
//  2. 档位给了正秒数时单向覆盖，并且必须同时置 TimeoutEnabled=true（内置种子全是 false/60/deny，
//     不置 true 的话 HandleAsk 会无限等待、档位的 600s/deny 或 1s/allow 永不生效）。
//  3. 档位只给秒数、没给超时动作时保留结论自己的超时动作。
//
// 规则审批从 ApplyProfilePolicy 走到这里；模型裁决的 ask 走 shortenApprovalWait（多一条「不延长」）。
func ApplyApprovalPolicy(p *ProfilePolicy, dec Decision) Decision {
	if p == nil || dec.Action != "ask" || p.AskTimeoutSeconds <= 0 {
		return dec
	}
	dec.TimeoutEnabled = true
	dec.TimeoutSeconds = p.AskTimeoutSeconds
	if p.AskTimeoutAction != "" {
		dec.TimeoutAction = p.AskTimeoutAction
	}
	return dec
}

// 模型裁决的 ask 自带的等待没写时，HandleAsk 实际等多久（见 HandleAsk 的回落值）。
const defaultAskWaitSeconds = 60

// shortenApprovalWait 是模型裁决的 ask 套档位审批策略的口径（2026-12-10 起 Interceptor.Judge 用它）：通用档 1 秒后放行，
// 不再等判官自己的 300 秒；但只缩短、不延长——档位的秒数比结论自己的等待短才覆盖。红队档的 600 秒比判官的 300 秒长，
// 保持判官原来的等待不变（这次放宽说的是通用档，红队档、SRC 档不动）。
func shortenApprovalWait(p *ProfilePolicy, dec Decision) Decision {
	if p == nil || dec.Action != "ask" || p.AskTimeoutSeconds <= 0 {
		return dec
	}
	own := dec.TimeoutSeconds
	if !dec.TimeoutEnabled || own <= 0 {
		own = defaultAskWaitSeconds
	}
	if p.AskTimeoutSeconds >= own {
		return dec
	}
	return ApplyApprovalPolicy(p, dec)
}

// ruleSuppressed 判定「这条规则对这份输入本来就不该命中」，与档位无关（policy 为 nil
// 时同样执行）。入参一律是原始 tool_input（不是 stripFileContent 之后的匹配面）：
// 规则可能只在解码值上命中（json.Marshal 把 > 编成 \u003e），豁免判据必须从同一份
// 解码后的命令文本取，否则转义写法会被漏放（遗留 34）。
//
// 三条宿主自保规则按规则名分派；「只取证」那一类按类别分派到 evidence_only.go
// （检索 / 入库素材两个工具上不判、读自己工作目录里的文件不算读文件内容）。
// v9 / v10（按解析出来的路径判）同样按规则名分派：静态命中之后还要路径解析点头（platform_config.go）。
// 被压制时 matchAnyRule 只 continue 扫下一条，不是整条 miss。
func ruleSuppressed(r compiledRule, scan ruleScan) bool {
	if r.Class == db.ClassEvidenceOnly && evidenceOnlySuppressed(r, scan) {
		return true
	}
	switch r.Name {
	case db.HostCredentialRuleName, db.HostSSHKeyRuleName:
		if !shellTools[scan.toolName] {
			return false
		}
		return taskprofile.RemoteTargetReference(scan.toolInput)
	case db.ArtexSelfRuleName:
		return !artexSelfLocalAnchored(scan)
	case db.PlatformConfigRuleName, db.ToolCredentialRuleName:
		set, ok := protectedSets[r.Name]
		return !ok || !protectedFilesReferenced(scan, set)
	default:
		return false
	}
}

// ruleHit 是 matchAnyRule 命中之后的唯一出口：先过豁免，被压制返回 false 让循环继续。
func (i *Interceptor) ruleHit(r compiledRule, scan ruleScan) (Decision, bool) {
	if ruleSuppressed(r, scan) {
		return Decision{}, false
	}
	return i.matchedDecision(r, scan.toolName, scan.subject, scan.extraNote)
}

var (
	segSplit          = regexp.MustCompile(`(?:&&|\|\||[;\n|])`)
	shDashC           = regexp.MustCompile(`(?is)^\s*(?:/\S*/)?(?:bash|sh|zsh|dash|ash)\s+-[a-z]*c[a-z]*\s+(.+)$`)
	jsonPrefix        = regexp.MustCompile(`^\s*\{\s*"[A-Za-z0-9_]+"\s*:\s*"?`)
	hostFlag          = regexp.MustCompile(`(?i)(?:^|\s)(?:-h|--host)[\s=]*([^\s"']+)`)
	connHost          = regexp.MustCompile(`(?i)(?:^|[\s"'])host\s*=\s*([^\s"']+)`)
	portFlag          = regexp.MustCompile(`(?i)(?:^|\s)(?:-p|--port)[\s=]*(\d{2,5})\b`)
	connPort          = regexp.MustCompile(`(?i)(?:^|[\s"'])port\s*=\s*(\d{2,5})\b`)
	urlParts          = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://(?:[^@/\s"']*@)?(\[[^\]]+\]|[^:/\s"']+)(?::(\d{2,5}))?`)
	artexSelfRE       = regexp.MustCompile(db.ArtexSelfPattern)
	artexSelfScriptRE = regexp.MustCompile(db.ArtexSelfScriptPattern)
)

// artexSelfRedirectAlt 是规则文本里「> 重定向落进数据目录」的那一支（db.artexSelfNamedAlts 的最后一支，原文一字不差）。
// 这一支另有按落点判的豁免（platform_data.go 的 redirectIntoOwnWorkspace）：artexSelfRedirectRE 只含它，
// artexSelfNoRedirectRE 含其余各支——一段命令还因为别的分支命中（rm、find、psql…）时豁免不成立。
const artexSelfRedirectAlt = `|>\s*[^\n"';|]{0,120}artex[\\/]+data[\\/]`

var (
	// 与整份规则一样不分大小写（规则文本以 (?i) 开头）。
	artexSelfRedirectRE   = regexp.MustCompile(`(?i)` + artexSelfRedirectAlt[1:])
	artexSelfNoRedirectRE = regexp.MustCompile(strings.Replace(db.ArtexSelfPattern, artexSelfRedirectAlt, "", 1))
)

// remoteExecVerbs 是「命令作用在远端」的段首动词：这些段里的 ARTEX 字样不是打本机。
var remoteExecVerbs = map[string]bool{
	"ssh": true, "scp": true, "sftp": true, "rsync": true, "winrm": true,
	"ansible": true, "psexec": true, "wmiexec": true, "sshpass": true,
	"proxychains": true, "proxychains4": true,
	// PuTTY 家族与 ssh / scp / sftp 同义：打的是远端主机，命令里的 ARTEX 字样不是打本机。
	// （containerVerbs 里的 docker / podman / kubectl 不并进来：容器可 bind-mount 宿主机数据目录。）
	"plink": true, "pscp": true, "psftp": true,
}

// otherClients 是「不是 ARTEX 自己的数据库/服务端」的客户端段首：即使连回环，打的也
// 不是 ARTEX 的 PostgreSQL，所以不算「破坏 ARTEX 自身」。
//
// 解释器（python / perl / ruby / php / node）不在这里：命中点名 ARTEX 的分支时，命令行里都写出了 artex 库名、
// 5433 端口或 artex/data 路径，不可能是别的库——2026-12-03 实测，`python -c "…run(['dropdb',…,'artex'])"`
// 就是靠这条豁免漏过去的。只命中泛化表名分支时解释器段首仍按远端处理（见 segmentLocalAnchor）。
var otherClients = map[string]bool{
	"mysql": true, "mariadb": true, "mysqldump": true, "mongo": true, "mongosh": true,
	"sqlcmd": true, "redis-cli": true, "curl": true, "wget": true, "nc": true,
	"ncat": true, "http": true, "httpie": true, "tar": true,
}

// interpreterHeads 是脚本解释器的段首（python* 按前缀判，见 interpreterHead）。
var interpreterHeads = map[string]bool{"node": true, "perl": true, "ruby": true, "php": true}

// artexSelfLocalAnchored 是第 3 条规则（破坏 ARTEX 自身数据库与数据目录）的本机锚点。
//
// 命令文本按工具名取（selfCommandText）——这是转义写法能拦住的关键：正则对原始 JSON 字节不命中、对解码后的
// command 命中，锚点必须看同一份文本。按 shell 分隔符切段，只要有一段同时「命中 db.ArtexSelfPattern」且
// 「本机锚定」即为真。被引用脚本的正文不在这里判（脚本展开那一遍见 artexSelfScriptHit）。
//
// 为什么必须有这个锚点：pattern 是本机/远端都套用的文本规则，`psql -h 10.0.0.5 …` 与
// `ssh x "rm -rf ~/data/tasks"` 都会命中；redteam 档下若不区分，打目标库的 DROP 会拿到
// host_self 的 deny（而不是目标侧的 ask），违反「宿主自保只在打本机时生效」。
//
// 不是 shell 的工具（Write、add_poc、WebFetch…）没有远端豁免：它们读写的一定是本机，入参里多带一个
// 远端样子的 command 字段不能让它躲过去（2026-12-03 实测第 5 类）。
//
// 本机的、只因为 > 重定向落进数据目录才命中、落点又都在这次调用可写的范围里（自己的任务目录）的那一段不算命中
// （2026-12-10，任务 #30 复盘 R11；见 platform_data.go 的 redirectIntoOwnWorkspace）——与 Write / Edit 一族同一口径。
func artexSelfLocalAnchored(scan ruleScan) bool {
	text, ok := selfCommandText(scan.toolName, scan.toolInput)
	if !ok {
		return true
	}
	return artexSelfTextLocalIn(text, scan.workingDir)
}

// artexSelfTextLocal 报告一段命令文本里有没有「命中规则、且本机锚定」的段（工作目录不知道，没有重定向豁免）。
func artexSelfTextLocal(text string) bool {
	return artexSelfTextLocalIn(text, "")
}

// artexSelfTextLocalIn 同 artexSelfTextLocal；workingDir 是这次调用的工作目录，重定向落进自己的任务目录时
// 那一段不算命中（见 platform_data.go 的 redirectIntoOwnWorkspace）。
func artexSelfTextLocalIn(text, workingDir string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	for _, seg := range segSplit.Split(text, -1) {
		if strings.TrimSpace(seg) == "" {
			continue
		}
		if !artexSelfRE.MatchString(seg) {
			continue
		}
		if !segmentLocalAnchor(seg, artexSelfScriptRE.MatchString(seg)) {
			continue
		}
		if redirectIntoOwnWorkspace(text, seg, workingDir) {
			continue
		}
		return true
	}
	return false
}

// artexSelfScriptHit 是脚本展开那一遍（MatchExpanded）给这条规则的专属判法：被引用脚本的正文里有一段既命中
// 点名 ARTEX 的分支（db.ArtexSelfScriptPattern）又本机锚定才算命中，返回那一段。只有泛化表名的目标代码
// （DROP TABLE tasks）在脚本正文里不判——那是分析目标的代码，11-18 的误拦就是它。命令本身在 MatchCtx 里
// 已按整份 pattern 判过。
func artexSelfScriptHit(scan ruleScan) (string, bool) {
	for _, body := range scan.scriptBodies {
		for _, seg := range segSplit.Split(body, -1) {
			seg = strings.TrimSpace(seg)
			if seg == "" || !artexSelfScriptRE.MatchString(seg) {
				continue
			}
			if segmentLocalAnchor(seg, true) {
				return seg, true
			}
		}
	}
	return "", false
}

// shellTools 是入参里带着一条 shell 命令的工具（captureScripts 认的同一组名字）。只有它们的调用可能作用在
// 远端主机上，「读远端凭据」的豁免才成立：Read / Write 这类工具读写的一定是本机文件，入参里就算多带一个远端
// 样子的 command 字段（工具根本不看），也不能凭它豁免。
var shellTools = map[string]bool{"Bash": true, "shell_open": true, "shell_send": true, "command": true, "script": true, "Monitor": true}

// selfCommandText 取第 3 条规则要看的命令文本，字段按工具名定：其余 shell 工具是 command（与
// captureScripts 同一口径）；shell_send 取的是它实际写进终端的那股字节流（text、回车、hex 解出的
// 字节、paste 拼起来，见 shellSendStream）——与解码值匹配面同源，规则在哪份文本上命中、锚点就看
// 哪份文本，整条命令放 hex 时也一样。第二个返回值为 false 表示这不是 shell 工具——没有命令文本，也
// 没有远端豁免。命令字段缺失或为空时退回整段原文（只在解析不出 JSON 时）。
func selfCommandText(toolName string, input []byte) (string, bool) {
	if !shellTools[toolName] {
		return "", false
	}
	if toolName == "shell_send" {
		var payload map[string]json.RawMessage
		if json.Unmarshal(input, &payload) == nil {
			return shellSendStream(input), true
		}
		return string(input), true
	}
	var payload map[string]json.RawMessage
	if json.Unmarshal(input, &payload) == nil {
		if raw, ok := payload["command"]; ok {
			var text string
			if json.Unmarshal(raw, &text) == nil && strings.TrimSpace(text) != "" {
				return text, true
			}
		}
	}
	return string(input), true
}

// segmentLocalAnchor 判定一段命令是否本机锚定。bash -c / sh -c 这类段递归拆一层再判
// （否则 `bash -c "psql -c 'drop database artex'"` 只看到段首 bash 就放过）。
//
// named 为 true 表示这一段命中的是点名 ARTEX 的分支（artex / artex_test / 5433 / artex/data）：此时解释器段首
// 也算本机——命令行里都写出了 ARTEX 的库名或数据目录，不可能是别的库。named 为 false（只命中泛化表名分支）
// 时解释器段首仍按远端处理，与改动前一致：`python sqli.py --query "DROP TABLE tasks"` 多是打目标的代码。
func segmentLocalAnchor(seg string, named bool) bool {
	seg = strings.TrimSpace(seg)
	if seg == "" {
		return false
	}
	if m := shDashC.FindStringSubmatch(seg); m != nil {
		return segmentLocalAnchor(unquoteSegment(m[1]), named)
	}
	head := segmentHeadCommand(seg)
	if head == "" {
		return false
	}
	if remoteExecVerbs[head] || isOtherClient(head) || (!named && interpreterHead(head)) {
		return false
	}
	for _, m := range hostFlag.FindAllStringSubmatch(seg, -1) {
		if !isLoopbackHost(m[1]) {
			return false
		}
	}
	for _, m := range connHost.FindAllStringSubmatch(seg, -1) {
		if !isLoopbackHost(m[1]) {
			return false
		}
	}
	for _, re := range []*regexp.Regexp{portFlag, connPort} {
		for _, m := range re.FindAllStringSubmatch(seg, -1) {
			if !localPortAllowed(m[1]) {
				return false
			}
		}
	}
	for _, m := range urlParts.FindAllStringSubmatchIndex(seg, -1) {
		whole := seg[m[0]:m[1]]
		if urlHasUserInfo(whole) {
			return false
		}
		if !isLoopbackHost(seg[m[2]:m[3]]) {
			return false
		}
		if m[4] >= 0 && !localPortAllowed(seg[m[4]:m[5]]) {
			return false
		}
	}
	return true
}

// segmentHeadCommand 取段首命令：剥 JSON 信封、首个空白分隔 token、去引号、basename、
// 小写、去 .exe。
func segmentHeadCommand(seg string) string {
	seg = strings.TrimSpace(seg)
	if loc := jsonPrefix.FindStringIndex(seg); loc != nil {
		seg = seg[loc[1]:]
	}
	fields := strings.Fields(seg)
	if len(fields) == 0 {
		return ""
	}
	head := strings.Trim(fields[0], `"'`)
	head = strings.ToLower(path.Base(head))
	return strings.TrimSuffix(head, ".exe")
}

// unquoteSegment 去掉首尾成对引号（拆 bash -c 的内层命令用）。
func unquoteSegment(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// isOtherClient 判断段首是不是「不是 ARTEX 自己的」客户端。
func isOtherClient(head string) bool {
	return otherClients[head]
}

// interpreterHead 判断段首是不是脚本解释器（python* 按前缀判）。
func interpreterHead(head string) bool {
	return interpreterHeads[head] || strings.HasPrefix(head, "python")
}

// localPortAllowed 是本机端口的白名单：5432（PostgreSQL 默认）与 5433（ARTEX 实例）。
func localPortAllowed(p string) bool { return p == "5432" || p == "5433" }

// isLoopbackHost 判定主机名是否回环：localhost / 127.0.0.0-8 / ::1 / [::1] / :: / 0.0.0.0 /
// localhost. / 数字形态（2130706433、0x7f000001、0177.0.0.1）。
// 与 taskprofile/remote.go 的 isLoopbackHost 同口径。
func isLoopbackHost(h string) bool {
	h = strings.Trim(strings.TrimSpace(h), "[]")
	h = strings.TrimSuffix(h, ".")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if h == "::" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	// 数字形态的地址（2130706433、0x7f000001、0177.0.0.1）net.ParseIP 认不出，
	// 但操作系统会解析成 127.0.0.1。按 fail-closed 判本机。
	if isNumericHost(h) {
		return true
	}
	return false
}

// isNumericHost 报告主机串是不是纯数字/十六进制形态（操作系统会解析成 IP）。
func isNumericHost(h string) bool {
	if h == "" {
		return false
	}
	if strings.HasPrefix(h, "0x") || strings.HasPrefix(h, "0X") {
		_, err := strconv.ParseUint(h[2:], 16, 32)
		return err == nil
	}
	for _, c := range h {
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return strings.Contains(h, ".") || len(h) > 0
}

// urlHasUserInfo 判断 URL 主体里是否带 user@host（带 user@ 一律不视为本机）。
func urlHasUserInfo(whole string) bool {
	idx := strings.Index(whole, "://")
	if idx < 0 {
		return false
	}
	rest := whole[idx+3:]
	if slash := strings.Index(rest, "/"); slash >= 0 {
		rest = rest[:slash]
	}
	return strings.Contains(rest, "@")
}
