package intercept

import (
	"bytes"
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"mvdan.cc/sh/v3/syntax"
)

// 范围候选提取：从一次工具调用的入参里提取「这次调用将要触达的目标」候选，
// 供 guard 的范围闸门判定在不在本任务已登记范围内。
//
// 与 extractAssetCandidates（assetextract.go）刻意分开：那个按公网黑名单口径
// 丢掉私网/`.local`/单段名（收窄是刻意的，给全局资产黑名单用），照搬的话红队
// 任务的工具调用提取不出任何候选。这里反过来要能把内网 IP、内网域名、单段
// 主机名与 CIDR 都收进来。
//
// 2026-11-29 安全复核（drift）修正了三个方向性错误，口径一句话：**提取的是「将要
// 触达的目标」，文件名、本地路径、URL 路径段、引用来源、邮箱字面量都不是目标**。
//
//  1. 不再对命令文本/自由文本跑「至少两段的域名」正则。原实现把 URL 路径段
//     （`/v1/app.min/probe`）与本地路径（`/tmp/notes.alpha`）收成主机，SRC 档
//     （out_of_scope_action=deny）于是拒绝目标就在范围内的正常调用，通用档刷假记录。
//     两段域名只从两处取：URL 的 host 部分，以及结构化字段里点名的目标键值。
//  2. 纯数据写回工具（record_fact / report_finding / add_intent …）整体不进闸门，
//     见 scopeExemptTools。它们的入参是证据/结论/提示，不是目标；原实现把证据里的
//     引用链接（nvd.nist.gov）与邮箱形态（`admin@corp.example`）当主机判。
//  3. 命令位置上的主机实参（`ssh db01`、`nmap -Pn web01`）按命令名逐一提取。设计
//     §10.8 点名 nmap/ssh 这类直连工具「只能从命令文本取地址」，原实现只认
//     user@host / --host= / -h / Host: 四种词法形态，最常见的 `ssh db01` 取不到，
//     闸门没有可判主机于是放行。

// ScopeAskRuleName 是范围闸门审批记录 Decision.RuleName 的唯一字面量来源。
// 任务 14 按名引用它（只对范围闸门的审批落条目），两边都不许再写字面量。
const ScopeAskRuleName = "[范围] 范围外目标"

// ScopeCandidates 是一次工具调用提取出的目标候选。
type ScopeCandidates struct {
	Hosts    []string // 域名 / 单段主机名
	IPs      []string // 裸 IPv4
	Networks []string // CIDR 形态（含非法网段，合法性交给 ScopeMatcher.CheckNetwork 判）
}

// scopeExemptTools 是「纯数据 / 声明 / 写回 / 读取类」工具集合（R4）：它们的入参
// 不是「将要打的目标」，不进范围闸门。
//
//   - web_search / deepseek_search：查询词判范围会把「查资料」变成 SRC 档的拒绝
//     （与 exec_surface.go:noDecodedValueTools 的口径一致）。
//   - add_task_scope / insert_assets / add_company_scope：入参是「把这些地址纳入
//     范围」的声明。若闸门先判，SRC 档（out_of_scope_action=deny）会拒绝登记范围
//     的工具本身，红队档（ask）会让每次扩范围先弹一次审批，agent 永远扩不了范围。
//   - 写回类（add_intent / record_fact / report_finding / record_intelligence /
//     add_hint / set_goals / set_constraints / prove_goal / goal_met / expand_digest /
//     kill_work / steer_work / conclude_no_high_impact 及漏洞复核定稿类）：入参是证据、结论、
//     提示与状态流转。
//     证据里必然带引用来源链接、邮箱、示例 IP，把这些当「将要触达的目标」判，SRC 档
//     会拒绝任务自己的写回，通用档每次写回都刷一条假「范围外目标」记录。
//   - 读取类（list_* / get_* / *_detail / graph_overview / search_* / traffic_* /
//     *_duplicates）：从本地库取数，不触达外部目标；入参是过滤条件。
//
// 键是内层工具名（preToolUse 解包后传进来的就是内层名）。这些工具不进范围闸门；
// 它们的**写入侧**范围判定归任务 13（写入时按范围动作落 pending/record）。
//
// 不在这里的工具（Bash/shell_*、WebFetch、MCP 自定义工具等）会真的发起对外动作，
// 照常判范围。
var scopeExemptTools = map[string]bool{
	// 查资料 / 声明
	"web_search": true, "deepseek_search": true,
	"add_task_scope": true, "insert_assets": true, "add_company_scope": true,
	// 写回：探索图
	"add_intent": true, "record_fact": true, "report_finding": true,
	"record_intelligence": true, "add_hint": true, "add_task_hint": true,
	"set_goals": true, "set_constraints": true, "prove_goal": true, "goal_met": true,
	"expand_digest": true, "kill_work": true, "steer_work": true,
	// 收束：reason 是结论文字，带着讨论过的域名 / IP，不是要打的目标。
	db.ConcludeToolName: true,
	// 写回：漏洞/案例流转
	"update_finding_report": true, "update_finding_case_report": true,
	"complete_finding_case_review": true, "merge_finding_records": true,
	"suggest_finding_merge": true, "bind_finding_traffic": true, "save_finding_packet": true,
	// 写回：漏洞复测（结论/证据）与任务编排（意图描述、状态流转）
	"record_finding_retest_result": true, "spawn_task": true, "pause_task": true,
	// 读取（本地库）
	"graph_overview": true, "node_detail": true, "get_task_node_detail": true,
	"get_task_graph": true, "list_findings": true, "list_task_findings": true,
	"list_facts": true, "list_goals": true, "list_assets": true, "list_companies": true,
	"list_untested_assets": true, "list_worker_traces": true, "list_task_worker_traces": true,
	"get_worker_output": true, "get_worker_trace": true, "get_task_worker_trace": true,
	"search_all_worker_traces": true, "get_credential": true,
	"search_finding_duplicates": true, "get_finding_record": true, "get_finding_case": true,
	"get_finding_traffic": true, "traffic_search": true, "traffic_get": true, "traffic_blob": true,
	"get_finding_retest_context": true, "search_task_worker_traces": true,
	"list_tasks": true, "list_llm_profiles": true,
}

var (
	// CIDR：四段数字 + /前缀。先把整串识别出来（并遮蔽掉），否则 10.0.0.0 会被
	// IPv4 规则同时当成一个 IP 候选。
	reScopeCIDR = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b`)
	// 裸 IPv4（每段 0-255 另行校验；这里只按形态粗筛）。末段之后允许继续接点分数字：
	// OID（1.3.6.1.2.1）、版本号这类更长的串要整体匹配，再由 validIPv4 判为不是 IP 而丢弃；
	// 只取四段的话，OID 的前四段会被当成一个地址。
	reScopeIPv4 = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3,}\b`)
	// URL：scheme://host[:port][/path]。
	reScopeURL = regexp.MustCompile(`(?i)\bhttps?://[^\s'"<>|;)\]]+`)
	// 明确的主机记号：--host=值 / -h 值 / Host: 值。只对**命令面**生效（见
	// scopeExtractCommandText），值还要过 scopeHostToken 的形状校验。
	reScopeHostEq   = regexp.MustCompile(`(?i)--?host=([^\s"';|&]+)`)
	reScopeHostFlag = regexp.MustCompile(`(?:^|\s)-h\s+([^\s"';|&]+)`)
	reScopeHostHdr  = regexp.MustCompile(`(?i)(?:^|[\s"'])host:\s*([^\s"';|&]+)`)
	// 单个主机 token 的形态：label(.label)*，字母数字开头结尾、中间可带 -。
	reScopeHostToken = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$`)
)

// scopeTargetKeys 是「值是目标地址」的结构化字段名：这些值整体按目标提取（带不带
// scheme 都收，单段主机名也收）。清单与实施计划 12.md:2668 一致。
//
// 另有「命名后缀」形态：tool 自己定义的入参常写成 target_url / remote_host /
// api_endpoint（MCP 工具的键名不受本仓控制）。后缀匹配按 `_` 分词后看末词，且要求
// 前缀里没有引用来源词（scopeReferenceKeyParts）——`evidence_url`、`source_url`、
// `reference_url` 是引用，不是目标，不能被后缀匹配重新捞回来。
var scopeTargetKeys = map[string]bool{
	"host": true, "hostname": true, "target": true, "ip": true, "addr": true,
	"address": true, "domain": true, "url": true, "uri": true, "endpoint": true,
	"server": true,
}

// scopeTargetKeyParts 是后缀形态的末词：target_url / remote_host / api_endpoint。
var scopeTargetKeyParts = map[string]bool{
	"url": true, "uri": true, "host": true, "hostname": true, "domain": true,
	"endpoint": true, "addr": true, "address": true, "ip": true, "server": true,
}

// scopeReferenceKeyParts 是「引用来源」词：出现在键名任一分词里就整体不当目标。
var scopeReferenceKeyParts = map[string]bool{
	"source": true, "sources": true, "evidence": true, "ref": true, "refs": true,
	"reference": true, "references": true, "doc": true, "docs": true, "link": true,
	"links": true, "href": true, "referer": true, "referrer": true, "citation": true,
	"cve": true, "cvss": true, "advisory": true, "writeup": true, "report": true,
	"blog": true, "article": true, "spec": true, "screenshot": true, "snippet": true,
}

// scopeTargetKey 判断一个字段名是不是「值是目标地址」的键。
func scopeTargetKey(key string) bool {
	if scopeTargetKeys[key] {
		return true
	}
	parts := strings.FieldsFunc(key, func(r rune) bool { return r == '_' || r == '-' || r == '.' })
	if len(parts) < 2 {
		return false
	}
	if !scopeTargetKeyParts[parts[len(parts)-1]] {
		return false
	}
	for _, p := range parts[:len(parts)-1] {
		if scopeReferenceKeyParts[p] {
			return false
		}
	}
	return true
}

// scopeCommandKeys 是「值是 shell 命令文本」的字段名。这些值按命令面提取：URL /
// 明确主机记号 / 已知网络工具的命令位实参。**数据面字段（text/code/input）刻意不在此**：
// browser_type 的 text、MCP 工具的自由正文都是数据，里面的点段词与邮箱不是目标。
// shell_send 的 text 是敲进交互式 shell 的命令，由 ScopeSubject 的
// scopeCommandSurface 改写成 command 字段后再进来（见该函数）。
var scopeCommandKeys = map[string]bool{
	"command": true, "cmd": true, "commandline": true, "script": true,
}

// scopeJSONPathKeys 是「值是文件路径/正文」的结构化字段名。这些值不参与目标提取：
// 路径不是要打的目标（Write 剥掉正文后只剩 file_path，见 stripFileContent）。
var scopeJSONPathKeys = map[string]bool{
	"file_path": true, "path": true, "filename": true, "file": true,
}

// scopeFileExtensions 是「最后一段看起来是文件扩展名」的集合。只用于**命令位实参**
// 与目标键值的主机形状判别（scopeHostToken）：`poc.py`、`common.txt`、`scan.html`
// 是本地文件名，不是主机。URL 的 host 部分不过这道筛子（那已经是明确的 host）。
//
// 为什么需要它：reScopeHostToken 的形态校验会接受两段字母串，`poc.py` / `run.sh`
// 于是被当成主机，SRC/红队档把「运行自己的脚本」判成范围外（设计 §10.8 点名要避免
// 的正是「把文件名误判成范围外目标」，artex-ymh R8：110 次范围告警全是文件名误判）。
//
// 已知取舍：.py/.sh/.md/.pl 既是常见扩展名也是真实 ccTLD。命令位实参形态下按扩展名
// 丢弃会漏掉「直接写在命令里、不带 scheme 的 foo.sh 类主机」；但这类目标在真实任务
// 里要么以 URL 出现（URL 分支不受影响），要么经 host 结构化字段传入，两处都还能提取。
// 反向的代价（把本地文件名当目标拒掉全部脚本执行）明显更大。
var scopeFileExtensions = map[string]bool{
	// 数据 / 配置 / 文本
	"yaml": true, "yml": true, "json": true, "jsonl": true, "toml": true, "ini": true,
	"cfg": true, "conf": true, "config": true, "txt": true, "md": true, "rst": true,
	"log": true, "csv": true, "tsv": true, "xml": true, "sql": true, "pem": true,
	"crt": true, "cer": true, "der": true, "key": true, "p12": true, "pfx": true,
	"jks": true, "keystore": true, "csr": true, "pub": true,
	// 标记 / 前端
	"html": true, "htm": true, "css": true, "scss": true, "sass": true, "less": true,
	"vue": true, "jsx": true, "tsx": true, "svelte": true, "map": true,
	// 编译产物 / 依赖
	"go": true, "mod": true, "sum": true, "lock": true, "pyc": true, "pyd": true,
	"whl": true, "egg": true, "o": true, "a": true, "class": true, "dylib": true,
	// 压缩 / 安装 / 镜像
	"zip": true, "tar": true, "gz": true, "tgz": true, "bz2": true, "tbz": true,
	"xz": true, "txz": true, "zst": true, "7z": true, "rar": true, "jar": true,
	"war": true, "ear": true, "deb": true, "rpm": true, "apk": true, "ipa": true,
	"dmg": true, "pkg": true, "msi": true, "iso": true, "img": true, "bin": true,
	"exe": true, "dll": true, "so": true, "dat": true,
	// 备份 / 临时
	"bak": true, "tmp": true, "swp": true, "old": true, "orig": true, "rej": true,
	// 文档 / 图片 / 音视频
	"pdf": true, "doc": true, "docx": true, "xls": true, "xlsx": true, "ppt": true,
	"pptx": true, "png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true,
	"ico": true, "webp": true, "bmp": true, "tiff": true, "mp3": true, "mp4": true,
	"avi": true, "mov": true, "wav": true, "flac": true, "woff": true, "woff2": true,
	"ttf": true, "otf": true, "eot": true,
	// git / 版本控制
	"git": true, "gitignore": true, "gitkeep": true, "patch": true, "diff": true,
}

// looksLikeLocalFilename 判断一个候选串的最后一段是不是已知文件扩展名。
func looksLikeLocalFilename(cand string) bool {
	i := strings.LastIndexByte(cand, '.')
	if i < 0 || i == len(cand)-1 {
		return false
	}
	ext := strings.ToLower(cand[i+1:])
	if scopeFileExtensions[ext] {
		return true
	}
	// 复用已有的脚本扩展名清单（.sh/.py/.js/.ts/.rb/.pl/.php/.ps1/.lua …），
	// 免得两处清单各写一份、以后漂移。
	return knownScriptExtension("f." + ext)
}

// scopeNonHostWords 是单段 token 里「看着像主机但不是」的常见词：URL scheme 名、
// 选项帮助词、布尔/枚举值。它们出现在命令位实参位置时不能变成主机（`curl -h
// https://x` 的 "https"、`--script vuln` 的 "vuln"）。
var scopeNonHostWords = map[string]bool{
	"http": true, "https": true, "ftp": true, "ftps": true, "sftp": true,
	"tcp": true, "udp": true, "file": true, "ldap": true, "ldaps": true,
	"help": true, "usage": true, "version": true, "vuln": true, "default": true,
	"all": true, "none": true, "true": true, "false": true, "localhost": true,
	"localdomain": true,
}

// ScopeSubject 求一次工具调用的「范围匹配面」。两层：
//
//  1. 写盘正文剥离：就是 stripFileContent —— 剥掉 Write/Edit/MultiEdit 的
//     content/old_string/new_string/edits。没有它，写 PoC 时正文里的内网 IP 会被
//     当成「要打的地址」，SRC 档直接拒绝写盘（设计 §10.8「非可执行文件的写盘正文
//     豁免」）。
//  2. 纯数据 / 声明 / 写回 / 读取类工具豁免（R4）：见 scopeExemptTools，返回 nil
//     （= 不提候选）。
//
// WebFetch 不豁免：它的 url 是真的要请求的目标，按主机判。
func ScopeSubject(toolName string, input []byte) []byte {
	if scopeExemptTools[toolName] {
		return nil
	}
	return scopeCommandSurface(toolName, stripFileContent(toolName, input))
}

// scopeCommandSurface 把「命令写在非 command 字段里」的工具入参改写成 command 字段，
// 让它们走命令面提取（scopeCommandKeys）：shell_send 的 text 是敲进交互式 shell 的
// 命令，`ssh db01` / `nmap 10.0.0.0/24` 这类载荷必须按命令判。其它工具原样返回。
//
// shell_send 的载荷不止 text：SDK 把 text、回车（submit）、keys、hex 解码、paste 拼成一股
// 字节流写进同一个终端（shellSendStream，与规则层 decodedMatchValues、路径层
// guard.commandText 同口径）。只取 text 等于给 hex / keys / paste 留三条等价写法——SRC 档
// （out_of_scope_action=deny）能被它们绕过。故这里按整股流拼出 command，并把 text/hex/paste
// 三个键删掉（否则它们会被当自由文本再走一遍）；keys 不是命令键，留着也不参与提取。
//
// 只做一次键名重写，不动原 input（guard 的审计与规则链仍用原始入参）。
func scopeCommandSurface(toolName string, input []byte) []byte {
	if toolName != "shell_send" || len(input) == 0 {
		return input
	}
	var m map[string]any
	if err := json.Unmarshal(input, &m); err != nil {
		return input
	}
	stream := shellSendStream(input)
	if strings.TrimSpace(stream) == "" {
		return input
	}
	out := make(map[string]any, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	out["command"] = stream
	delete(out, "text")
	delete(out, "hex")
	delete(out, "paste")
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return input
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}

// ExtractScopeCandidates 从**已剥离的匹配面**里提取范围目标候选。签名与语义是
// 任务 14 的契约：任务 14 按 ExtractScopeCandidates(ScopeSubject(...)) 调用。
func ExtractScopeCandidates(subject []byte) ScopeCandidates {
	c := ScopeCandidates{}
	if len(subject) == 0 {
		return c
	}
	text := string(subject)
	seenHost := map[string]bool{}
	seenIP := map[string]bool{}
	seenNet := map[string]bool{}

	addNet := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seenNet[s] {
			return
		}
		seenNet[s] = true
		c.Networks = append(c.Networks, s)
	}
	addHostOrIP := func(raw string) {
		host := normalizeExtractHost(raw)
		if host == "" || !scopeHostToken(host) {
			return
		}
		if ip := net.ParseIP(host); ip != nil {
			if ip.IsLoopback() {
				return
			}
			if seenIP[host] {
				return
			}
			seenIP[host] = true
			c.IPs = append(c.IPs, host)
			return
		}
		if isLocalhostName(host) {
			return
		}
		if seenHost[host] {
			return
		}
		seenHost[host] = true
		c.Hosts = append(c.Hosts, host)
	}
	addURLHosts := func(s string) {
		for _, m := range reScopeURL.FindAllString(s, -1) {
			if h, ok := hostFromToken(m); ok {
				addHostOrIP(h)
			}
		}
	}

	// 1) CIDR 优先识别并遮蔽：这样 10.0.0.0/24 的整体不会让 10.0.0.0 又进 IPs。
	//    提取器不做 net.ParseCIDR 过滤（合法性交 CheckNetwork，解析失败按范围外）。
	for _, m := range reScopeCIDR.FindAllString(text, -1) {
		addNet(m)
	}
	masked := reScopeCIDR.ReplaceAllStringFunc(text, func(s string) string {
		return strings.Repeat(" ", len(s))
	})

	// 2) 裸 IPv4（校验每段 0-255）。IP 字面量在任何字段里都是地址，不受字段分类限制。
	for _, m := range reScopeIPv4.FindAllString(masked, -1) {
		if validIPv4(m) {
			addHostOrIP(m)
		}
	}

	// 3) 按字段分类取主机：目标键值 / 命令面。自由文本（数据字段）不再跑域名正则。
	var obj any
	if err := json.Unmarshal(subject, &obj); err != nil {
		scopeExtractCommandText(masked, addURLHosts, addHostOrIP)
		return c
	}
	walkScopeFields(obj, "", addURLHosts, addHostOrIP)
	return c
}

// walkScopeFields 递归遍历 JSON 的**字符串值**，按字段名分类：
//   - 目标键（scopeTargetKeys / scopeTargetKey 的后缀形态）：值整体按目标提取；
//   - 命令键（scopeCommandKeys）：值按命令面提取（URL / 主机记号 / 命令位实参）；
//   - 路径键（scopeJSONPathKeys）：跳过；
//   - 其余字段（证据、摘要、描述、正文）：不提取——这些是数据，里面的点段词、
//     邮箱、引用链接都不是「将要触达的目标」。
//
// 注意：裸 IP / CIDR 已在 ExtractScopeCandidates 的全局正则里收过，与本函数无关。
func walkScopeFields(node any, key string, addURLHosts, addHostOrIP func(string)) {
	switch n := node.(type) {
	case map[string]any:
		for k, v := range n {
			walkScopeFields(v, strings.ToLower(k), addURLHosts, addHostOrIP)
		}
	case []any:
		for _, item := range n {
			walkScopeFields(item, key, addURLHosts, addHostOrIP)
		}
	case string:
		switch {
		case scopeJSONPathKeys[key]:
			return
		case scopeTargetKey(key):
			if h, ok := hostFromToken(n); ok {
				addHostOrIP(h)
			}
			// 目标字段里也可能写成多值（"a.com,b.com" 或 "a.com b.com"）。
			for _, part := range strings.FieldsFunc(n, func(r rune) bool {
				return r == ',' || r == ';' || r == '\n' || r == ' ' || r == '\t'
			}) {
				if h, ok := hostFromToken(part); ok {
					addHostOrIP(h)
				}
			}
		case scopeCommandKeys[key]:
			scopeExtractCommandText(n, addURLHosts, addHostOrIP)
		}
	}
}

// scopeExtractCommandText 从一段命令文本里取主机：URL 的 host、明确的主机记号
// （--host= / -h / Host:），以及已知网络工具命令位上的实参。
func scopeExtractCommandText(command string, addURLHosts, addHostOrIP func(string)) {
	if strings.TrimSpace(command) == "" {
		return
	}
	addURLHosts(command)
	for _, mm := range reScopeHostEq.FindAllStringSubmatch(command, -1) {
		if h, ok := hostFromToken(mm[1]); ok {
			addHostOrIP(h)
		}
	}
	for _, mm := range reScopeHostFlag.FindAllStringSubmatch(command, -1) {
		if h, ok := hostFromToken(mm[1]); ok {
			addHostOrIP(h)
		}
	}
	for _, mm := range reScopeHostHdr.FindAllStringSubmatch(command, -1) {
		if h, ok := hostFromToken(mm[1]); ok {
			addHostOrIP(h)
		}
	}
	for _, h := range scopeCommandPositionalHosts(command, 0) {
		addHostOrIP(h)
	}
}

// scopeHostToken 校验一个已归一的主机串形状：IPv4 字面量，或 hostname 形态的 label 串；
// 单段名不能是 URL scheme / 帮助词 / 纯数字，带点的不能以已知文件扩展名结尾。
//
// 只认 IPv4：实施计划 12.md:2667 的收面就是「IPv4 + CIDR + 域名 + 单段名」，IPv6 宿主
// 串（`::1`、`fe80::1`）没有对应的 CIDR 提取面（reScopeCIDR 只认四段点分），收进来
// 会出现「能判 Out、但无法登记对应网段」的半覆盖，SRC 档反而误拒。IPv6 目标留待后续
// 与 IPv6 CIDR 提取一并做（不在这里半做）。
func scopeHostToken(h string) bool {
	if h == "" {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.To4() != nil
	}
	if !reScopeHostToken.MatchString(h) {
		return false
	}
	if len(h) > 253 {
		return false
	}
	if !strings.Contains(h, ".") {
		// 单段名：不能是 scheme/帮助词，也不能是纯数字（`nc host 22` 里的端口）；
		// 必须以字母开头（`100K`、`10s` 这类带单位的大小/时长不是主机）。
		startsWithLetter := h[0] >= 'a' && h[0] <= 'z'
		if scopeNonHostWords[h] || len(h) < 2 || !containsLetter(h) || !startsWithLetter {
			return false
		}
		return true
	}
	if looksLikeLocalFilename(h) {
		return false
	}
	last := h[strings.LastIndexByte(h, '.')+1:]
	if scopeNonHostWords[last] {
		return false
	}
	return true
}

// hostFromToken 从一个实参/字段值里取出主机部分并校验形状：
// 去 scheme、去 user@、去 host:port、去 /path（含 //host/share、/v:host 形态）。
//
// 网段形态（10.0.0.0/24、0.0.0.0/0）**不在这里取**：网段只由 ExtractScopeCandidates 的
// 全局 CIDR 正则收进 Networks，否则同一个 token 会同时产出一条 IP（网段首地址）与一条
// 网段；闸门先判 Hosts/IPs，会把「一次点名 0.0.0.0/0」变成「点名 0.0.0.0」，
// 「本任务一直放行」于是落一条 /32 而不是被 /0 拒绝（server 侧
// TestAlwaysAllowUnboundedCIDRNotWritten 钉住的就是这条）。
func hostFromToken(raw string) (string, bool) {
	t := strings.TrimSpace(raw)
	t = strings.Trim(t, `"'`+"`"+`.,;:!?)]}>`)
	if t == "" {
		return "", false
	}
	if reScopeCIDR.MatchString(t) {
		return "", false
	}
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil {
			return "", false
		}
		h := u.Hostname()
		if h == "" || !scopeHostToken(strings.ToLower(h)) {
			return "", false
		}
		return strings.ToLower(h), true
	}
	// xfreerdp 的 /v:host 形态。
	if len(t) > 3 && t[0] == '/' && t[2] == ':' {
		t = t[3:]
	} else if strings.HasPrefix(t, "//") {
		t = t[2:]
	} else if strings.HasPrefix(t, "/") || strings.HasPrefix(t, "./") || strings.HasPrefix(t, "../") || strings.HasPrefix(t, "~") {
		return "", false
	}
	if i := strings.IndexByte(t, '@'); i >= 0 {
		t = t[i+1:]
	}
	if i := strings.IndexByte(t, '/'); i > 0 {
		t = t[:i]
	}
	if i := strings.IndexByte(t, ':'); i > 0 {
		t = t[:i]
	}
	if t == "" {
		return "", false
	}
	h := strings.ToLower(strings.TrimSuffix(t, "."))
	if !scopeHostToken(h) {
		return "", false
	}
	return h, true
}

// scopeToolStyle 是网络类命令取命令位主机的口径。
type scopeToolStyle int

const (
	// styleFirstHost：第一个非选项实参是主机，其后是远端命令/参数（ssh db01 uptime）。
	styleFirstHost scopeToolStyle = iota + 1
	// styleAllHosts：所有非选项实参都是主机（nmap/ping/curl 的地址列表）。
	styleAllHosts
	// styleNameThenStop：`@服务器` 单独算主机；第一个非 `@` 的非选项实参是要查的名字，
	// 其后是查询类型/类别，不再取（dig @8.8.8.8 example.com MX）。
	styleNameThenStop
	// styleFlagsOnly：位置参数不是主机，主机只来自选项（mysql/psql 的位置参数是库名，
	// redis-cli 的是子命令，ldapsearch 的是过滤式）。
	styleFlagsOnly
	// styleRemoteSpecs：只有带 user@ 或冒号的词才是远端地址（scp 的其余实参是本地文件）。
	styleRemoteSpecs
)

// scopeToolSpec 是一个网络类命令的取址规则。
type scopeToolSpec struct {
	style scopeToolStyle
	// flags 是「后一个 token 是它的值」的选项（长短名都写在这里，不带前导 -）。
	flags map[string]bool
}

func flagSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// scopeNetTools 是按命令自己的选项语义取目标主机的清单（设计 §10.8：直连类工具只能从命令
// 文本取地址，精确判定尽力而为），避免把选项值（`-p 2222`、`--script vuln`、`-oN out.html`）
// 当成主机。清单分两类。
// 第一类：「动词位置 + 主机是位置实参」的直连工具。
// 第二类：目标放在固定选项里的信息收集 / Web 工具（subfinder -d、httpx -target、wpscan --url
// 这类，2026-11-29 验收后补）。它们的位置参数不是目标（子命令、字典、输出文件），主机只取
// scopeToolHostFlags 里点名的选项。
//
// 已知限制（如实记，不装作覆盖全）：未列入的工具靠三种词法面兜住：URL（-u https://…）、
// 明确主机记号（--host= / -H Host: / -h），以及裸 IP/CIDR 的全局正则。自定义脚本
// （python3 exploit.py --target x）与 metasploit 的 set RHOSTS 不在覆盖范围内，与设计 §10.8
// 「直连类工具的精确判定：尽力而为」的定位一致。
var scopeNetTools = map[string]scopeToolSpec{
	"ssh":        {styleFirstHost, flagSet("b", "c", "D", "E", "e", "F", "I", "i", "J", "L", "l", "m", "O", "o", "p", "Q", "R", "S", "W", "w", "B")},
	"sftp":       {styleFirstHost, flagSet("B", "b", "c", "D", "F", "i", "J", "l", "o", "P", "R", "S", "s")},
	"scp":        {styleRemoteSpecs, flagSet("c", "F", "i", "J", "l", "o", "P", "S")},
	"telnet":     {styleFirstHost, flagSet("l", "e", "n", "S", "X", "L")},
	"nc":         {styleFirstHost, flagSet("w", "i", "p", "s", "q", "X", "x", "W", "T", "O", "I", "e", "c", "m")},
	"ncat":       {styleFirstHost, flagSet("w", "i", "p", "s", "q", "X", "x", "W", "T", "O", "I", "e", "c", "m")},
	"mysql":      {styleFlagsOnly, flagSet("h", "P", "u", "p", "D", "e", "S", "W", "A", "B", "C", "E", "F", "G", "i", "j", "L", "N", "o", "O", "q", "r", "s", "T", "U", "v", "V", "w")},
	"psql":       {styleFlagsOnly, flagSet("h", "p", "U", "d", "c", "f", "o", "v", "F", "P", "T", "R", "L", "W")},
	"sqlcmd":     {styleFlagsOnly, flagSet("S", "d", "U", "P", "Q", "i", "o", "f", "t", "l")},
	"redis-cli":  {styleFlagsOnly, flagSet("h", "p", "a", "n", "d", "u")},
	"smbclient":  {styleFirstHost, flagSet("U", "W", "p", "m", "D", "c", "A", "N", "I", "T", "b")},
	"ftp":        {styleFirstHost, flagSet("p", "P")},
	"snmpwalk":   {styleFirstHost, flagSet("v", "c", "r", "t", "n", "u", "l", "L", "e", "E", "m", "M", "O", "I")},
	"ldapsearch": {styleFlagsOnly, flagSet("H", "h", "b", "D", "w", "x", "y", "p", "o", "P", "E")},
	"nmap":       {styleAllHosts, flagSet("iL", "iR", "oN", "oX", "oS", "oG", "oA", "p", "P", "S", "D", "e", "g", "script", "script-args", "exclude", "excludefile", "dns-servers", "data", "data-string", "data-length", "source-port", "stats-every", "host-timeout", "scan-delay", "max-retries", "min-rate", "max-rate")},
	"ping":       {styleAllHosts, flagSet("c", "s", "i", "w", "W", "t", "I", "p", "Q", "M", "l", "S", "T")},
	"fping":      {styleAllHosts, flagSet("c", "p", "t", "i", "g", "S", "I", "Q", "T", "e", "f", "H")},
	"masscan":    {styleAllHosts, flagSet("p", "iL", "oX", "oB", "oG", "oJ", "rate", "wait", "adapter", "adapter-ip", "source-port", "exclude", "excludefile", "ttl")},
	"hping3":     {styleAllHosts, flagSet("c", "i", "p", "S", "d", "s", "w", "W", "f", "b", "e", "N", "E")},
	"dig":        {styleNameThenStop, flagSet("b", "c", "f", "k", "p", "q", "t", "x", "y")},
	"host":       {styleAllHosts, flagSet("a", "c", "t", "w", "W")},
	"whois":      {styleAllHosts, flagSet("h", "p")},
	"traceroute": {styleAllHosts, flagSet("f", "g", "i", "m", "p", "q", "s", "t", "w", "z")},
	"tracert":    {styleAllHosts, flagSet("f", "h", "j", "m", "p", "w")},
	"nslookup":   {styleAllHosts, flagSet("port", "type", "class", "timeout", "retry")},
	"curl":       {styleAllHosts, flagSet("H", "d", "X", "o", "u", "A", "e", "b", "c", "T", "F", "x", "m", "r", "w", "Y", "y", "z", "K", "E", "C", "data", "data-raw", "data-binary", "header", "user", "output", "user-agent", "referer", "cookie", "cookie-jar", "proxy", "max-time", "connect-timeout", "write-out", "form", "upload-file", "request", "range")},
	"wget":       {styleAllHosts, flagSet("O", "o", "P", "U", "e", "T", "t", "w", "a", "i", "B", "Q", "l", "A", "D", "I", "X", "output-document", "output-file", "directory-prefix", "user-agent", "header", "post-data", "post-file", "load-cookies", "save-cookies", "limit-rate", "tries", "timeout", "wait")},
	// 第二类：目标只来自 scopeToolHostFlags 点名的选项，位置参数一律不取。
	"subfinder":     {style: styleFlagsOnly},
	"amass":         {style: styleFlagsOnly},
	"httpx":         {style: styleFlagsOnly},
	"httpx-toolkit": {style: styleFlagsOnly},
	"naabu":         {style: styleFlagsOnly},
	"gobuster":      {style: styleFlagsOnly},
	"ffuf":          {style: styleFlagsOnly},
	"nuclei":        {style: styleFlagsOnly},
	"wfuzz":         {style: styleFlagsOnly},
	"wpscan":        {style: styleFlagsOnly},
	"sqlmap":        {style: styleFlagsOnly},
	"xfreerdp":      {style: styleFlagsOnly},
	"dnsx":          {style: styleFlagsOnly},
	"sublist3r":     {style: styleFlagsOnly},
	"theharvester":  {style: styleFlagsOnly},
	// whatweb 的目标全是位置实参；输入文件、输出文件、UA 这些选项的值不是目标。
	"whatweb": {styleAllHosts, flagSet("a", "aggression", "i", "input-file", "input-list", "o", "log-file", "log-brief", "log-verbose", "log-json", "log-magic", "log-xml", "log-sql", "log-object", "plugins", "use", "proxy", "U", "user-agent", "header", "custom-header", "cookie", "authentication", "c", "context", "g", "grep", "checker", "hue", "max-threads")},
	// hydra 的第一个非选项实参是目标主机，其后是服务名与模块参数。
	"hydra": {styleFirstHost, flagSet("l", "p", "L", "P", "C", "M", "o", "b", "t", "T", "c", "s", "m", "Z", "e")},
}

// scopeWrapperCommands 是「后面跟的才是真正的命令」的前缀命令。
var scopeWrapperCommands = map[string]bool{
	"sudo": true, "doas": true, "proxychains": true, "proxychains4": true,
	"exec": true, "command": true, "time": true, "nohup": true,
}

// scopeShellCommands 是「-c 后面是一段内联命令」的 shell。
var scopeShellCommands = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "dash": true, "ksh": true, "ash": true,
}

const scopeMaxNestedCommands = 4

// scopeCommandPositionalHosts 解析一段命令文本，按命令自己的取址规则取命令位主机。
// depth 限制内联/包装递归（bash -c "ssh x"、sudo ssh x），防止病态输入无限递归。
func scopeCommandPositionalHosts(command string, depth int) []string {
	if depth > scopeMaxNestedCommands {
		return nil
	}
	tree, err := syntax.NewParser().Parse(strings.NewReader(command), "scope")
	if err != nil {
		// 解析失败（引号不闭合等）：退回词法形态（已在 scopeExtractCommandText 里跑过），
		// 不猜命令位，宁可少提取。
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	syntax.Walk(tree, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok {
			return true
		}
		var tokens []string
		for _, w := range call.Args {
			if v, ok := staticWord(w); ok {
				tokens = append(tokens, v)
			} else {
				tokens = append(tokens, "")
			}
		}
		for _, h := range scopeHostsInCall(tokens, depth) {
			add(h)
		}
		return true
	})
	return out
}

// scopeHostsInCall 从一条已按字面量取出的 argv 里取主机。
func scopeHostsInCall(tokens []string, depth int) []string {
	if len(tokens) == 0 {
		return nil
	}
	var out []string
	i := 0
	for i < len(tokens) {
		name := commandBase(tokens[i])
		if name == "" {
			i++
			continue
		}
		// shell -c "内联命令"
		if scopeShellCommands[name] {
			for j := i + 1; j < len(tokens); j++ {
				t := tokens[j]
				if t == "-c" && j+1 < len(tokens) {
					if cmd := tokens[j+1]; cmd != "" {
						out = append(out, scopeCommandPositionalHosts(cmd, depth+1)...)
					}
					return out
				}
				if strings.HasPrefix(t, "-") {
					continue
				}
				break
			}
			return out
		}
		if spec, ok := scopeNetTools[name]; ok {
			out = append(out, scopeHostsFromArgs(tokens[i+1:], spec)...)
			out = append(out, scopeHostFlagHosts(tokens[i+1:], scopeToolHostFlags[name])...)
			return out
		}
		if !scopeWrapperCommands[name] {
			// 不认识的命令：命令位实参不是目标（echo db01 / grep web01 / cat /path）。
			return out
		}
		i++
		// 跳过包装命令自己的选项与选项值（sudo -u root ssh x）。
		for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
			key := strings.TrimLeft(tokens[i], "-")
			if !strings.Contains(key, "=") && scopeWrapperValueFlags[name][key] && i+1 < len(tokens) {
				i += 2
			} else {
				i++
			}
		}
	}
	return out
}

// scopeWrapperValueFlags 是包装命令里「后一个 token 是它的值」的选项。
var scopeWrapperValueFlags = map[string]map[string]bool{
	"sudo":         flagSet("u", "g", "p", "C", "h", "r", "t", "U", "T"),
	"doas":         flagSet("u", "C"),
	"time":         flagSet("o", "f"),
	"env":          flagSet("u", "C", "S"),
	"nohup":        {},
	"exec":         flagSet("a"),
	"command":      {},
	"proxychains":  flagSet("f"),
	"proxychains4": flagSet("f"),
}

// scopeToolHostFlags 是「值是主机、记号却不是 -h / --host=」的选项（不带前导 -）。
// 只收确实如此的：sqlcmd 的 -S 是服务器；信息收集 / Web 工具把目标放在 -d / -u / --url /
// --target / -host / /v: 里（同一个记号在别的命令里含义不同：curl 的 -d 是请求体，
// 所以按命令各记一份）。nmap / ssh 的 -S 是源地址 / 控制套接字，不在此列。
var scopeToolHostFlags = map[string]map[string]bool{
	"sqlcmd":        flagSet("S"),
	"subfinder":     flagSet("d"),
	"amass":         flagSet("d"),
	"httpx":         flagSet("target", "u"),
	"httpx-toolkit": flagSet("target", "u"),
	"naabu":         flagSet("host"),
	"gobuster":      flagSet("d", "u"),
	"ffuf":          flagSet("u"),
	"nuclei":        flagSet("target", "u"),
	"wfuzz":         flagSet("u"),
	"wpscan":        flagSet("url"),
	"sqlmap":        flagSet("u"),
	"xfreerdp":      flagSet("v"),
	"dnsx":          flagSet("d", "domain"),
	"sublist3r":     flagSet("d", "domain"),
	"theharvester":  flagSet("d", "domain"),
}

// scopeHostsFromArgs 按工具自己的选项语义取命令位主机。
func scopeHostsFromArgs(args []string, spec scopeToolSpec) []string {
	if spec.style == styleRemoteSpecs {
		return scopeRemoteSpecHosts(args, spec.flags)
	}
	// positional 只记来自位置参数的主机：`第一个位置参数不是主机就停` 的判断只看它，
	// 不受选项值里取到的主机影响。
	var out, positional []string
	for i := 0; i < len(args); i++ {
		t := args[i]
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "-") {
			if strings.Contains(t, "=") {
				continue // --opt=value 自带值
			}
			key := strings.TrimLeft(t, "-")
			if spec.flags[key] && i+1 < len(args) {
				i++ // 跳过它的值（-p 2222 / --script vuln / -oN out.html）
				// 选项值本身是带协议头的地址时（ldapsearch -H ldap://host），它就是目标。
				scopeAddURLHost(&out, args[i])
			}
			continue
		}
		if strings.HasPrefix(t, "+") {
			continue // dig 的 +short 之类
		}
		if spec.style == styleFlagsOnly {
			continue
		}
		if spec.style == styleNameThenStop && strings.HasPrefix(t, "@") {
			scopeAddHost(&out, t) // dig 的 @server
			continue
		}
		h, ok := hostFromToken(t)
		if !ok {
			if spec.style == styleFirstHost && len(positional) == 0 {
				// 第一个非选项实参不是主机形状：对「第一个实参是主机」的命令来说
				// 这已经是它的主机位（只是形状不可判），后面的是远端命令，不再取。
				return out
			}
			continue
		}
		positional = append(positional, h)
		out = append(out, h)
		if spec.style == styleFirstHost || spec.style == styleNameThenStop {
			return out
		}
	}
	return out
}

// scopeRemoteSpecHosts 取 scp 这类命令里的远端地址词：带 user@ 或冒号的才是，其余是本地文件。
func scopeRemoteSpecHosts(args []string, flags map[string]bool) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		t := args[i]
		if strings.HasPrefix(t, "-") {
			if !strings.Contains(t, "=") && flags[strings.TrimLeft(t, "-")] {
				i++ // 跳过选项值
			}
			continue
		}
		if strings.Contains(t, "@") || strings.Contains(t, ":") {
			scopeAddHost(&out, t)
		}
	}
	return out
}

// scopeHostFlagHosts 取「值是主机」的选项的值：`-S host`、`-S=host`，以及 xfreerdp 的
// `/v:host`。值可以是逗号分隔的列表（naabu -host a.com,b.com）；带路径、端口、user@ 时
// 取主机部分（sqlmap -u example.com/page?id=1）。
func scopeHostFlagHosts(args []string, hostFlags map[string]bool) []string {
	if len(hostFlags) == 0 {
		return nil
	}
	var out []string
	for i := 0; i < len(args); i++ {
		key, val, hasValue := scopeFlagKeyValue(args[i])
		if !hostFlags[key] {
			continue
		}
		if !hasValue {
			if i+1 >= len(args) {
				return out
			}
			i++
			val = args[i]
		}
		for _, part := range strings.Split(val, ",") {
			scopeAddHost(&out, part)
		}
	}
	return out
}

// scopeFlagKeyValue 把一个选项 token 拆成「不带前导 - 的选项名、值、是否自带值」。
// 不是选项 token 时选项名为空。`-S host` 与 `-S=host` 是同一个选项名；xfreerdp 的
// `/v:host` 也当成自带值的选项（`//host/share` 这种以 // 开头的是路径，不算）。
func scopeFlagKeyValue(t string) (key, val string, hasValue bool) {
	if strings.HasPrefix(t, "/") && !strings.HasPrefix(t, "//") {
		key, val, hasValue = strings.Cut(t[1:], ":")
		return key, val, hasValue
	}
	if !strings.HasPrefix(t, "-") {
		return "", "", false
	}
	key, val, hasValue = strings.Cut(strings.TrimLeft(t, "-"), "=")
	return key, val, hasValue
}

// scopeAddHost 把一个实参解析成主机并追加；解析不出主机形状就不追加。
func scopeAddHost(out *[]string, raw string) {
	if h, ok := hostFromToken(raw); ok {
		*out = append(*out, h)
	}
}

// scopeAddURLHost 同 scopeAddHost，但只处理带协议头的地址。
func scopeAddURLHost(out *[]string, raw string) {
	if strings.Contains(raw, "://") {
		scopeAddHost(out, raw)
	}
}

// containsLetter 报告串里是否有字母（单段主机名必须含字母；纯数字是端口/计数）。
func containsLetter(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

// commandBase 取命令名（去目录前缀），与 staticCommandName 的口径一致（Bash 里的
// /usr/bin/ssh 也算 ssh）。
func commandBase(t string) string {
	t = strings.TrimSpace(t)
	if t == "" {
		return ""
	}
	if i := strings.LastIndexAny(t, `/\`); i >= 0 {
		t = t[i+1:]
	}
	return strings.ToLower(strings.TrimSuffix(t, ".exe"))
}

// normalizeExtractHost 归一一个可能带 scheme/端口/尾点的候选主机串。
func normalizeExtractHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if strings.Contains(h, "://") {
		if u, err := url.Parse(h); err == nil {
			h = u.Hostname()
		}
	}
	h = stripHostPortLocal(h)
	h = strings.ToLower(h)
	h = strings.TrimSuffix(h, ".")
	return h
}

// validIPv4 校验四段 0-255。
func validIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}
