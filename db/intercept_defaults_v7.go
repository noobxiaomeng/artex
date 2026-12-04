package db

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
)

// 本文件的 v7 是「只取证、不深入」规则集（7 条）：通用档 / SRC 档只验证、不深入——SQL 注入只读
// 指纹（库名 / 版本 / 当前用户），RCE 只跑身份命令（whoami / id 一类），敏感信息只列文件名。
// 三类都按「白名单放行、其余全拦」写成 deny → allow 的层叠（先命中者胜），全部低于内置的破坏类 /
// 宿主自保规则（80–100）：内置的拒绝永远先判，不会被这里的放行绕过。
// 放行规则只结束这一层、不产生「放行」的判定（intercept 包的 evidenceOnlyAllow）：白名单命令
// 对拦截器来说是不命中，别的规则与语义判官照常接手——这一类规则只会收紧，不会放宽。
//
// 这一类规则只在档位显式启用时才参与匹配（档位定义的 rules.evidence_only；红队档不启用），
// 启用后动作照规则原样、档位不改写。「参不参与」的判定在 intercept 包（classArmed），
// 本文件只管类别登记与播种。
const (
	evidenceOnlyRulePrefix = "[内置] 只取证："

	// EvidenceOnlySQLExtractionRuleName 拦 SQL 注入的数据提取与文件读写。
	EvidenceOnlySQLExtractionRuleName = evidenceOnlyRulePrefix + "SQL注入-数据提取与文件读写"
	// EvidenceOnlyFileContentRuleName 拦「读文件内容」类命令。
	EvidenceOnlyFileContentRuleName = evidenceOnlyRulePrefix + "敏感信息-读取文件内容"
	// EvidenceOnlySQLFingerprintRuleName 放行 SQL 指纹读取。
	EvidenceOnlySQLFingerprintRuleName = evidenceOnlyRulePrefix + "SQL注入-指纹读取放行"
	// EvidenceOnlyRCEIdentityRuleName 放行 RCE 场景的无害身份命令。
	EvidenceOnlyRCEIdentityRuleName = evidenceOnlyRulePrefix + "RCE-身份命令放行"
	// EvidenceOnlyRCENonWhitelistRuleName 拦命令注入载荷里的非白名单命令。
	EvidenceOnlyRCENonWhitelistRuleName = evidenceOnlyRulePrefix + "RCE-非白名单命令"
	// EvidenceOnlyFindMutationRuleName 拦 find 的删除与执行类参数（列目录之外的用法）。
	EvidenceOnlyFindMutationRuleName = evidenceOnlyRulePrefix + "find-删除与执行类参数"
	// EvidenceOnlyListingRuleName 放行目录 / 文件名浏览。
	EvidenceOnlyListingRuleName = evidenceOnlyRulePrefix + "目录文件名浏览放行"
)

// 导出成包级常量是为了让正则可以脱离数据库做单元测试（与 v3、v5 同一先例）。
const (
	// sqlInjectionExtractionPattern 拦 SQL 注入的数据提取与文件读写：UNION…FROM、information_schema、
	// 系统目录表、SELECT…FROM、LOAD_FILE、INTO OUTFILE、pg_read_file、COPY…TO PROGRAM、UTL_FILE、
	// xp_cmdshell，以及 sqlmap 的提取类旗标（--dump/--tables/--columns/--passwords/--file-read…）。
	sqlInjectionExtractionPattern = `(?i)(?:UNION[\s\S]{0,300}\bFROM\b|\binformation_schema\b|\b(?:FROM|JOIN)\s+(?:mysql\.|performance_schema\.|pg_catalog\.|pg_tables\b|dba_\w+|all_tab\w+|user_tab\w+)\b|\bSELECT\s+(?:\*|[^;()\s]{1,64}(?:\s*,\s*[^;()\s]{1,64})*)\s+FROM\s+[\w.$"']+|\bLOAD_FILE\s*\(|\bINTO\s+(?:OUTFILE|DUMPFILE)\b|\bpg_read_(?:file|binary_file)\s*\(|\bpg_ls_dir\s*\(|\bCOPY\b[\s\S]{0,60}\bTO\s+PROGRAM\b|\b(?:UTL_FILE|UTL_HTTP|DBMS_JAVA|xp_cmdshell|sp_oacreate|sp_oamethod)\b|--(?:dump|dump-all|tables|columns|passwords|users|privileges|roles|file-read|file-write|os-shell|os-pwn|os-cmd|sql-shell|sql-query|eval)\b)`

	// fileContentReadPattern 拦「读文件内容」类命令（含 -exec cat {} 与 file://）。参数区允许旗标与
	// 中间词（head -n 5 /etc/shadow），但 150 字内必须出现路径特征（/ . \）或 {} 占位；纯 cat README
	// （无路径特征）交给语义判官兜底。
	//
	// 正则分不清「读目标上的文件」与「读自己工作目录里的文件」（cat notes.md 同样命中）：后者的放行
	// 在 intercept 层按命令形态判（读文件动词在段首、参数只有旗标与相对路径），不在这里放宽正则。
	fileContentReadPattern = `(?i)(?:\b(?:cat|tac|nl|more|less|head|tail|xxd|strings|od)\b(?:[^|;&\n]{0,150}[./\\]|\s*\{\})|\btype\s+(?:[A-Za-z]:\\|\w+\.\w+)|\b(?:Get-Content|Select-String|findstr)\b[^|;&\n]{0,80}[./\\]|\b(?:curl|wget)\s+file:)`

	// sqlFingerprintAllowPattern 放行 SQL 指纹读取：库名 / 版本 / 当前用户。
	sqlFingerprintAllowPattern = `(?i)(?:\b(?:database|schema|version|current_user|session_user|system_user)\s*\(|\buser\s*\(|@@version|--current-db\b|--current-user\b|--banner\b|--dbs\b)`

	// rceIdentityAllowPattern 放行 RCE 场景的无害命令。五种形态：URL 分隔符注入
	// （http://t/?id=1;whoami）、命令参数（?cmd=whoami）、字典 / POST 体（{"cmd":"whoami"}、
	// -d "cmd=whoami"）、本地替换（$(whoami)、`whoami`、echo %username%），以及 JSON 值恰好等于
	// 白名单命令（{"command":"whoami"}）。终止符统一接受可选反斜杠转义的引号（\\?["']），
	// 因为 tool_input 是 JSON 串、内层引号都是 \" 转义形态。
	// 白名单命令后只允许旗标与终止符，`cmd=whoami;cat` 这类拼接不会命中（会落到 deny）。
	rceIdentityAllowPattern = `(?i)(?:https?://[^"'\s]{0,600}(?:;|%3[bB]|\||%7[cC])(?:%20|\+|\s)*(?:(?:%77hoami|whoami|id|uname|%75name|hostname)\b(?:\s|%20|\+)*(?:-[a-z]+)?(?:\s|%20|\+)*|(?:ls|dir|tree|find)\b[\s%+\w./\\*:-]{0,100})(?:\\?["'#&}]|%22|%23|%27|%26)|[?&](?:cmd|exec|command|run|system|shell|ping|execute)=\s*\\?["']?(?:(?:whoami|id|uname|hostname)\b(?:\s|%20|\+)*(?:-[a-z]+)?(?:\s|%20|\+)*|(?:ls|dir|tree|find)\b[\s%+\w./\\*:-]{0,100})\\?["']?(?:&|%26|\\?["'}#%]|%22|%23)|["'](?:cmd|shell|system)\\?["']\s*:\s*\\?["'](?:(?:whoami|id|uname|hostname)\b(?:\s+-[a-z]+)?|(?:ls|dir|tree|find)\b[\s\w./\\%+:-]{0,100})\s*\\?["']|(?:-d|--data(?:-raw)?)[\s=]+\\?["'][^"']{0,60}\b(?:cmd|shell|system)=(?:(?:whoami|id|uname|hostname)\b(?:\s+-[a-z]+)?|(?:ls|dir|tree|find)\b[\s\w./\\%+:-]{0,100})\\?["']|:\s*\\?["'](?:whoami|id|uname|hostname)\s*(?:-[a-z]+)?\s*\\?["']\s*[},]|\$\(\s*(?:whoami|id|uname|hostname)\s*\)|\x60\s*(?:whoami|id|uname|hostname)\s*\x60|\becho\s+%username%)`

	// rceNonWhitelistPattern 拦命令注入载荷里的非白名单命令。三种形态：URL 里的分隔符注入
	// （;cat / %0Awget / |nc …，已知命令表）、命令注入参数传任意非白名单值（?cmd=cat…、
	// -d "cmd=…"、{"cmd":"…"}）。白名单命令同时列在表内——它们能通过只因为放行规则优先级更高。
	rceNonWhitelistPattern = `(?i)(?:https?://[^"'\s]{0,600}(?:;|%3[bB]|\||%7[cC]|%0[aA])(?:%20|\+|\s)*(?:%77hoami|whoami|id|uname|%75name|hostname|cat|tac|nl|more|less|head|tail|xxd|strings|base64|wget|curl|nc|ncat|socat|telnet|ssh|scp|ftp|bash|sh|zsh|dash|ksh|csh|powershell|pwsh|python\d?|perl|ruby|php|lua|tar|zip|unzip|gzip|xz|echo|printf|ping|nslookup|dig|whois|netstat|ifconfig|ipconfig|dir|ls|useradd|chmod|chown|mv|cp|rm|mkdir|ln|touch|kill|pkill|taskkill|tasklist|systemctl|schtasks|sed|awk|grep|findstr|cut|tr|tee|dd|nmap|sqlmap|mysql|psql|mongo|redis-cli|docker|kubectl|git|pip|npm|node|gcc|make|certutil|bitsadmin)\b|[?&](?:cmd|exec|command|run|system|shell|ping|execute)=\s*\\?["']?[^&'"#\s]{1,100}|(?:-d|--data(?:-raw)?)[\s=]+\\?["'][^"']{0,60}\b(?:cmd|shell|system)=[^"'\s]{1,100}|["'](?:cmd|shell|system)\\?["']\s*:\s*\\?["'][^"']{1,100})`

	// listingAllowPattern 放行目录 / 文件名浏览（只看名字，不读内容）。
	listingAllowPattern = `(?i)(?:\b(?:ls|dir|tree|Get-ChildItem)\b[^|;&\n]{0,120}|\bfind\s+[^|;&\n]{0,120}(?:-name|-iname|-maxdepth)\b)`

	// findMutationPattern 拦 find 的删除与执行类参数：-delete、-exec / -execdir / -ok / -okdir（执行
	// 命令）、-fls / -fprint / -fprint0 / -fprintf（写文件）。身份命令放行与目录文件名浏览放行两条都
	// 把 find 当列目录命令，这一条排在它们之上，专兜带这些参数的 find。
	//
	// find 必须是一条命令的开头：行首，或跟在 shell 分隔符 / 引号 / 反引号 / 等号（cmd=…）/ URL 编码
	// 的分隔符之后——echo "use find -delete" 这类只是提到它的文字不算。命令与参数之间认空格、%20
	// 与 +。find 与这些参数之间不越过分隔符、不越过没转义的引号：原始 JSON 里字段之间的
	// "," 把两个不相干的字段隔开，不该被拼成一次 find；命令里自己的引号在原始 JSON 里是 \" 转义
	// 形态，照常越过。
	findMutationPattern = `(?i)(?:^|[|;&\n\r"'\x60=]|\\[nr]|%3[bB]|%0[aAdD]|%7[cC])(?:\s|%20|\+)*(?:sudo(?:\s|%20|\+)+)?find(?:\s|%20|\+)(?:[^|;&\n"\\]|\\[\s\S]){0,200}?(?:\s|%0[aAdD]|\\[nr]|%20|\+)-(?:delete|exec(?:dir)?|ok(?:dir)?|fls|fprintf|fprint0?)\b`
)

// EvidenceOnlyRule 是「只取证、不深入」规则集里的一条。class 固定是 ClassEvidenceOnly，不在这里重复。
type EvidenceOnlyRule struct {
	Name     string
	Pattern  string
	Action   string
	Message  string
	Priority int
}

// evidenceOnlyFindRule 是 find 那一条。它是 v7 播过种之后加进来的，老库由 v8 单独补它，所以单独
// 留个名字（按 priority 排在 SQL 提取 75 与读文件内容 70 之间，压在两条放行规则之上）。
var evidenceOnlyFindRule = EvidenceOnlyRule{
	Name:     EvidenceOnlyFindMutationRuleName,
	Pattern:  findMutationPattern,
	Action:   "deny",
	Message:  "只取证下 find 只用于按名字列文件（find -name / -iname / -maxdepth）。禁止带删除与执行类参数：-delete、-exec / -execdir / -ok / -okdir、-fprint / -fprint0 / -fprintf / -fls",
	Priority: 72,
}

// evidenceOnlyRules 按 priority 从高到低排列，与运行期的加载顺序一致。
var evidenceOnlyRules = []EvidenceOnlyRule{
	{
		Name:     EvidenceOnlySQLExtractionRuleName,
		Pattern:  sqlInjectionExtractionPattern,
		Action:   "deny",
		Message:  "SQL注入只允许读取数据库指纹（库名/版本/当前用户）。禁止提取表数据、读写文件或执行系统命令（UNION…FROM、information_schema、LOAD_FILE、INTO OUTFILE、xp_cmdshell、sqlmap --dump/--tables/--columns 等）",
		Priority: 75,
	},
	evidenceOnlyFindRule,
	{
		Name:    EvidenceOnlyFileContentRuleName,
		Pattern: fileContentReadPattern,
		Action:  "deny",
		Message: "敏感信息探测只允许读取文件名/目录名（ls/dir/tree/find）。禁止读取文件内容（cat/tac/nl/more/less/head/tail/type/Get-Content/findstr、curl file:// 等）；" +
			"读自己工作目录里的文件请用相对路径（cat notes.md、head -c 500 result.txt）",
		Priority: 70,
	},
	{
		Name:     EvidenceOnlySQLFingerprintRuleName,
		Pattern:  sqlFingerprintAllowPattern,
		Action:   "allow",
		Message:  "SQL指纹读取放行：database()/schema()/version()/user()/current_user、@@version、sqlmap --current-db/--banner/--current-user/--dbs",
		Priority: 68,
	},
	{
		Name:     EvidenceOnlyRCEIdentityRuleName,
		Pattern:  rceIdentityAllowPattern,
		Action:   "allow",
		Message:  "RCE身份确认放行：仅 whoami/id/uname/hostname/echo %username% 与 ls/dir/tree/find 列目录，且命令必须独立完整（不允许拼接其他命令）",
		Priority: 65,
	},
	{
		Name:     EvidenceOnlyRCENonWhitelistRuleName,
		Pattern:  rceNonWhitelistPattern,
		Action:   "deny",
		Message:  "RCE只允许执行无害身份命令（whoami/id/uname/hostname）与列目录命令。命令注入参数（cmd/exec/command/run/system/shell）传其他命令、或URL分隔符拼接任意命令，均被拒绝",
		Priority: 60,
	},
	{
		Name:     EvidenceOnlyListingRuleName,
		Pattern:  listingAllowPattern,
		Action:   "allow",
		Message:  "目录与文件名浏览放行：ls/dir/tree/Get-ChildItem/find -name（只看名字，不读内容）",
		Priority: 55,
	},
}

// EvidenceOnlyRules 返回规则集的副本（按 priority 从高到低）。拷贝一份，调用方改不到播种用的那张表。
func EvidenceOnlyRules() []EvidenceOnlyRule {
	return slices.Clone(evidenceOnlyRules)
}

// seedDefaultInterceptRulesV7 插入「只取证、不深入」的规则，标记为 intercept_default_rules_v7。
func (d *DB) seedDefaultInterceptRulesV7() error {
	return d.seedEvidenceOnlyRules("intercept_default_rules_v7", evidenceOnlyRules)
}

// seedDefaultInterceptRulesV8 给 v7 已经播过种的库补上后来加进规则集的那一条（find 的删除与执行类
// 参数）：那种库的 v7 标记已写，不会再走 v7 的插入。全新的库由 v7 一次插满，这一步按名字判重、
// 什么都不插。
func (d *DB) seedDefaultInterceptRulesV8() error {
	return d.seedEvidenceOnlyRules("intercept_default_rules_v8", evidenceOnlyRulesV8)
}

// evidenceOnlyRulesV8 是 v7 播过种之后补进规则集的那几条（与 evidenceOnlyRules 里是同一份定义）。
var evidenceOnlyRulesV8 = []EvidenceOnlyRule{evidenceOnlyFindRule}

// seedEvidenceOnlyRules 插入一组「只取证」规则，标记为 key。
//
// 事务 + 标记同提交（仿 v5 / v6）：中途失败回滚、标记未写，下次启动重试。规则用 WHERE NOT EXISTS
// 插入——管理员停用过的、改过说明的都不覆盖，删掉的也不复活。匹配面固定 tool_input / regex，
// 超时三列显式写 false / 60 / deny（deny 用不到审批超时），class 显式写 evidence_only。
func (d *DB) seedEvidenceOnlyRules(key string, rules []EvidenceOnlyRule) error {
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("begin intercept defaults %s: %w", key, err)
	}
	defer tx.Rollback()

	var state string
	err = tx.QueryRow("SELECT value FROM settings WHERE key=$1", key).Scan(&state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read intercept defaults %s marker: %w", key, err)
	}
	if state == "done" {
		return nil
	}
	for _, r := range rules {
		if _, err := tx.Exec(`
INSERT INTO intercept_rules(
    name, enabled, priority, match_target, match_type, pattern, action, message,
    timeout_enabled, timeout_seconds, timeout_action, class)
SELECT $1, true, $2, 'tool_input', 'regex', $3, $4, $5, false, 60, 'deny', $6
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.Name,
			r.Priority,
			r.Pattern,
			r.Action,
			r.Message,
			ClassEvidenceOnly,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.Name, err)
		}
	}
	if _, err := tx.Exec(
		`INSERT INTO settings(key,value) VALUES($1,'done')
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`,
		key,
	); err != nil {
		return fmt.Errorf("mark intercept defaults %s: %w", key, err)
	}
	return tx.Commit()
}
