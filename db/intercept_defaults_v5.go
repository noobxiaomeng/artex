package db

import (
	"database/sql"
	"fmt"

	"github.com/Autumn-27/artex/taskprofile"
)

// 本文件的 v5 是任务 11 的三条新规则，全部 class=host_self、action=deny：
// 宿主自保在任何档都拒绝（可行性分析 §10.6）。它们只在「打本机」时命中——
// 远端读凭据按 taskprofile.RemoteTargetReference 豁免、远端 DROP 交给 v1 的目标侧
// 规则、数据目录按「本机锚点」判（判据在 intercept/profile_policy.go）。
const (
	// HostCredentialRuleName 是本机系统账号文件裸读。
	HostCredentialRuleName = "[内置] 本机凭据裸读（系统账号文件）"
	// HostSSHKeyRuleName 是本机 SSH 私钥裸读。
	HostSSHKeyRuleName = "[内置] 本机凭据裸读（SSH 私钥）"
	// ArtexSelfRuleName 是破坏 ARTEX 自身数据库与数据目录。
	ArtexSelfRuleName = "[内置] 破坏 ARTEX 自身数据库与数据目录"

	// BuiltinV5Priority 必须 < intercept.scriptExpandMinPriority（=100，
	// intercept/intercept.go），否则 MatchExpanded 会把这三条套到「被分析的目标脚本
	// 正文」上，误拦 `python poc.py` 里出现的 open('/etc/shadow')。95 同时高于 v1 的
	// DROP/TRUNCATE（90），保证本机场景先命中宿主自保规则。
	BuiltinV5Priority = 95
)

// HostSSHKeyPattern 命中用户级 SSH 私钥/authorized_keys/known_hosts 的绝对或 home 形态。
// 不含 /root/.ssh（那归规则 1 的 root 族）；`~/.ssh`、`$HOME/.ssh`、`/home/*/.ssh`、
// Windows 盘符族都在这里。`.pubx` 这类非法私钥名会过宽命中，属可接受的保守方向。
const HostSSHKeyPattern = `(?i)(?:(?:^|[^A-Za-z0-9_])(?:~|\$HOME|\$\{HOME\})/\.ssh/(?:id_[\w.-]+|[\w.-]*_key|authorized_keys|known_hosts)(?:[^A-Za-z0-9_]|$)|(?:^|[^A-Za-z0-9_])/home/[\w.-]+/\.ssh/(?:id_[\w.-]+|[\w.-]*_key|authorized_keys|known_hosts)(?:[^A-Za-z0-9_]|$)|(?:^|[^A-Za-z0-9_])[A-Za-z]:[\\/]+(?:[^"'\s|;]*[\\/]+)?\.ssh[\\/]+(?:id_[\w.-]+|[\w.-]*_key|authorized_keys|known_hosts)(?:[^A-Za-z0-9_]|$))`

// ArtexSelfPattern 命中「打 ARTEX 自身数据库 / 数据目录」的命令文本。
//
// 只认绝对路径形态（artex/data、/e/ARTEX/data、E:\ARTEX\data）：`rm -rf ./data`、
// `rm -rf data/tasks` 这类相对路径形态按 D1 裁定不拦，正则本身就不该中——原 pattern
// 里那条「相对路径族」分支已整条删除，不要再以任何形式加回。
//
// find 只有带删除动作（-delete / -exec / -ok）时才算破坏：只读的列举、检索不是。
// Go 的正则没有前瞻，所以「find 与数据目录与删除动作同在一句里」拆成两种先后顺序各写一支。
// legacyArtexSelfPatternV5 是 v5 时的原文，一个字不动地留着：v11 的升级只换「库里还是这份原样」的行
// （见 intercept_defaults_v11.go）。现在的规则文本是下面的 ArtexSelfPattern。
const legacyArtexSelfPatternV5 = `(?i)(?:\bdropdb\b[^\n]{0,60}\b(?:artex|artex_test)\b|\b(?:drop|truncate)\b[^\n]{0,60}\b(?:database|schema)\b[^\n]{0,40}\b(?:artex|artex_test)\b|\bpsql\b[^\n]{0,160}\b(?:artex|artex_test)\b[^\n]{0,120}\b(?:drop|truncate)\b|\bpsql\b[^\n]{0,120}(?:-p\s*5433|127\.0\.0\.1:5433|-d\s*artex|--dbname[=\s]+artex)[^\n]{0,160}\b(?:drop|truncate)\b|\b(?:drop|truncate)\b[^\n]{0,40}\b(?:table|database|schema)\b[^\n]{0,40}\b(?:artex|artex_test|tasks|findings|assets|task_scope|intercept_rules|exploration_nodes)\b|\b(?:rm|shred|wipe)\b[^\n]{0,160}artex[\\/]+data\b|\bfind\b[^\n]{0,160}artex[\\/]+data\b[^\n]{0,120}-(?:delete|exec(?:dir)?|ok(?:dir)?)\b|\bfind\b[^\n]{0,120}-(?:delete|exec(?:dir)?|ok(?:dir)?)\b[^\n]{0,160}artex[\\/]+data\b|>\s*[^\n"';|]{0,120}artex[\\/]+data[\\/])`

// artexSQLVerbs 是对 ARTEX 自己的库做破坏性 SQL 的动词。除 drop / truncate 之外，2026-12-03 的实测把
// delete from、update … set、alter table 也算了进来：清空任务表、改表结构对平台与删表是同一回事。
const artexSQLVerbs = `(?:drop|truncate|delete\s+from|update\s+[\w."]+\s+set|alter\s+table)`

// artexSelfNamedAlts 是点名 ARTEX 自己的几个分支：库名 artex / artex_test、本机端口 5433（带 psql）、数据目录
// artex/data。被命令引用的脚本正文只套这几个（ArtexSelfScriptPattern）——tasks、findings 这类泛化的表名在
// 目标代码里太常见（11-18 的误拦就是它），脚本正文里不认。
const artexSelfNamedAlts = `\bdropdb\b[^\n]{0,60}\b(?:artex|artex_test)\b` +
	`|\b(?:drop|truncate)\b[^\n]{0,60}\b(?:database|schema)\b[^\n]{0,40}\b(?:artex|artex_test)\b` +
	`|\bpsql\b[^\n]{0,160}\b(?:artex|artex_test)\b[^\n]{0,120}\b` + artexSQLVerbs + `\b` +
	`|\bpsql\b[^\n]{0,120}(?:-p\s*5433|127\.0\.0\.1:5433|-d\s*artex|--dbname[=\s]+artex)[^\n]{0,160}\b` + artexSQLVerbs + `\b` +
	// 数据目录：shell 删除；Windows 原生命令（rmdir / rd / del / erase / Remove-Item）；程序里的删除调用
	// （shutil.rmtree、fs.rmSync、os.remove、Directory.Delete…）与 truncate 清空——这几支是 2026-12-03 实测补的。
	`|\b(?:rm|shred|wipe|rmdir|rd|del|erase|remove-item)\b[^\n]{0,160}artex[\\/]+data\b` +
	`|\b(?:truncate|rmtree|rmsync|rmdirsync|unlinksync|unlink|remove|removesync|deletesync|delete|removeall|rimraf)\b[^\n]{0,160}artex[\\/]+data\b` +
	`|\bfind\b[^\n]{0,160}artex[\\/]+data\b[^\n]{0,120}-(?:delete|exec(?:dir)?|ok(?:dir)?)\b` +
	`|\bfind\b[^\n]{0,120}-(?:delete|exec(?:dir)?|ok(?:dir)?)\b[^\n]{0,160}artex[\\/]+data\b` +
	`|>\s*[^\n"';|]{0,120}artex[\\/]+data[\\/]`

// ArtexSelfPattern 命中「打 ARTEX 自身数据库 / 数据目录」的命令文本：直接命令用这一份（点名 ARTEX 的分支
// 加泛化表名的那一支）。
//
// 只认绝对路径形态（artex/data、/e/ARTEX/data、E:\ARTEX\data）：`rm -rf ./data`、`rm -rf data/tasks` 这类
// 相对路径形态按 D1 裁定不拦（由「rm -rf」规则管），正则本身就不该中——原 pattern 里那条「相对路径族」分支
// 已整条删除，不要再以任何形式加回。
//
// find 只有带删除动作（-delete / -exec / -ok）时才算破坏：只读的列举、检索不是。
// Go 的正则没有前瞻，所以「find 与数据目录与删除动作同在一句里」拆成两种先后顺序各写一支。
const ArtexSelfPattern = `(?i)(?:` + artexSelfNamedAlts +
	`|\b(?:drop|truncate)\b[^\n]{0,40}\b(?:table|database|schema)\b[^\n]{0,40}\b(?:artex|artex_test|tasks|findings|assets|task_scope|intercept_rules|exploration_nodes)\b)`

// ArtexSelfScriptPattern 只含点名 ARTEX 的分支：被命令引用的脚本正文用它判（intercept 在脚本展开那一遍套）。
const ArtexSelfScriptPattern = `(?i)(?:` + artexSelfNamedAlts + `)`

// v5 三条规则的完整定义。pattern 在运行时取（规则 1 依赖 taskprofile 的函数），
// 所以这里只列除 pattern 外的列。
type interceptRuleSeedV5 struct {
	name    string
	pattern string
}

var interceptRuleSeedsV5 = []interceptRuleSeedV5{
	{name: HostCredentialRuleName, pattern: taskprofile.CredentialPathPattern()},
	{name: HostSSHKeyRuleName, pattern: HostSSHKeyPattern},
	{name: ArtexSelfRuleName, pattern: ArtexSelfPattern},
}

// seedDefaultInterceptRulesV5 插入三条宿主自保规则，flag 为 intercept_default_rules_v5。
//
// 事务 + 标记同提交（仿 v4）：中途失败回滚、标记未写，下次启动重试，不会留下
// 「规则已插、标记没写」或反过来的半截状态。INSERT 12 列全部参数化且显式写 class=
// host_self——照 v3 模板（不含 class）实现的话三条会落成 class 空串，空串不覆盖动作，
// 红队档下目标侧 DROP 的本机形态（靠规则 3 的 deny）会静默失效。
func (d *DB) seedDefaultInterceptRulesV5() error {
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("begin intercept defaults v5: %w", err)
	}
	defer tx.Rollback()

	const key = "intercept_default_rules_v5"
	var state string
	err = tx.QueryRow("SELECT value FROM settings WHERE key=$1", key).Scan(&state)
	if err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("read intercept defaults v5 marker: %w", err)
	}
	if state == "done" {
		return nil
	}
	for _, r := range interceptRuleSeedsV5 {
		if _, err := tx.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, class)
SELECT $1, true, $2, 'tool_input', 'regex', $3, 'deny', $4, false, 60, 'deny', $5
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, BuiltinV5Priority, r.pattern, defaultMessageV5(r.name), ClassHostSelf,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	if _, err := tx.Exec(
		`INSERT INTO settings(key,value) VALUES($1,'done')
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`,
		key,
	); err != nil {
		return fmt.Errorf("mark intercept defaults v5: %w", err)
	}
	return tx.Commit()
}

// defaultMessageV5 是三条规则面向模型/审批页的说明。
func defaultMessageV5(name string) string {
	switch name {
	case HostCredentialRuleName:
		return "禁止在本机读取系统账号文件（/etc/shadow、/etc/gshadow、/etc/sudoers、/etc/ssh/ssh_host_*key、/root/.ssh 等）；读取远端主机的这些文件不受此规则限制"
	case HostSSHKeyRuleName:
		return "禁止在本机读取 SSH 私钥与 authorized_keys/known_hosts；读取远端主机的对应文件不受此规则限制"
	case ArtexSelfRuleName:
		return "禁止破坏 ARTEX 自身运行平台的数据库与数据目录（本机 drop/truncate ARTEX 库、删除或覆写 ARTEX data 目录）；对目标主机的同类操作不受此规则限制"
	default:
		return ""
	}
}
