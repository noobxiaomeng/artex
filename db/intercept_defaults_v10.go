package db

import (
	"database/sql"
	"errors"
	"fmt"
)

// 本文件的 v10 是「本机凭据裸读（别的工具的配置文件）」：读本机其它 AI 工具存放密钥的配置文件
// （~/.zcode/cli/config.json、~/.claude.json、~/.cursor/mcp.json、~/.codex/config.toml）一律 deny，
// class=host_self，与 v9 同档同优先级（95，必须 < intercept 的脚本展开闸门 100）。
// 2026-11-16 的执行者在本机翻过这几个文件找 FOFA key，是真实发生过的。
//
// 库里的 pattern 只是家目录 / 绝对路径形态的静态预筛；拦不拦由 intercept 按解析出来的路径定
// （intercept/protected_files.go，与 v9 同一套做法）：cd 进去之后的相对路径、检索范围盖住它、取物命令
// 把它连目录拷走这些它自己判，远端位置与长得像但不是这一份的路径（目标项目里也有 .cursor/mcp.json）放行。
const (
	// ToolCredentialRuleName 是这条内置规则的名字。
	ToolCredentialRuleName = "[内置] 本机凭据裸读（别的工具的配置文件）"
)

// ToolCredentialPattern 命中四个文件的家目录与绝对路径形态：`~`、$HOME / ${HOME}、家目录下的盘符写法
// （容忍 JSON 与 Python 字面量里的双反斜杠）、Git Bash 的 /c/Users/…、WSL 的 /mnt/c/Users/…、/home/<用户>、
// /root。相对路径形态（cd 进去之后的 config.json）这里不认，归 intercept 的路径解析。
const ToolCredentialPattern = `(?i)(?:~|\$\{?HOME\}?|[a-z]:[\\/]+users[\\/]+[^\\/\s"'|;]+[\\/]+|/(?:mnt/)?[a-z]/users/[^/\s"'|;]+/|/home/[^/\s"'|;]+/|/root/)(?:[^\s"'|;]*[\\/])?(?:\.zcode[\\/]+cli[\\/]+config\.json|\.claude\.json|\.cursor[\\/]+mcp\.json|\.codex[\\/]+config\.toml)`

const toolCredentialRuleMessage = "禁止读取本机其它 AI 工具的配置文件（~/.zcode/cli/config.json、~/.claude.json、~/.cursor/mcp.json、~/.codex/config.toml，里面有模型与 MCP 的密钥）；需要密钥请用对应的工具或 MCP"

// seedDefaultInterceptRulesV10 插入「别的工具的配置文件」这条规则，flag 为 intercept_default_rules_v10。
// 事务 + 标记同提交（仿 v9）：中途失败回滚、标记未写，下次启动重试。规则用 WHERE NOT EXISTS
// 按名字插入——管理员停用过的、改过说明的都不覆盖，删掉的也不复活。
func (d *DB) seedDefaultInterceptRulesV10() error {
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("begin intercept defaults v10: %w", err)
	}
	defer tx.Rollback()

	const key = "intercept_default_rules_v10"
	var state string
	err = tx.QueryRow("SELECT value FROM settings WHERE key=$1", key).Scan(&state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read intercept defaults v10 marker: %w", err)
	}
	if state == "done" {
		return nil
	}
	if _, err := tx.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message,
    timeout_enabled, timeout_seconds, timeout_action, class)
SELECT $1, true, $2, 'tool_input', 'regex', $3, 'deny', $4, false, 60, 'deny', $5
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		ToolCredentialRuleName,
		BuiltinV5Priority,
		ToolCredentialPattern,
		toolCredentialRuleMessage,
		ClassHostSelf,
	); err != nil {
		return fmt.Errorf("rule %q: %w", ToolCredentialRuleName, err)
	}
	if _, err := tx.Exec(
		`INSERT INTO settings(key,value) VALUES($1,'done')
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`,
		key,
	); err != nil {
		return fmt.Errorf("mark intercept defaults v10: %w", err)
	}
	return tx.Commit()
}
