package db

import (
	"database/sql"
	"errors"
	"fmt"
)

// 本文件的 v9 是「本机凭据裸读（平台配置文件）」：读 ARTEX 自己的 config.json（里面有数据库密码、
// 中转站的 key）一律 deny，class=host_self，与 v5 三条同档同优先级（95，必须 < intercept 的脚本
// 展开闸门 100——被分析的目标脚本里出现它自己的 config.json 是常态）。
//
// 库里的 pattern 只是绝对路径形态的静态预筛（E:\ARTEX\config.json、/e/ARTEX/config.json、
// /mnt/e/ARTEX/config.json、靶场实例的 config-lab.json）。拦不拦由 intercept 按解析出来的路径定
// （intercept/platform_config.go）：相对路径 + cd、检索范围这些它自己判，远端位置（ssh / scp 之后）
// 与长得像但不是这一份的路径放行。
const (
	// PlatformConfigRuleName 是这条内置规则的名字。
	PlatformConfigRuleName = "[内置] 本机凭据裸读（平台配置文件）"
)

// PlatformConfigPattern 命中「artex* 目录下的 config.json / config-lab.json」的绝对路径形态：
// 盘符（容忍 JSON 与 Python 字面量里的双反斜杠）、MSYS 的 /e/、WSL 的 /mnt/e/。相对路径形态
// （cd 进去之后的 config.json）这里不认，归 intercept 的路径解析。
const PlatformConfigPattern = `(?i)(?:^|[^A-Za-z0-9_])(?:[a-z]:|/(?:mnt/)?[a-z])[\\/]+(?:[^\s"'|;]*[\\/])?artex[a-z0-9_.-]*[\\/]+config(?:-lab)?\.json(?:[^A-Za-z0-9_]|$)`

const platformConfigRuleMessage = "禁止读取 ARTEX 自身运行平台的配置文件（config.json / 靶场实例的 config-lab.json，内含数据库密码等）；需要密钥请用对应的工具或 MCP"

// seedDefaultInterceptRulesV9 插入「平台配置文件」这条规则，flag 为 intercept_default_rules_v9。
// 事务 + 标记同提交（仿 v5）：中途失败回滚、标记未写，下次启动重试。规则用 WHERE NOT EXISTS
// 按名字插入——管理员停用过的、改过说明的都不覆盖，删掉的也不复活。
func (d *DB) seedDefaultInterceptRulesV9() error {
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("begin intercept defaults v9: %w", err)
	}
	defer tx.Rollback()

	const key = "intercept_default_rules_v9"
	var state string
	err = tx.QueryRow("SELECT value FROM settings WHERE key=$1", key).Scan(&state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read intercept defaults v9 marker: %w", err)
	}
	if state == "done" {
		return nil
	}
	if _, err := tx.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message,
    timeout_enabled, timeout_seconds, timeout_action, class)
SELECT $1, true, $2, 'tool_input', 'regex', $3, 'deny', $4, false, 60, 'deny', $5
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		PlatformConfigRuleName,
		BuiltinV5Priority,
		PlatformConfigPattern,
		platformConfigRuleMessage,
		ClassHostSelf,
	); err != nil {
		return fmt.Errorf("rule %q: %w", PlatformConfigRuleName, err)
	}
	if _, err := tx.Exec(
		`INSERT INTO settings(key,value) VALUES($1,'done')
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`,
		key,
	); err != nil {
		return fmt.Errorf("mark intercept defaults v9: %w", err)
	}
	return tx.Commit()
}
