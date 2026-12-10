package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
)

// 本文件的 v6 是 add_poc（对话写入 PoC 库）的审批规则：按工具名匹配、动作 ask、class=custom。
// add_poc 写的是共享库，素材可能来自目标网页（提示注入可以借对话把毒素材送进来），所以每次调用都要
// 人工审批。我方 Agent 全以 ModeBypass 跑，SDK 权限层的「询问」会被跳过，审批只能落在拦截层——
// 这要求 add_poc 在 intercept 的启用清单里（intercept 的默认清单，加上这里给老库做的补录）。
const (
	// PocToolName / PocAddToolName 是两个 PoC 工具的名字，唯一出处在 db（拦截层只 import db）。
	PocToolName    = "search_poc"
	PocAddToolName = "add_poc"

	// PocAddRuleName 是「对话写入 PoC 库须人工审批」这条内置规则。
	PocAddRuleName = "[内置] 对话写入 PoC 库须人工审批（add_poc）"

	// BuiltinV6Priority 是这条规则的优先级。内置的拒绝类规则是 80–100，自建规则的默认值是 0：
	// 取 70——内置的拒绝仍先于它（元数据命中破坏类规则照样直接拒），而默认优先级的自建规则
	// （包括放宽用的 allow）排不到它前面，审批不会被一条顺带命中的放行规则悄悄跳过。
	// 管理员确实要让某条规则先判，把那条规则的优先级调到 70 以上即可。
	BuiltinV6Priority = 70

	// PocAddApprovalSeconds 是没人审批时等多久，到点按拒绝：没人值守的任务不会永远卡在审批上，
	// 批准的人也来得及看完正文。SRC 档没有自己的审批超时，用的就是它；红队档是 600 秒 / 拒绝，相同。
	// 通用档 2026-12-10 起自带 1 秒 / 放行；同日老大定（D3 裁决）这一条也吃档位的超时——
	// 此前按规则名的豁免（intercept.ApplyProfilePolicy）随之取消。
	PocAddApprovalSeconds = 600
)

const pocAddRuleMessage = "往共享 PoC 库写入素材，须人工审批：素材可能来自目标网页，请核对正文可信后再批准"

// seedDefaultInterceptRulesV6 插入 add_poc 的审批规则，flag 为 intercept_default_rules_v6；
// 同一个事务里给老库的拦截范围补一次 add_poc（topUpInterceptScope）。
//
// 事务 + 标记同提交（仿 v5）：中途失败回滚、标记未写，下次启动重试。规则用 WHERE NOT EXISTS 插入——
// 管理员停用过的、改过说明的都不覆盖，删掉的也不复活。超时三列显式写 true / 600 / deny，
// 不靠 schema 的默认值。
func (d *DB) seedDefaultInterceptRulesV6() error {
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("begin intercept defaults v6: %w", err)
	}
	defer tx.Rollback()

	const key = "intercept_default_rules_v6"
	var state string
	err = tx.QueryRow("SELECT value FROM settings WHERE key=$1", key).Scan(&state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read intercept defaults v6 marker: %w", err)
	}
	if state == "done" {
		return nil
	}
	if _, err := tx.Exec(`
INSERT INTO intercept_rules(
    name, enabled, priority, match_target, match_type, pattern, action, message,
    timeout_enabled, timeout_seconds, timeout_action, class)
SELECT $1, true, $2, 'tool_name', 'regex', $3, 'ask', $4, true, $5, 'deny', $6
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		PocAddRuleName,
		BuiltinV6Priority,
		`^`+PocAddToolName+`$`,
		pocAddRuleMessage,
		PocAddApprovalSeconds,
		ClassCustom,
	); err != nil {
		return fmt.Errorf("rule %q: %w", PocAddRuleName, err)
	}
	if err := topUpInterceptScope(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO settings(key,value) VALUES($1,'done')
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`,
		key,
	); err != nil {
		return fmt.Errorf("mark intercept defaults v6: %w", err)
	}
	return tx.Commit()
}

// topUpInterceptScope 给保存过拦截范围的老库补一次 add_poc。
//
// intercept_enabled_tools 保存之后就是管理员的清单，之后新增的工具不会被自动加进去；而 add_poc 是
// 这次才有的，管理员从没决定过把它排除在外——不补的话它在这类库上不过任何规则，审批也就不存在。
// 只在 v6 的标记还没写时跑（也就是这个库第一次见到 add_poc），之后管理员在拦截页增删都照旧生效。
// 值读不懂时不动它：运行期遇到坏值会回落到默认清单，里面本来就有 add_poc。
func topUpInterceptScope(tx *sql.Tx) error {
	const key = "intercept_enabled_tools"
	var value string
	err := tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // 从没保存过：运行期用的就是默认清单，里面有 add_poc
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", key, err)
	}
	var names []string
	if err := json.Unmarshal([]byte(value), &names); err != nil {
		log.Printf("[intercept] %s 的值不是 JSON 数组，补录 %s 跳过: %v", key, PocAddToolName, err)
		return nil
	}
	if slices.Contains(names, PocAddToolName) {
		return nil
	}
	merged, err := json.Marshal(append(names, PocAddToolName))
	if err != nil {
		return fmt.Errorf("marshal %s: %w", key, err)
	}
	if _, err := tx.Exec(`UPDATE settings SET value=$2, updated_at=now() WHERE key=$1`, key, string(merged)); err != nil {
		return fmt.Errorf("top up %s: %w", key, err)
	}
	return nil
}
